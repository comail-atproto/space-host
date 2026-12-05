package spacesdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"sync"
	"testing"
)

// workerOracle runs testdata/worker-oracle.mjs. It plays the space host for two
// synthetic accounts and reports the exact output the worker must return.
type workerOracle struct {
	mu       sync.Mutex
	input    io.WriteCloser
	output   *bufio.Reader
	accounts map[string]oracleAccount
}

type oracleAccount struct {
	Repo             string `json:"repo"`
	Space            string `json:"space"`
	Key              string `json:"key"`
	SigningDID       string `json:"signingDID"`
	IssuerDID        string `json:"issuerDID"`
	KEMDID           string `json:"kemDID"`
	Token            string `json:"token"`
	Now              int64  `json:"now"`
	LegacyCommit     string `json:"legacyCommit"`
	LegacySigningKey string `json:"legacySigningKey"`
	LegacyCar        string `json:"legacyCar"`
}

var errNoOracleDependencies = errors.New("worker oracle requires the pinned npm packages (npm ci)")

var sharedOracle = sync.OnceValues(func() (*workerOracle, error) {
	if _, err := os.Stat("node_modules/@atproto/space/package.json"); errors.Is(err, os.ErrNotExist) {
		return nil, errNoOracleDependencies
	}
	cmd := exec.Command("node", "testdata/worker-oracle.mjs")
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	oracle := &workerOracle{input: input, output: bufio.NewReaderSize(output, 1<<20)}
	if err := oracle.request(map[string]any{"op": "accounts"}, &oracle.accounts); err != nil {
		return nil, err
	}
	return oracle, nil
})

func startOracle(t testing.TB) *workerOracle {
	t.Helper()
	oracle, err := sharedOracle()
	// Skip only on a developer machine without the packages. Any other
	// failure, or a missing package in CI, must not hide the suite.
	if errors.Is(err, errNoOracleDependencies) && os.Getenv("CI") == "" {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return oracle
}

func (o *workerOracle) request(request map[string]any, output any) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	line, _ := json.Marshal(request)
	if _, err := o.input.Write(append(line, '\n')); err != nil {
		return err
	}
	reply, err := o.output.ReadBytes('\n')
	if err != nil {
		return err
	}
	var envelope struct {
		OK    json.RawMessage `json:"ok"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(reply, &envelope); err != nil {
		return err
	}
	if envelope.Error != "" {
		return errors.New(envelope.Error)
	}
	return json.Unmarshal(envelope.OK, output)
}

func (o *workerOracle) must(t testing.TB, request map[string]any, output any) {
	t.Helper()
	if err := o.request(request, output); err != nil {
		t.Fatal(err)
	}
}

// workerCall is one fully specified call into the worker and its exact result.
// A nil Want means the call must fail with ErrVerification.
type workerCall struct {
	Name   string
	Paired bool
	Input  map[string]any
	Body   []byte
	// Paired calls ask the oracle to answer the worker's MAC request.
	Account, Kind, Variant string
	Want                   any
}

func (c workerCall) run(ctx context.Context, o *workerOracle) (json.RawMessage, error) {
	var got json.RawMessage
	if !c.Paired {
		var body io.Reader
		if c.Body != nil {
			body = bytes.NewReader(c.Body)
		}
		err := Call(ctx, c.Input, body, &got)
		return got, err
	}
	var exchangeErr error
	verified, retained, err := CallPaired(ctx, c.Input, func(_ context.Context, prepared PreparedRead) (PairedResponse, error) {
		var reply struct {
			Headers [][2]string `json:"headers"`
			Body    []byte      `json:"body"`
		}
		exchangeErr = o.request(map[string]any{
			"op": "respond", "account": c.Account, "kind": c.Kind, "variant": c.Variant,
			"acceptSignature": prepared.AcceptSignature,
		}, &reply)
		if exchangeErr != nil {
			return PairedResponse{}, exchangeErr
		}
		return PairedResponse{Headers: reply.Headers, Body: io.NopCloser(bytes.NewReader(reply.Body)), Verify: true}, nil
	}, &got)
	if retained != nil {
		_ = retained.Close()
	}
	if exchangeErr != nil {
		return nil, fmt.Errorf("oracle: %w", exchangeErr)
	}
	if err == nil && !verified {
		return nil, errors.New("paired call returned without verification")
	}
	return got, err
}

// anyResult accepts any successful result, for randomized output.
type anyResult struct{}

// check runs the call and compares the result exactly.
func (c workerCall) check(ctx context.Context, o *workerOracle) error {
	got, err := c.run(ctx, o)
	if c.Want == nil {
		if err == nil {
			return fmt.Errorf("%s: succeeded with %s, want ErrVerification", c.Name, got)
		}
		if !errors.Is(err, ErrVerification) {
			return fmt.Errorf("%s: error %v, want ErrVerification", c.Name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %v", c.Name, err)
	}
	if _, ok := c.Want.(anyResult); ok {
		return nil
	}
	return sameJSON(c.Name, got, c.Want)
}

func sameJSON(name string, got json.RawMessage, want any) error {
	wantJSON, err := json.Marshal(want)
	if err != nil {
		return err
	}
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		return fmt.Errorf("%s: output %q: %v", name, got, err)
	}
	if err := json.Unmarshal(wantJSON, &wantValue); err != nil {
		return err
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		return fmt.Errorf("%s:\n got %s\nwant %s", name, got, wantJSON)
	}
	return nil
}

// verifyCall builds an unpaired MAC verification call for one account.
func (o *workerOracle) verifyCall(t testing.TB, account, kind, variant string) workerCall {
	t.Helper()
	var reply struct {
		Input    map[string]any  `json:"input"`
		Body     []byte          `json:"body"`
		Expected json.RawMessage `json:"expected"`
	}
	o.must(t, map[string]any{"op": "unpaired", "account": account, "kind": kind, "variant": variant}, &reply)
	call := workerCall{Name: fmt.Sprintf("%s/%s/%s", kind, account, variant), Input: reply.Input, Body: reply.Body}
	if variant == "" {
		call.Want = reply.Expected
	}
	return call
}

// pairedCall builds a paired read for one account.
func (o *workerOracle) pairedCall(account, kind, variant string, want any) workerCall {
	a := o.accounts[account]
	input := map[string]any{
		"action": "prepareRead", "readAction": kind, "key": a.Key, "token": "token-" + account,
		"audience": a.Repo, "kem": a.KEMDID, "repo": a.Repo, "space": a.Space,
	}
	if kind == "record" {
		input["uri"] = a.Space + "/" + a.Repo + "/email.atmos.message/" + map[string]string{"a": "alice-0", "b": "bob-0"}[account]
	}
	return workerCall{
		Name: fmt.Sprintf("paired-%s/%s/%s", kind, account, variant), Paired: true, Input: input,
		Account: account, Kind: kind, Variant: variant, Want: want,
	}
}

func (o *workerOracle) credentialCall(account string, change func(map[string]any)) workerCall {
	a := o.accounts[account]
	input := map[string]any{
		"action": "credential", "token": a.Token, "issuer": a.Repo, "space": a.Space, "keyID": a.SigningDID,
		"signingKey": a.IssuerDID, "freshKey": a.IssuerDID, "now": a.Now,
	}
	if change != nil {
		change(input)
	}
	return workerCall{Name: "credential/" + account, Input: input}
}

func decodeBase64(t testing.TB, value string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
