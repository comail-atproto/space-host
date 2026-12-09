package spacesdk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

// These tests pin the worker's behavior through its Go interface (Call and
// CallPaired), so they run unchanged against any worker implementation.

// accountCalls returns every operation for one account, with exact results.
func accountCalls(t testing.TB, o *workerOracle, account string) []workerCall {
	t.Helper()
	a := o.accounts[account]
	other := "b"
	if account == "b" {
		other = "a"
	}
	b := o.accounts[other]
	calls := successfulCalls(t, o, account)
	for name, change := range map[string]func(map[string]any){
		"wrong-issuer":   func(in map[string]any) { in["issuer"] = b.Repo },
		"wrong-key-id":   func(in map[string]any) { in["keyID"] = b.SigningDID },
		"wrong-space":    func(in map[string]any) { in["space"] = b.Space },
		"other-signer":   func(in map[string]any) { in["signingKey"], in["freshKey"] = b.IssuerDID, b.IssuerDID },
		"other-token":    func(in map[string]any) { in["token"] = b.Token },
		"expired":        func(in map[string]any) { in["now"] = a.Now + 2*3600*1000 },
		"not-yet-issued": func(in map[string]any) { in["now"] = a.Now - 2*3600*1000 },
		"malformed":      func(in map[string]any) { in["token"] = "not.a.jwt" },
		"tampered":       func(in map[string]any) { in["token"] = tamperJWT(a.Token) },
	} {
		call := o.credentialCall(account, change)
		call.Name += "/" + name
		calls = append(calls, call)
	}

	for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
		for _, variant := range []string{"bad-mac", "wrong-kem"} {
			calls = append(calls, o.verifyCall(t, account, kind, variant))
			calls = append(calls, o.pairedCall(account, kind, variant, nil))
		}
		if kind != "record" {
			calls = append(calls, o.verifyCall(t, account, kind, "other-commit"))
			calls = append(calls, o.verifyCall(t, account, kind, "mac-other-repo"))
			calls = append(calls, o.pairedCall(account, kind, "other-commit", nil))
		} else {
			calls = append(calls, o.verifyCall(t, account, kind, "wrong-cid"))
			calls = append(calls, o.pairedCall(account, kind, "wrong-cid", nil))
		}
		// The same valid response checked against the other account's target.
		swapped := o.verifyCall(t, account, kind, "")
		swapped.Name += "/other-target"
		swapped.Input["repo"], swapped.Input["space"] = b.Repo, b.Space
		if kind == "record" {
			swapped.Input["uri"] = strings.Replace(swapped.Input["uri"].(string), a.Repo, b.Repo, -1)
		}
		swapped.Want = nil
		calls = append(calls, swapped)
	}

	legacyCommit := map[string]any{"action": "legacyCommit", "space": a.Space, "repo": a.Repo, "signingKey": a.LegacySigningKey, "commit": a.LegacyCommit}
	for name, change := range map[string][2]string{
		"wrong-key": {"signingKey", b.LegacySigningKey}, "wrong-space": {"space", b.Space},
		"wrong-repo": {"repo", b.Repo}, "other-commit": {"commit", b.LegacyCommit},
	} {
		input := clone(legacyCommit)
		input[change[0]] = change[1]
		calls = append(calls, workerCall{Name: "legacyCommit/" + account + "/" + name, Input: input})
	}
	car := decodeBase64(t, a.LegacyCar)
	legacyRepo := map[string]any{"action": "legacyRepo", "repo": a.Repo, "space": a.Space, "signingKey": a.LegacySigningKey}
	for name, change := range map[string][2]string{"wrong-key": {"signingKey", b.LegacySigningKey}, "wrong-repo": {"repo", b.Repo}} {
		input := clone(legacyRepo)
		input[change[0]] = change[1]
		calls = append(calls, workerCall{Name: "legacyRepo/" + account + "/" + name, Input: input, Body: car})
	}
	truncated := clone(legacyRepo)
	calls = append(calls, workerCall{Name: "legacyRepo/" + account + "/truncated", Input: truncated, Body: car[:len(car)/2]})
	return calls
}

// successfulCalls builds only valid fixtures. Isolation tests reuse these
// operations after failures without preparing the rejected cases again.
func successfulCalls(t testing.TB, o *workerOracle, account string) []workerCall {
	t.Helper()
	a := o.accounts[account]
	credential := o.credentialCall(account, nil)
	credential.Want = credentialPayload(t, a.Token)
	calls := []workerCall{{
		Name:  "sign/" + account,
		Input: map[string]any{"action": "sign", "key": a.Key, "token": "token-" + account, "audience": a.Repo},
		Want:  signHeaders(t, account),
	}, credential}
	for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
		valid := o.verifyCall(t, account, kind, "")
		calls = append(calls, valid, o.pairedCall(account, kind, "", valid.Want))
	}
	return append(calls,
		workerCall{Name: "legacyCommit/" + account, Input: map[string]any{"action": "legacyCommit", "space": a.Space, "repo": a.Repo, "signingKey": a.LegacySigningKey, "commit": a.LegacyCommit}, Want: true},
		workerCall{Name: "legacyRepo/" + account, Input: map[string]any{"action": "legacyRepo", "repo": a.Repo, "space": a.Space, "signingKey": a.LegacySigningKey}, Body: decodeBase64(t, a.LegacyCar), Want: legacyRepoOutput(t, o, account)},
	)
}

func clone(input map[string]any) map[string]any {
	out := make(map[string]any, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

// Pinned output for the fixed synthetic keys. ECDSA signing in the SDK is
// deterministic (RFC 6979), so any change here is a change in behavior.
func signHeaders(t testing.TB, account string) map[string]string {
	t.Helper()
	o := startOracle(t)
	a := o.accounts[account]
	signature := map[string]string{
		"a": pinnedSignatureA,
		"b": pinnedSignatureB,
	}[account]
	return map[string]string{
		"authorization":          "Atproto-Space-Credential token-" + account,
		"atproto-space-audience": a.Repo,
		"signature-input":        `sig=("authorization" "atproto-space-audience");tag="atproto-space-credential"`,
		"signature":              "sig=:" + signature + ":",
	}
}

func credentialPayload(t testing.TB, token string) any {
	t.Helper()
	parts := strings.Split(token, ".")
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func tamperJWT(token string) string {
	parts := strings.Split(token, ".")
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	data = []byte(strings.Replace(string(data), `"iat":`, `"iat":1`, 1))
	parts[1] = base64.RawURLEncoding.EncodeToString(data)
	return strings.Join(parts, ".")
}

func legacyRepoOutput(t testing.TB, o *workerOracle, account string) any {
	t.Helper()
	var want any
	o.must(t, map[string]any{"op": "legacyRepo", "account": account}, &want)
	return want
}

func TestWorkerContract(t *testing.T) {
	o := startOracle(t)
	// With isolate tuning on and off, every call gives the same pinned output.
	for _, tuning := range []string{"", "off"} {
		t.Run("tuning="+tuning, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", tuning)
			useRealPool(t, 8)
			for _, account := range []string{"a", "b"} {
				runConcurrently(t, o, accountCalls(t, o, account), 8)
			}
		})
	}
}

var (
	acceptSignaturePattern = regexp.MustCompile(`^mac=\("atproto-space-(commit|record)";sf\);keyid="did:key:z[1-9A-HJ-NP-Za-km-z]+";tag="atproto-space-(commit|record)"$`)
	didKeyPattern          = regexp.MustCompile(`^did:key:zDna[1-9A-HJ-NP-Za-km-z]+$`)
)

func TestWorkerContractRandomizedOutputs(t *testing.T) {
	t.Parallel()
	o := startOracle(t)
	a := o.accounts["a"]
	seen := map[string]bool{}
	for _, record := range []bool{false, true} {
		for i := 0; i < 3; i++ {
			var out struct {
				Header, KeyShare, Secret string
			}
			if err := Call(t.Context(), map[string]any{"action": "encapsulate", "kem": a.KEMDID, "record": record}, nil, &out); err != nil {
				t.Fatal(err)
			}
			secret, err := base64.StdEncoding.DecodeString(out.Secret)
			if !acceptSignaturePattern.MatchString(out.Header) || !didKeyPattern.MatchString(out.KeyShare) ||
				!strings.Contains(out.Header, `keyid="`+out.KeyShare+`"`) || err != nil || len(secret) != 32 {
				t.Fatalf("encapsulate output = %+v", out)
			}
			if strings.Contains(out.Header, "record") != record || seen[out.KeyShare] || seen[out.Secret] {
				t.Fatalf("encapsulate reused or mislabeled output: %+v", out)
			}
			seen[out.KeyShare], seen[out.Secret] = true, true
		}
	}

	var prepared map[string]any
	input := map[string]any{"action": "prepareRead", "key": a.Key, "token": "token-a", "audience": a.Repo, "kem": a.KEMDID, "record": false}
	if err := Call(t.Context(), input, nil, &prepared); err != nil {
		t.Fatal(err)
	}
	if len(prepared) != 4 || !acceptSignaturePattern.MatchString(prepared["header"].(string)) {
		t.Fatalf("prepareRead output = %v", prepared)
	}
	headers, _ := json.Marshal(prepared["headers"])
	if err := sameJSON("prepareRead headers", headers, signHeaders(t, "a")); err != nil {
		t.Fatal(err)
	}

	var paired PreparedRead
	noURI := o.pairedCall("a", "record", "", nil).Input
	delete(noURI, "uri")
	_, _, err := CallPaired(t.Context(), noURI, func(_ context.Context, p PreparedRead) (PairedResponse, error) {
		paired = p
		return PairedResponse{}, nil
	}, new(any))
	if err == nil {
		t.Fatal("paired record read without a uri succeeded")
	}
	call := o.pairedCall("a", "commit", "", nil)
	if _, _, err := CallPaired(t.Context(), call.Input, func(_ context.Context, p PreparedRead) (PairedResponse, error) {
		paired = p
		return PairedResponse{}, nil
	}, new(any)); err != nil {
		t.Fatal(err)
	}
	if !acceptSignaturePattern.MatchString(paired.AcceptSignature) || paired.Headers["authorization"] != "Atproto-Space-Credential token-a" {
		t.Fatalf("paired prepare = %+v", paired)
	}
}

func TestWorkerContractRejectsMalformedAndOversizedInput(t *testing.T) {
	t.Parallel()
	o := startOracle(t)
	a := o.accounts["a"]
	commit := o.verifyCall(t, "a", "commit", "")
	record := o.verifyCall(t, "a", "record", "")
	cases := []workerCall{
		{Name: "unknown-action", Input: map[string]any{"action": "unknown"}},
		{Name: "no-action", Input: map[string]any{}},
		{Name: "sign-bad-key", Input: map[string]any{"action": "sign", "key": "AAAA", "token": "t", "audience": a.Repo}},
		{Name: "prepare-newline-token", Input: map[string]any{"action": "prepareRead", "key": a.Key, "token": "a\nb", "audience": a.Repo, "kem": a.KEMDID}},
		{Name: "header-over-128k", Input: map[string]any{"action": "sign", "key": a.Key, "token": strings.Repeat("x", 128<<10), "audience": a.Repo}},
		{Name: "commit-not-json", Input: commit.Input, Body: []byte("not json")},
		{Name: "commit-over-64k", Input: commit.Input, Body: append(commit.Body[:len(commit.Body)-1], []byte(`,"pad":"`+strings.Repeat("x", 64<<10)+`"}`)...)},
		{Name: "record-over-2m", Input: record.Input, Body: append(record.Body[:len(record.Body)-1], []byte(`,"pad":"`+strings.Repeat("x", 2<<20)+`"}`)...)},
		{Name: "repo-garbage", Input: o.verifyCall(t, "a", "repo", "").Input, Body: []byte(strings.Repeat("\x00", 4096))},
		{Name: "repo-empty", Input: o.verifyCall(t, "a", "repo", "").Input, Body: []byte{}},
		{Name: "legacy-commit-garbage", Input: map[string]any{"action": "legacyCommit", "space": a.Space, "repo": a.Repo, "signingKey": a.LegacySigningKey, "commit": "{"}},
	}
	for _, call := range cases {
		t.Run(call.Name, func(t *testing.T) {
			t.Parallel()
			if err := call.check(t.Context(), o); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := Call(nil, map[string]any{"action": "sign"}, nil, new(any)); !errors.Is(err, ErrVerification) { //nolint:staticcheck
		t.Fatalf("nil context = %v", err)
	}
	if err := Call(t.Context(), map[string]any{"bad": make(chan int)}, nil, new(any)); !errors.Is(err, ErrVerification) {
		t.Fatalf("unencodable input = %v", err)
	}
}

func TestWorkerContractTimeoutAndCancellation(t *testing.T) {
	t.Parallel()
	o := startOracle(t)
	repo := o.verifyCall(t, "a", "repo", "")
	for _, mode := range []string{"deadline", "cancel", "already-canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			}
			if mode == "already-canceled" {
				cancel()
			}
			body := &stalledBody{closed: make(chan struct{})}
			defer body.Close()
			if mode == "cancel" {
				time.AfterFunc(200*time.Millisecond, cancel)
			}
			start := time.Now()
			err := Call(ctx, repo.Input, body, new(any))
			if !errors.Is(err, ErrVerification) || time.Since(start) > 5*time.Second {
				t.Fatalf("stalled call = %v after %s", err, time.Since(start))
			}
			if err := repo.check(t.Context(), o); err != nil {
				t.Fatalf("next call: %v", err)
			}
		})
	}
}

const (
	pinnedSignatureA = "dGD9tsQgp7bq774ewute3NmRLuX+5qU1kqrqokmNgvZUH/v5TRueGXW26sQVvbAzP/SyJRNvuauZijMoj3U6aw=="
	pinnedSignatureB = "pqwPswQ0pTcC9paoxdMo76L86T134d5J0iuJWma6OvJtswSuUFBuB86jVgxD99yMsbXa9Jy0N/qBKyerpDyKag=="
)
