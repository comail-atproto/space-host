package spacesdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strconv"
	"testing"
)

func checkCredentialParity(t testing.TB, o *workerOracle, input map[string]any, common bool) {
	t.Helper()
	want, accepted := referenceRead(t, o, input, nil)
	fast, ok := verifyGoCredential(input)
	if ok && !accepted {
		t.Fatal("Go credential accepted SDK rejection")
	}
	if common && (!ok || !accepted) {
		t.Fatalf("common credential: SDK=%v Go=%v", accepted, ok)
	}
	if ok {
		if err := sameJSON("fast credential", fast, want); err != nil {
			t.Fatal(err)
		}
	}
	var got json.RawMessage
	err := VerifyCredential(t.Context(), input, &got)
	if (err == nil) != accepted {
		t.Fatalf("credential acceptance: Go=%v SDK=%v", err, accepted)
	}
	if accepted {
		if err := sameJSON("credential", got, want); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoCredentialParity(t *testing.T) {
	o := startOracle(t)
	cases := []map[string]any{{}, {"algorithm": "ES256K"},
		{"badSignature": true}, {"highS": true},
		{"input": map[string]any{"issuer": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}},
		{"input": map[string]any{"space": "at:space/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/email.atmos.mailbox/primary"}},
		{"input": map[string]any{"keyID": "did:key:wrong"}},
		{"header": map[string]any{"alg": "ES256K"}}, {"header": map[string]any{"alg": ""}},
		{"header": map[string]any{"typ": "wrong"}}, {"header": map[string]any{"kid": "wrong"}},
		{"header": map[string]any{"extension": true}},
		{"payload": map[string]any{"iat": -1, "exp": 1000}, "input": map[string]any{"now": 0}}, {"payload": map[string]any{"iat": 1793491200.5}},
		{"payload": map[string]any{"exp": 1793491800.5}}, {"payload": map[string]any{"exp": "later"}},
		{"payload": map[string]any{"iat": 1793491207}},
		{"payload": map[string]any{"iat": 1793491206}},
		{"payload": map[string]any{"iat": 1793491205}},
		{"payload": map[string]any{"exp": 1793491196}},
		{"payload": map[string]any{"exp": 1793491197}},
		{"payload": map[string]any{"exp": 1793494800}},
		{"payload": map[string]any{"exp": 1793494801}},
		{"payload": map[string]any{"exp": 1793491200}},
		{"payload": map[string]any{"jti": ""}}, {"payload": map[string]any{"jti": 123}},
		{"cnfExtension": true},
		{"payload": map[string]any{"cnf": map[string]any{"kid": "bad"}}},
		{"payload": map[string]any{"cnf": map[string]any{"kid": "did:key:bad", "extra": true}}},
		{"payload": map[string]any{"aud": nil}}, {"payload": map[string]any{"aud": "service"}},
		{"payload": map[string]any{"extra": true}},
	}
	for _, field := range []string{"alg", "typ", "kid"} {
		cases = append(cases, map[string]any{"omitHeader": field})
	}
	for _, field := range []string{"iss", "sub", "iat", "exp", "jti", "cnf"} {
		cases = append(cases, map[string]any{"omit": field})
	}
	for i, req := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			req["op"] = "credential"
			var input map[string]any
			o.must(t, req, &input)
			checkCredentialParity(t, o, input, i == 0 || i == 1)
		})
	}
}

func FuzzGoCredentialParity(f *testing.F) {
	o := startOracle(f)
	var input map[string]any
	o.must(f, map[string]any{"op": "credential"}, &input)
	f.Add(uint8(0), []byte(input["token"].(string)))
	f.Add(uint8(0), []byte("e30.e30.AA"))
	f.Add(uint8(1), []byte(`{"jti":"synthetic","exp":1793491800}`))
	f.Fuzz(func(t *testing.T, mode uint8, b []byte) {
		if len(b) > 16000 {
			t.Skip()
		}
		in := maps.Clone(input)
		if mode%2 == 0 {
			in["token"] = string(b)
		} else {
			var patch map[string]any
			if json.Unmarshal(b, &patch) != nil || patch == nil {
				t.Skip()
			}
			o.must(t, map[string]any{"op": "credential", "payload": patch}, &in)
		}
		checkCredentialParity(t, o, in, false)
	})
}

func TestGoCredentialRotationAndMalformed(t *testing.T) {
	o := startOracle(t)
	var input map[string]any
	o.must(t, map[string]any{"op": "credential"}, &input)
	in := maps.Clone(input)
	in["signingKey"] = o.accounts["b"].IssuerDID
	checkCredentialParity(t, o, in, true)
	for _, key := range []string{"invalid", o.accounts["b"].IssuerDID} {
		in := maps.Clone(input)
		in["signingKey"], in["freshKey"] = key, key
		checkCredentialParity(t, o, in, false)
	}
	for _, token := range []string{"", "nope", "!!!.e30.c2ln", "e30.!!!.AA", "e30.e30.!!!", input["token"].(string) + ".extra"} {
		in := maps.Clone(input)
		in["token"] = token
		checkCredentialParity(t, o, in, false)
	}
	ctx, close := WithLease(t.Context(), o.accounts["b"].Repo, o.accounts["b"].Space)
	defer close()
	if err := VerifyCredential(ctx, input, new(json.RawMessage)); err == nil {
		t.Fatal("credential crossed lease target")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := VerifyCredential(ctx, input, new(json.RawMessage)); !errors.Is(err, ErrVerification) {
		t.Fatal(err)
	}
}

func TestGoVerificationSDKSwitch(t *testing.T) {
	o := startOracle(t)
	for _, kind := range []string{"credential", "repo"} {
		t.Run(kind, func(t *testing.T) {
			// An unavailable worker proves common success made no SDK call, and the switch
			// actually dispatched to the original SDK entry point.
			t.Setenv("COMAIL_SPACES_NODE", t.TempDir()+"/missing-node")
			previous := defaultPool
			pool := newWorkerPool()
			defaultPool = func() *workerPool { return pool }
			t.Cleanup(func() { defaultPool = previous })
			var input map[string]any
			o.must(t, map[string]any{"op": "credential"}, &input)
			call := func() error {
				if kind == "credential" {
					return VerifyCredential(t.Context(), input, new(json.RawMessage))
				}
				c := o.pairedCall("a", "repo", "", nil)
				_, _, err := ReadPaired(t.Context(), c.Input, func(_ context.Context, p PreparedRead) (PairedResponse, error) {
					var reply struct {
						Headers [][2]string
						Body    []byte
					}
					o.must(t, map[string]any{"op": "respond", "account": "a", "kind": "repo", "acceptSignature": p.AcceptSignature}, &reply)
					return PairedResponse{Headers: reply.Headers, Body: io.NopCloser(bytes.NewReader(reply.Body)), Verify: true}, nil
				}, new(json.RawMessage))
				return err
			}
			t.Setenv("COMAIL_SPACES_READ_VERIFY", "go")
			if err := call(); err != nil {
				t.Fatal(err)
			}
			t.Setenv("COMAIL_SPACES_READ_VERIFY", "sdk")
			if err := call(); !errors.Is(err, ErrVerification) {
				t.Fatalf("SDK switch: %v", err)
			}
		})
	}
}
