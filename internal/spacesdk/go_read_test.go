package spacesdk

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ipfs/go-cid"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// The reference executes the installed SDK, without changing its modules.
func referenceRead(t testing.TB, o *workerOracle, input map[string]any, body []byte) (json.RawMessage, bool) {
	t.Helper()
	var out struct {
		Accepted bool            `json:"accepted"`
		Result   json.RawMessage `json:"result"`
	}
	o.must(t, map[string]any{"op": "verify", "input": input, "body": body}, &out)
	return out.Result, out.Accepted
}

func TestGoReadParity(t *testing.T) {
	o := startOracle(t)
	for _, account := range []string{"a", "b"} {
		for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
			for _, variant := range []string{"", "bad-mac", "wrong-kem", "other-commit", "mac-other-repo", "proto", "wrong-cid", "wrong-version", "bad-rev", "changed-data", "commit-extension", "lex", "cbor-proto", "type-mismatch"} {
				if kind == "repo" && (variant == "proto" || variant == "wrong-cid") {
					continue
				}
				t.Run(account+"/"+kind+"/"+variant, func(t *testing.T) {
					c := o.verifyCall(t, account, kind, variant)
					want, accepted := referenceRead(t, o, c.Input, c.Body)
					got, err := verifyGoReadWithSDK(t.Context(), c.Input, c.Body)
					if (err == nil) != accepted {
						t.Fatalf("Go accepted=%v, SDK accepted=%v: %v", err == nil, accepted, err)
					}
					if accepted {
						if err := sameJSON("parity", got, want); err != nil {
							t.Fatal(err)
						}
					}
					if (variant == "" && kind != "repo") || (variant == "lex" && kind == "record") {
						if _, ok := verifyGoRead(c.Input, c.Body); !ok {
							t.Fatal("valid common response did not use Go")
						}
					}
				})
			}
		}
	}
}

func TestGoPairedRead(t *testing.T) {
	o := startOracle(t)
	seen := map[string]bool{}
	for _, kind := range []string{"commit", "record", "repoOps", "repo", "commit"} {
		c := o.pairedCall("a", kind, "", nil)
		prepared, in, err := prepareGoRead(c.Input)
		if err != nil {
			t.Fatal(err)
		}
		share := in["keyShare"].(string)
		if seen[share] {
			t.Fatal("reused key share")
		}
		seen[share] = true
		var verified bool
		o.must(t, map[string]any{"op": "verifyRequest", "headers": prepared.Headers, "account": "a"}, &verified)
		if !verified {
			t.Fatal("SDK rejected Go request signature")
		}
		var reply struct {
			Headers [][2]string `json:"headers"`
			Body    []byte      `json:"body"`
		}
		o.must(t, map[string]any{"op": "respond", "account": "a", "kind": kind, "acceptSignature": prepared.AcceptSignature}, &reply)
		in["headers"] = reply.Headers
		got, err := verifyGoReadWithSDK(t.Context(), in, reply.Body)
		if err != nil {
			t.Fatal(err)
		}
		want, accepted := referenceRead(t, o, in, reply.Body)
		if !accepted {
			t.Fatal("SDK rejected Go HPKE secret")
		}
		if err := sameJSON("paired", got, want); err != nil {
			t.Fatal(err)
		}
		var output json.RawMessage
		ok, retained, err := ReadPaired(t.Context(), c.Input, func(_ context.Context, p PreparedRead) (PairedResponse, error) {
			o.must(t, map[string]any{"op": "respond", "account": "a", "kind": kind, "acceptSignature": p.AcceptSignature}, &reply)
			return PairedResponse{Headers: reply.Headers, Body: io.NopCloser(bytes.NewReader(reply.Body)), Verify: true}, nil
		}, &output)
		if err != nil || !ok || retained != nil {
			t.Fatalf("paired: %v %v %v", ok, retained, err)
		}
		if err := sameJSON("output", output, want); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoReadMutations(t *testing.T) {
	o := startOracle(t)
	for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
		c := o.verifyCall(t, "a", kind, "")
		for i := 0; i < len(c.Body); i += max(1, len(c.Body)/16) {
			b := bytes.Clone(c.Body)
			b[i] ^= 0x80
			want, accepted := referenceRead(t, o, c.Input, b)
			got, err := verifyGoReadWithSDK(t.Context(), c.Input, b)
			if (err == nil) != accepted {
				t.Fatalf("%s byte %d: Go=%v SDK=%v", kind, i, err, accepted)
			}
			if accepted {
				if err := sameJSON("mutation", got, want); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, b := range [][]byte{nil, c.Body[:len(c.Body)/2], append(bytes.Clone(c.Body), 'x')} {
			_, accepted := referenceRead(t, o, c.Input, b)
			_, err := verifyGoReadWithSDK(t.Context(), c.Input, b)
			if (err == nil) != accepted {
				t.Fatalf("%s truncation/trailing parity", kind)
			}
		}
	}
}

func TestGoReadAbortAndCancellation(t *testing.T) {
	o := startOracle(t)
	c := o.pairedCall("a", "commit", "", nil)
	ctx, cancel := context.WithCancel(t.Context())
	body := &trackedReadBody{Reader: bytes.NewReader([]byte("status body"))}
	var out Commit
	ok, retained, err := ReadPaired(ctx, c.Input, func(context.Context, PreparedRead) (PairedResponse, error) { return PairedResponse{Body: body}, nil }, &out)
	if ok || retained == nil || err != nil {
		t.Fatal(ok, retained, err)
	}
	retained.Close()
	cancel()
	if !body.closed {
		t.Fatal("body not closed")
	}
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	_, _, err = ReadPaired(ctx, c.Input, func(context.Context, PreparedRead) (PairedResponse, error) {
		t.Fatal("canceled exchange ran")
		return PairedResponse{}, nil
	}, &out)
	if !errors.Is(err, ErrVerification) {
		t.Fatal(err)
	}
}

type trackedReadBody struct {
	*bytes.Reader
	closed bool
}

func (b *trackedReadBody) Close() error { b.closed = true; return nil }

func FuzzGoReadParity(f *testing.F) {
	o := startOracle(f)
	fixtures := make([]workerCall, 0, 4)
	for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
		fixtures = append(fixtures, o.verifyCall(f, "a", kind, ""))
	}
	f.Add(uint8(0), uint8(0), []byte{})
	f.Add(uint8(1), uint8(1), []byte("signature"))
	f.Add(uint8(2), uint8(2), []byte("{}"))
	f.Add(uint8(2), uint8(1), []byte("mac=:"))
	f.Add(uint8(1), uint8(4), []byte(`{"text":-0,"data":{"$bytes":"AAEC/w"}}`))
	f.Add(uint8(1), uint8(4), []byte(`{"/":"same","bytes":"same"}`))
	f.Add(uint8(1), uint8(4), []byte(`{"link":{"$link":"bafyreidefdycgbfy3oglcb6ism3eqhyp5llsrpzxjsuac2gsy4mtrtx244"}}`))
	f.Fuzz(func(t *testing.T, selector, mode uint8, mutation []byte) {
		if len(mutation) > 4096 {
			t.Skip()
		}
		c := fixtures[int(selector)%len(fixtures)]
		in := clone(c.Input)
		body := bytes.Clone(c.Body)
		switch mode % 5 {
		case 0:
			if len(mutation) > 0 {
				at := int(mutation[0]) % len(body)
				body = append(append(body[:at:at], mutation[1:]...), body[at+1:]...)
			}
		case 1:
			var headers [][2]string
			raw, _ := json.Marshal(in["headers"])
			json.Unmarshal(raw, &headers)
			if len(headers) > 0 {
				headers[int(selector)%len(headers)][1] = string(mutation)
			}
			in["headers"] = headers
		case 2:
			body = mutation
		case 4:
			dec := json.NewDecoder(bytes.NewReader(mutation))
			dec.UseNumber()
			var value any
			if !json.Valid(mutation) || dec.Decode(&value) != nil {
				return
			}
			encodedValue, ok := readLex(value, 0)
			if !ok {
				return
			}
			signed := signedGoRecordValue(t, o, fixtures[1], value, encodedValue)
			in, body = signed.Input, signed.Body
		case 3:
			fields := []string{"repo", "space", "uri", "keyShare", "secret"}
			in[fields[int(selector)%len(fields)]] = string(mutation)
		}
		want, accepted := referenceRead(t, o, in, body)
		got, err := verifyGoReadWithSDK(t.Context(), in, body)
		if (err == nil) != accepted {
			t.Fatalf("Go=%v SDK accepted=%v", err, accepted)
		}
		if accepted {
			if err := sameJSON("fuzz", got, want); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestGoReadHeaderParity(t *testing.T) {
	o := startOracle(t)
	for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
		c := o.verifyCall(t, "a", kind, "")
		var original [][2]string
		raw, _ := json.Marshal(c.Input["headers"])
		json.Unmarshal(raw, &original)
		for _, variant := range []string{"missing", "duplicate", "duplicate-tag", "missing-input", "missing-signature", "malformed-input", "no-tag", "extra-component", "changed-params", "covered-whitespace", "signature-token", "wrong-keyid", "wrong-alg", "wrong-tag", "wrong-component", "signature-params", "extra-param", "no-keyid", "no-keyid-alg", "whitespace", "label", "empty", "empty-bytes", "bad-base64", "unicode-name", "trailing", "sf-value-params", "sf-extra", "sf-reordered", "third-pair-value"} {
			t.Run(kind+"/"+variant, func(t *testing.T) {
				in := clone(c.Input)
				headers := append([][2]string(nil), original...)
				profile := "atproto-space-commit"
				if kind == "record" {
					profile = "atproto-space-record"
				}
				remac := false
				for i, p := range headers {
					if p[0] == "signature-input" {
						switch variant {
						case "missing-input":
							headers[i][1] = ""
						case "malformed-input":
							headers[i][1] = `mac=("atproto-space-commit"`
						case "no-tag":
							headers[i][1] = strings.Replace(p[1], `;tag="`+profile+`"`, "", 1)
							remac = true
						case "extra-component":
							headers[i][1] = strings.Replace(p[1], `;sf)`, `;sf "authorization")`, 1)
							remac = true
						case "changed-params":
							headers[i][1] += `;created=1700000000`
						case "duplicate-tag":
							headers[i][1] += ", other=" + strings.TrimPrefix(p[1], "mac=")
						case "wrong-keyid":
							headers[i][1] = strings.Replace(p[1], in["keyShare"].(string), "did:key:zWrong", 1)
							remac = true
						case "wrong-alg":
							headers[i][1] += `;alg="sha256"`
							remac = true
						case "wrong-tag":
							headers[i][1] = strings.Replace(p[1], `;tag="`+profile+`"`, `;tag="other"`, 1)
							remac = true
						case "wrong-component":
							headers[i][1] = strings.Replace(p[1], `;sf`, "", 1)
							remac = true
						case "extra-param":
							headers[i][1] += `;created=123;alg="hmac-sha256";extension`
							remac = true
						case "no-keyid":
							headers[i][1] = strings.Replace(p[1], `;keyid="`+in["keyShare"].(string)+`"`, "", 1)
							remac = true
						case "no-keyid-alg":
							headers[i][1] = strings.Replace(p[1], `;keyid="`+in["keyShare"].(string)+`"`, `;alg="hmac-sha256"`, 1)
							remac = true
						case "whitespace":
							headers[i][1] = strings.ReplaceAll(p[1], ";", "; ")
							remac = true
						case "label":
							headers[i][1] = strings.Replace(p[1], "mac=", "other=", 1)
						}
					}
					if p[0] == "signature" {
						switch variant {
						case "missing-signature":
							headers[i][1] = ""
						case "signature-token":
							headers[i][1] = "mac=not-a-byte-sequence"
						case "signature-params":
							headers[i][1] += ";x"
						case "label":
							headers[i][1] = strings.Replace(p[1], "mac=", "other=", 1)
						case "empty":
							headers[i][1] = ""
						case "empty-bytes":
							headers[i][1] = "mac=:"
						case "unicode-name":
							headers[i][0] = "sİgnature"
						case "bad-base64":
							headers[i][1] = "mac=:!invalid!:"
						case "trailing":
							headers[i][1] += ","
						}
					}
					if p[0] == profile {
						switch variant {
						case "covered-whitespace":
							headers[i][1] = strings.ReplaceAll(p[1], ", ", ",   ")
						case "sf-value-params":
							headers[i][1] = strings.Replace(p[1], ",", ";extension,", 1)
							remac = true
						case "sf-extra":
							headers[i][1] += ", extension=?1"
							remac = true
						case "sf-reordered":
							fields := strings.Split(p[1], ", ")
							fields[0], fields[1] = fields[1], fields[0]
							headers[i][1] = strings.Join(fields, ", ")
							remac = true
						}
					}
				}
				if variant == "missing" {
					headers = headers[1:]
				}
				if variant == "duplicate" {
					headers = append(headers, headers[0])
				}
				in["headers"] = headers
				if variant == "third-pair-value" {
					h := make([][]string, len(headers))
					for i, p := range headers {
						h[i] = []string{p[0], p[1], "extra"}
					}
					in["headers"] = h
				}
				if remac {
					o.must(t, map[string]any{"op": "remac", "input": in}, &headers)
					in["headers"] = headers
				}
				want, accepted := referenceRead(t, o, in, c.Body)
				got, err := verifyGoReadWithSDK(t.Context(), in, c.Body)
				if (err == nil) != accepted {
					t.Fatalf("Go=%v SDK accepted=%v", err, accepted)
				}
				if accepted {
					if err := sameJSON("headers", got, want); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestGoReadReplayAndSealedTarget(t *testing.T) {
	o := startOracle(t)
	c := o.pairedCall("a", "commit", "", nil)
	var first struct {
		Headers [][2]string `json:"headers"`
		Body    []byte      `json:"body"`
	}
	var out Commit
	for i := 0; i < 2; i++ {
		ok, _, err := ReadPaired(t.Context(), c.Input, func(_ context.Context, p PreparedRead) (PairedResponse, error) {
			if i == 0 {
				o.must(t, map[string]any{"op": "respond", "account": "a", "kind": "commit", "acceptSignature": p.AcceptSignature}, &first)
			}
			// Mutating the caller's input during HTTP cannot retarget verification.
			c.Input["repo"] = o.accounts["b"].Repo
			return PairedResponse{Headers: first.Headers, Body: io.NopCloser(bytes.NewReader(first.Body)), Verify: true}, nil
		}, &out)
		if i == 0 && (!ok || err != nil) {
			t.Fatal(ok, err)
		}
		if i == 1 && (ok || !errors.Is(err, ErrVerification)) {
			t.Fatal("replay accepted", ok, err)
		}
		c.Input["repo"] = o.accounts["a"].Repo
	}
}

func TestGoReadSDKSwitch(t *testing.T) {
	t.Setenv("COMAIL_SPACES_READ_VERIFY", "sdk")
	o := startOracle(t)
	c := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	var got Commit
	ok, _, err := ReadPaired(t.Context(), c.Input, func(_ context.Context, p PreparedRead) (PairedResponse, error) {
		var reply struct {
			Headers [][2]string `json:"headers"`
			Body    []byte      `json:"body"`
		}
		o.must(t, map[string]any{"op": "respond", "account": "a", "kind": "commit", "acceptSignature": p.AcceptSignature}, &reply)
		return PairedResponse{Headers: reply.Headers, Body: io.NopCloser(bytes.NewReader(reply.Body)), Verify: true}, nil
	}, &got)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestGoReadCancelsBlockedBody(t *testing.T) {
	o := startOracle(t)
	c := o.pairedCall("a", "commit", "", nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	started := make(chan struct{})
	var once sync.Once
	body := &readStartedBody{ReadCloser: reader, started: func() { once.Do(func() { close(started) }) }}
	done := make(chan error, 1)
	go func() {
		var out Commit
		_, _, err := ReadPaired(ctx, c.Input, func(context.Context, PreparedRead) (PairedResponse, error) {
			return PairedResponse{Verify: true, Body: body}, nil
		}, &out)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("read did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrVerification) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation left the body blocked")
	}
}

type readStartedBody struct {
	io.ReadCloser
	started func()
}

func (b *readStartedBody) Read(p []byte) (int, error) { b.started(); return b.ReadCloser.Read(p) }

func TestGoReadPrepareRejectsNullTargets(t *testing.T) {
	o := startOracle(t)
	for _, field := range []string{"token", "audience", "repo", "space", "uri", "record"} {
		t.Run(field, func(t *testing.T) {
			c := o.pairedCall("a", "commit", "", nil)
			c.Input[field] = nil
			var out Commit
			ok, _, err := ReadPaired(t.Context(), c.Input, func(context.Context, PreparedRead) (PairedResponse, error) {
				t.Error("invalid input reached HTTP exchange")
				return PairedResponse{}, nil
			}, &out)
			if ok || !errors.Is(err, ErrVerification) {
				t.Fatal(ok, err)
			}
		})
	}
}

func TestGoReadUpstreamConsumerCases(t *testing.T) {
	o := startOracle(t)
	for _, variant := range []string{"star-type", "star-rev", "star-version", "star-omit", "star-add", "star-change", "star-order", "star-repeat", "star-path", "star-cbor", "star-nonmap", "star-meta-limit", "star-key-limit", "star-value-limit", "star-empty"} {
		t.Run(variant, func(t *testing.T) {
			c := o.verifyCall(t, "a", "repo", variant)
			want, accepted := referenceRead(t, o, c.Input, c.Body)
			got, err := verifyGoReadWithSDK(t.Context(), c.Input, c.Body)
			if accepted != (variant == "star-empty") {
				t.Fatal("unexpected SDK fixture result", accepted)
			}
			if (err == nil) != accepted {
				t.Fatalf("Go=%v SDK accepted=%v", err, accepted)
			}
			if accepted {
				if err := sameJSON("STAR", got, want); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	for _, kind := range []string{"commit", "repoOps", "record"} {
		c := o.verifyCall(t, "a", kind, "")
		for _, field := range []string{"ver", "repo", "space", "rev", "data", "cid", "uri", "value", "keyShare", "secret", "target-repo", "target-space", "target-uri"} {
			t.Run(kind+"/"+field, func(t *testing.T) {
				in := clone(c.Input)
				body := bytes.Clone(c.Body)
				if strings.HasPrefix(field, "target-") {
					in[strings.TrimPrefix(field, "target-")] = "different"
				} else if field == "keyShare" || field == "secret" {
					in[field] = "different"
				} else {
					var obj map[string]any
					json.Unmarshal(body, &obj)
					target := obj
					if kind != "record" {
						target = obj["commit"].(map[string]any)
					}
					if _, exists := target[field]; !exists {
						t.Skip("field not in this response")
					}
					switch field {
					case "ver":
						target[field] = 2
					case "data":
						target[field] = map[string]string{"$bytes": "AAAA"}
					case "value":
						target[field] = map[string]string{"text": "changed"}
					default:
						target[field] = "different"
					}
					body, _ = json.Marshal(obj)
				}
				want, accepted := referenceRead(t, o, in, body)
				got, err := verifyGoReadWithSDK(t.Context(), in, body)
				if (err == nil) != accepted {
					t.Fatalf("Go=%v SDK accepted=%v", err, accepted)
				}
				if accepted {
					if err := sameJSON("field", got, want); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestGoHPKEUpstreamVector(t *testing.T) {
	// kem.test.ts's export-only P-256 vector uses info="atproto-mac".
	decode := func(text string) []byte {
		out, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	enc := decode("04d804370b7e24b94749eb1dc8df6d4d4a5d75f9effad01739ebcad5c54a40d57aaa8b4190fc124dbde2e4f1e1d1b012a3bc4038157dc29b55533a932306d8d38d")
	private, err := ecdh.P256().NewPrivateKey(decode("62c3868357a464f8461d03aa0182c7cebcde841036aea7230ddc7339f1088346"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := hpke.NewDHKEMPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := hpke.NewRecipient(enc, key, hpke.HKDFSHA256(), hpke.ExportOnly(), []byte("atproto-mac"))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := recipient.Export("", 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret, decode("2060e0558d1b34c10086bc137f849bb79ba59fcdc30544418e35c9cd301f0d0d")) {
		t.Fatal("HPKE export differs from SDK vector")
	}
}

func TestGoReadRejectsInvalidKEM(t *testing.T) {
	o := startOracle(t)
	for _, kem := range []string{"did:key:nope", "did:key:zQ3shnh3Df2QjHkBSE5wNJbCvXftPtSd2bwiL6Ak7zc1KQJo6"} {
		c := o.pairedCall("a", "commit", "", nil)
		c.Input["kem"] = kem
		for _, run := range []func(context.Context, any, ReadExchange, any) (bool, io.ReadCloser, error){CallPaired, ReadPaired} {
			var output Commit
			ok, _, err := run(t.Context(), c.Input, func(context.Context, PreparedRead) (PairedResponse, error) {
				t.Error("invalid KEM reached HTTP")
				return PairedResponse{}, nil
			}, &output)
			if ok || !errors.Is(err, ErrVerification) {
				t.Fatal(ok, err)
			}
		}
	}
}

func TestGoReadKeepsLeaseTarget(t *testing.T) {
	o := startOracle(t)
	ctx, closeLease := WithLease(t.Context(), o.accounts["b"].Repo, o.accounts["b"].Space)
	defer closeLease()
	c := o.pairedCall("a", "commit", "", nil)
	var out Commit
	ok, _, err := ReadPaired(ctx, c.Input, func(context.Context, PreparedRead) (PairedResponse, error) {
		t.Error("foreign lease reached HTTP")
		return PairedResponse{}, nil
	}, &out)
	if ok || !errors.Is(err, ErrVerification) {
		t.Fatal(ok, err)
	}
}

func signedGoRecordValue(t testing.TB, o *workerOracle, c workerCall, value, encodedValue any) workerCall {
	t.Helper()
	encoded, err := encodeReadCBOR(encodedValue)
	if err != nil {
		t.Fatal(err)
	}
	recordCID, err := (cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: 0x12, MhLength: 32}).Sum(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	json.Unmarshal(c.Body, &obj)
	obj["value"] = value
	obj["cid"] = recordCID.String()
	c.Body, err = json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	c.Input = clone(c.Input)
	var headers [][2]string
	raw, _ := json.Marshal(c.Input["headers"])
	json.Unmarshal(raw, &headers)
	uriSF, _ := readSFString(obj["uri"].(string))
	cidSF, _ := readSFString(recordCID.String())
	for i, pair := range headers {
		if pair[0] == "atproto-space-record" {
			headers[i][1] = "uri=" + uriSF + ", cid=" + cidSF
		}
	}
	c.Input["headers"] = headers
	o.must(t, map[string]any{"op": "remac", "input": c.Input}, &headers)
	c.Input["headers"] = headers
	return c
}

func TestGoReadCIDLookalike(t *testing.T) {
	o := startOracle(t)
	c := signedGoRecordValue(t, o, o.verifyCall(t, "a", "record", ""), map[string]any{"/": "same", "bytes": "same"}, map[string]any{"/": "same", "bytes": "same"})
	_, accepted := referenceRead(t, o, c.Input, c.Body)
	_, err := verifyGoReadWithSDK(t.Context(), c.Input, c.Body)
	if accepted || err == nil {
		t.Fatalf("CID lookalike: Go=%v SDK accepted=%v", err, accepted)
	}
}

func TestGoReadKeepsResponseHeaderBudget(t *testing.T) {
	o := startOracle(t)
	c := o.verifyCall(t, "a", "commit", "")
	var headers [][2]string
	raw, _ := json.Marshal(c.Input["headers"])
	json.Unmarshal(raw, &headers)
	for i, pair := range headers {
		if pair[0] == "atproto-space-commit" {
			headers[i][1] += `, extension="` + strings.Repeat("x", 130300) + `"`
		}
	}
	c.Input["headers"] = headers
	o.must(t, map[string]any{"op": "remac", "input": c.Input}, &headers)
	c.Input["headers"] = headers
	responseLine, err := marshalLine(struct {
		Phase   string      `json:"phase"`
		Headers [][2]string `json:"headers"`
	}{"response", headers}, maxHeader)
	if err != nil {
		t.Fatal("fixture exceeds original paired header budget", len(responseLine))
	}
	want, accepted := referenceRead(t, o, c.Input, c.Body)
	if !accepted {
		t.Fatal("SDK rejected fixture")
	}
	got, err := verifyGoReadWithSDK(t.Context(), c.Input, c.Body)
	if err != nil {
		t.Fatal("SDK fallback reduced the response header budget", err)
	}
	if err := sameJSON("header budget", got, want); err != nil {
		t.Fatal(err)
	}
}
