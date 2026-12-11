package spacesdk

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

// ReadPaired uses Go for the common response format. Set
// COMAIL_SPACES_READ_VERIFY=sdk to keep preparation and verification in the SDK.
// CallPaired remains the SDK reference for other encodings and failed fast checks.
func ReadPaired(ctx context.Context, input any, exchange ReadExchange, output any) (verified bool, retained io.ReadCloser, err error) {
	if ctx == nil || exchange == nil || output == nil {
		return false, nil, ErrVerification
	}
	if os.Getenv("COMAIL_SPACES_READ_VERIFY") == "sdk" {
		return CallPaired(ctx, input, exchange, output)
	}
	prepared, sealed, prepErr := prepareGoRead(input)
	if prepErr != nil {
		return CallPaired(ctx, input, exchange, output)
	}
	// Go has no isolate state to reuse. End any credential-validation isolate
	// before proceeding, while preserving the lease's configured target check.
	if l, ok := ctx.Value(leaseKey{}).(*isolateLease); ok {
		l.mu.Lock()
		wrong := l.repo == "" || l.space == "" || sealed["repo"] != l.repo || sealed["space"] != l.space || prepared.Headers["atproto-space-audience"] != l.repo
		l.mu.Unlock()
		l.close(!wrong)
		if wrong {
			return false, nil, ErrVerification
		}
	}
	defer func() {
		if err != nil {
			endFailedLease(ctx)
		}
	}()
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	transferred := false
	defer func() {
		if !transferred {
			cancel()
		}
	}()
	if callCtx.Err() != nil {
		return false, nil, ErrVerification
	}
	response, err := exchange(callCtx, prepared)
	if response.Body != nil {
		defer func() {
			if !transferred {
				_ = response.Body.Close()
			}
		}()
	}
	if callCtx.Err() != nil {
		return false, nil, ErrVerification
	}
	if err != nil {
		return false, nil, err
	}
	if !response.Verify {
		if response.Body != nil {
			transferred = true
			return false, &cancelOnCloseBody{ReadCloser: response.Body, cancel: cancel}, nil
		}
		return false, nil, nil
	}
	if response.Body == nil {
		return false, nil, ErrVerification
	}
	stopClose := context.AfterFunc(callCtx, func() { _ = response.Body.Close() })
	defer stopClose()
	if _, err := marshalLine(struct {
		Phase   string      `json:"phase"`
		Headers [][2]string `json:"headers"`
	}{Phase: "response", Headers: response.Headers}, maxHeader); err != nil {
		return false, nil, ErrVerification
	}
	sealed["headers"] = response.Headers
	// STAR keeps bounded streaming input and original-byte SDK replay.
	if sealed["action"] == "repo" {
		err = readGoRepoWithSDK(callCtx, sealed, response.Body, output)
		return err == nil, nil, err
	}
	limit := 2 << 20
	if sealed["action"] == "commit" {
		limit = 64 << 10
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, int64(limit+1)))
	if readErr != nil || len(wire) > limit || callCtx.Err() != nil {
		return false, nil, ErrVerification
	}
	result, err := verifyGoReadWithSDK(callCtx, sealed, wire)
	if err != nil || json.Unmarshal(result, output) != nil || callCtx.Err() != nil {
		return false, nil, ErrVerification
	}
	return true, nil, nil
}

func prepareGoRead(input any) (PreparedRead, map[string]any, error) {
	raw, err := marshalLine(input, maxHeader-32)
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	for name := range fields {
		switch name {
		case "action", "readAction", "key", "token", "audience", "kem", "repo", "space", "uri", "record":
		default:
			return PreparedRead{}, nil, ErrVerification
		}
	}
	for _, name := range []string{"token", "audience", "repo", "space"} {
		if _, ok := fields[name].(string); !ok {
			return PreparedRead{}, nil, ErrVerification
		}
	}
	for _, name := range []string{"uri", "record"} {
		if value, exists := fields[name]; exists && value == nil {
			return PreparedRead{}, nil, ErrVerification
		}
	}
	var in struct {
		Action     string  `json:"action"`
		ReadAction string  `json:"readAction"`
		Key        []byte  `json:"key"`
		Token      string  `json:"token"`
		Audience   string  `json:"audience"`
		KEM        string  `json:"kem"`
		Repo       string  `json:"repo"`
		Space      string  `json:"space"`
		URI        *string `json:"uri"`
		Record     *bool   `json:"record"`
	}
	if decodeStrict(raw, &in) != nil || in.Action != "prepareRead" || strings.ContainsAny(in.Token, "\r\n") ||
		(in.ReadAction != "commit" && in.ReadAction != "record" && in.ReadAction != "repoOps" && in.ReadAction != "repo") ||
		(in.ReadAction == "record" && (in.URI == nil || *in.URI == "")) || (in.ReadAction != "record" && in.URI != nil) ||
		(in.Record != nil && *in.Record != (in.ReadAction == "record")) {
		return PreparedRead{}, nil, ErrVerification
	}
	if _, ok := readSFString(in.Token + in.Audience); !ok {
		return PreparedRead{}, nil, ErrVerification
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), in.Key)
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	author, err := atcrypto.ParsePublicDIDKey(in.KEM)
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	p256, ok := author.(*atcrypto.PublicKeyP256)
	if !ok {
		return PreparedRead{}, nil, ErrVerification
	}
	recipient, err := ecdh.P256().NewPublicKey(p256.UncompressedBytes())
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	hpkeKey, err := hpke.NewDHKEMPublicKey(recipient)
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	enc, sender, err := hpke.NewSender(hpkeKey, hpke.HKDFSHA256(), hpke.ExportOnly(), []byte("atproto-mac"))
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	secret, err := sender.Export("", 32)
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	defer clear(secret)
	pub, err := atcrypto.ParsePublicUncompressedBytesP256(enc)
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	share := pub.DIDKey()
	const params = `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
	authorization := "Atproto-Space-Credential " + in.Token
	base := `"authorization": ` + strings.TrimSpace(authorization) + "\n" + `"atproto-space-audience": ` + strings.TrimSpace(in.Audience) + "\n" + `"@signature-params": ` + params
	digest := sha256.Sum256([]byte(base))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return PreparedRead{}, nil, ErrVerification
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		s.Sub(key.Params().N, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	profile := "atproto-space-commit"
	if in.ReadAction == "record" {
		profile = "atproto-space-record"
	}
	accept := `mac=("` + profile + `";sf);keyid="` + share + `";tag="` + profile + `"`
	sealed := map[string]any{"action": in.ReadAction, "repo": in.Repo, "space": in.Space, "keyShare": share, "secret": base64.StdEncoding.EncodeToString(secret)}
	if in.URI != nil {
		sealed["uri"] = *in.URI
	}
	return PreparedRead{Phase: "prepared", Headers: map[string]string{"authorization": authorization, "atproto-space-audience": in.Audience, "signature-input": "sig=" + params, "signature": "sig=:" + base64.StdEncoding.EncodeToString(sig) + ":"}, AcceptSignature: accept}, sealed, nil
}

func verifyGoReadWithSDK(ctx context.Context, input map[string]any, body []byte) (json.RawMessage, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrVerification
	}
	if input["action"] == "repo" {
		var result json.RawMessage
		err := readGoRepoWithSDK(ctx, input, bytes.NewReader(body), &result)
		return result, err
	}
	if result, ok := verifyGoRead(input, body); ok {
		return result, nil
	}
	var result json.RawMessage
	err := callReadSDK(ctx, input, bytes.NewReader(body), &result)
	return result, err
}

// Keep the response header budget separate from the sealed target and secret,
// as in CallPaired. Combining them in one Call header would reject responses
// near the existing 128 KiB limit. The body remains streamed for STAR.
func callReadSDK(ctx context.Context, input map[string]any, body io.Reader, output any) error {
	if _, err := marshalLine(struct {
		Phase   string `json:"phase"`
		Headers any    `json:"headers"`
	}{Phase: "response", Headers: input["headers"]}, maxHeader); err != nil {
		return ErrVerification
	}
	prefix, err := marshalLine(input["headers"], maxHeader)
	if err != nil {
		return ErrVerification
	}
	sealed := make(map[string]any, len(input))
	for name, value := range input {
		if name != "headers" {
			sealed[name] = value
		}
	}
	sealed["readAction"] = input["action"]
	sealed["action"] = "readResponse"
	return Call(ctx, sealed, io.MultiReader(bytes.NewReader(prefix), body), output)
}
