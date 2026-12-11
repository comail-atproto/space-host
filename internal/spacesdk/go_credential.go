package spacesdk

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

// VerifyCredential accepts the SDK's common credential profile in Go. Every
// unsupported shape or failed check uses the unmodified SDK with original input.
// COMAIL_SPACES_READ_VERIFY=sdk also selects SDK credential validation.
func VerifyCredential(ctx context.Context, input any, output any) error {
	if ctx == nil || ctx.Err() != nil || output == nil {
		return ErrVerification
	}
	raw, err := marshalLine(input, maxHeader-32)
	if err != nil {
		return ErrVerification
	}
	var sealed map[string]any
	if json.Unmarshal(raw, &sealed) != nil {
		return ErrVerification
	}
	if os.Getenv("COMAIL_SPACES_READ_VERIFY") != "sdk" {
		if result, ok := verifyGoCredential(sealed); ok {
			if l, ok := ctx.Value(leaseKey{}).(*isolateLease); ok {
				l.mu.Lock()
				wrong := !l.ended && (l.repo == "" || l.space == "" || sealed["space"] != l.space || l.closing.Load() || l.ctx.Err() != nil)
				l.mu.Unlock()
				if wrong {
					return Call(ctx, sealed, nil, output)
				}
				l.close(true)
			}
			if ctx.Err() != nil || json.Unmarshal(result, output) != nil {
				return ErrVerification
			}
			return nil
		}
	}
	return Call(ctx, sealed, nil, output)
}

func verifyGoCredential(in map[string]any) (json.RawMessage, bool) {
	if in["action"] != "credential" {
		return nil, false
	}
	for k := range in {
		switch k {
		case "action", "token", "issuer", "space", "keyID", "signingKey", "freshKey", "now":
		default:
			return nil, false
		}
	}
	token, ok := in["token"].(string)
	if !ok {
		return nil, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	_, header, ok := credentialPart(parts[0])
	if !ok || len(header) != 3 {
		return nil, false
	}
	payloadBytes, payload, ok := credentialPart(parts[1])
	if !ok || len(payload) != 6 {
		return nil, false
	}
	if header["alg"] != "ES256" && header["alg"] != "ES256K" {
		return nil, false
	}
	if header["typ"] != "atproto-space-credential+jwt" || header["kid"] != "#atproto" {
		return nil, false
	}
	for k := range header {
		if k != "alg" && k != "typ" && k != "kid" {
			return nil, false
		}
	}
	for k := range payload {
		switch k {
		case "iss", "sub", "iat", "exp", "jti", "cnf":
		default:
			return nil, false
		}
	}
	issuer, ok := payload["iss"].(string)
	if !ok || issuer == "" || issuer != in["issuer"] {
		return nil, false
	}
	sub, ok := payload["sub"].(string)
	if !ok || sub == "" || sub != in["space"] {
		return nil, false
	}
	jti, ok := payload["jti"].(string)
	if !ok || jti == "" {
		return nil, false
	}
	cnf, ok := payload["cnf"].(map[string]any)
	if !ok || len(cnf) != 1 {
		return nil, false
	}
	kid, ok := cnf["kid"].(string)
	if !ok || kid != in["keyID"] || !validStarDID(kid) {
		return nil, false
	}
	iat, ok := credentialInteger(payload["iat"])
	if !ok || iat < 0 {
		return nil, false
	}
	exp, ok := credentialInteger(payload["exp"])
	if !ok || exp <= iat || exp-iat > 3600 {
		return nil, false
	}
	now := math.Floor(float64(time.Now().UnixMilli()) / 1000)
	if value, exists := in["now"]; exists {
		millis, ok := value.(float64)
		if !ok || math.IsNaN(millis) || math.IsInf(millis, 0) {
			return nil, false
		}
		now = math.Floor(millis / 1000)
	}
	if float64(iat) > now+5 || now-5 >= float64(exp) {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sig) != 64 || base64.RawURLEncoding.EncodeToString(sig) != parts[2] {
		return nil, false
	}
	keyText, ok := in["signingKey"].(string)
	if !ok {
		return nil, false
	}
	key, ok := credentialKey(keyText, header["alg"])
	if !ok {
		return nil, false
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if key.HashAndVerify(signingInput, sig) != nil {
		freshText, ok := in["freshKey"].(string)
		if !ok || freshText == keyText {
			return nil, false
		}
		fresh, ok := credentialKey(freshText, header["alg"])
		if !ok || fresh.HashAndVerify(signingInput, sig) != nil {
			return nil, false
		}
	}
	return payloadBytes, true
}

func credentialPart(part string) ([]byte, map[string]any, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(part)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != part || !utf8.Valid(raw) || bytes.Contains(raw, []byte(`\u`)) || !json.Valid(raw) {
		return nil, nil, false
	}
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&fields) != nil || fields == nil {
		return nil, nil, false
	}
	return raw, fields, true
}

func credentialInteger(value any) (int64, bool) {
	num, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseFloat(string(num), 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || math.Abs(n) > 9007199254740991 {
		return 0, false
	}
	return int64(n), true
}

func credentialKey(text string, alg any) (atcrypto.PublicKey, bool) {
	key, err := atcrypto.ParsePublicDIDKey(text)
	if err != nil {
		return nil, false
	}
	switch key.(type) {
	case *atcrypto.PublicKeyP256:
		if alg != "ES256" {
			return nil, false
		}
	case *atcrypto.PublicKeyK256:
		if alg != "ES256K" {
			return nil, false
		}
	default:
		return nil, false
	}
	return key, true
}
