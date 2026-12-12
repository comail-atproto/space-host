package spacesdk

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"os"
	"strings"
)

// SignRequest uses the paired reader's signer for common request headers.
// Alternate header encodings and leased calls keep the original SDK path.
// COMAIL_SPACES_READ_VERIFY=sdk selects SDK signing as well as verification.
func SignRequest(ctx context.Context, key []byte, token, audience string) (headers map[string]string, err error) {
	if ctx == nil {
		return nil, ErrVerification
	}
	defer func() {
		if err != nil {
			endFailedLease(ctx)
		}
	}()
	if ctx.Err() != nil {
		return nil, ErrVerification
	}
	input := map[string]any{"action": "sign", "key": key, "token": token, "audience": audience}
	if _, err := marshalLine(callHeader{Phase: "call", Input: input}, maxHeader); err != nil {
		return nil, ErrVerification
	}
	_, leased := ctx.Value(leaseKey{}).(*isolateLease)
	if !leased && os.Getenv("COMAIL_SPACES_READ_VERIFY") != "sdk" {
		if headers, err := goRequestHeaders(key, token, audience); err == nil {
			if ctx.Err() != nil {
				return nil, ErrVerification
			}
			return headers, nil
		}
	}
	err = Call(ctx, input, nil, &headers)
	return headers, err
}

func goRequestHeaders(rawKey []byte, token, audience string) (map[string]string, error) {
	if _, ok := readSFString(token + audience); !ok {
		return nil, ErrVerification
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), rawKey)
	if err != nil {
		return nil, ErrVerification
	}
	const params = `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
	authorization := "Atproto-Space-Credential " + token
	base := `"authorization": ` + strings.TrimSpace(authorization) + "\n" + `"atproto-space-audience": ` + strings.TrimSpace(audience) + "\n" + `"@signature-params": ` + params
	digest := sha256.Sum256([]byte(base))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, ErrVerification
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		s.Sub(key.Params().N, s)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return map[string]string{"authorization": authorization, "atproto-space-audience": audience, "signature-input": "sig=" + params, "signature": "sig=:" + base64.StdEncoding.EncodeToString(sig) + ":"}, nil
}
