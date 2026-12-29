package fileapi

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// ReadSigned returns the JSON body of a POST that Inbox signed for this member,
// audience and exact request. On a refusal it returns a status and error code.
func ReadSigned(w http.ResponseWriter, r *http.Request, config HandlerConfig, key ed25519.PublicKey, audience string, limit int64, now time.Time) ([]byte, int, string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		return nil, http.StatusNotFound, "not_found"
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return nil, http.StatusMethodNotAllowed, "method_not_allowed"
	}
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest, valid := "", false
	if bearer && len(r.Header.Values("Authorization")) == 1 && len(r.Header.Values("Origin")) == 0 {
		digest, valid = VerifyAssertion(config, key, audience, token, r.Method, r.RequestURI, now)
	}
	if !valid {
		return nil, http.StatusUnauthorized, "unauthorized"
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Body == nil {
		return nil, http.StatusBadRequest, "invalid_request"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, http.StatusBadRequest, "invalid_request"
	}
	if int64(len(body)) > limit {
		return nil, http.StatusRequestEntityTooLarge, "too_large"
	}
	actual := sha256.Sum256(body)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(actual[:])), []byte(digest)) != 1 {
		return nil, http.StatusUnauthorized, "unauthorized"
	}
	return body, 0, ""
}
