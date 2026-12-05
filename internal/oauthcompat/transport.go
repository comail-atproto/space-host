package oauthcompat

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Transport adapts explicit nonce challenges to the statuses recognized by Indigo.
// It preserves the underlying client's origin, redirect, and TLS controls.
type Transport struct{ Base http.RoundTripper }

func (t Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	response, err := base.RoundTrip(request)
	if err != nil || response == nil || request.Header.Get("DPoP") == "" || response.StatusCode < 400 || response.StatusCode >= 500 {
		return response, err
	}
	nonces := response.Header.Values("DPoP-Nonce")
	if len(nonces) != 1 || nonces[0] == "" || len(nonces[0]) > 1024 || strings.ContainsAny(nonces[0], " \t\r\n,") {
		return response, nil
	}
	if strings.HasPrefix(request.Header.Get("Authorization"), "DPoP ") {
		if strings.Contains(response.Header.Get("WWW-Authenticate"), `error="use_dpop_nonce"`) {
			// Temporary 401 rewrite until Indigo handles all 4xx nonce challenges: https://github.com/bluesky-social/atproto-website/pull/791.
			response.StatusCode = http.StatusUnauthorized
			response.Status = "401 Unauthorized"
		}
		return response, nil
	}
	if response.StatusCode == http.StatusBadRequest || response.Body == nil {
		return response, nil
	}
	// Inspect only a bounded OAuth error body, and preserve it for Indigo or callers.
	original := response.Body
	payload, readErr := io.ReadAll(io.LimitReader(original, 65537))
	if readErr != nil {
		_ = original.Close()
		return nil, readErr
	}
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(payload), original), original}
	var failure struct {
		Error string `json:"error"`
	}
	if len(payload) <= 65536 && json.Unmarshal(payload, &failure) == nil && failure.Error == "use_dpop_nonce" {
		response.StatusCode = http.StatusBadRequest
		response.Status = "400 Bad Request"
	}
	return response, nil
}
