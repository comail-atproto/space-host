package oauthcompat

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Transport adapts OAuth form requests and nonce challenges for Indigo.
// It preserves the underlying client's origin, redirect, and TLS controls.
type Transport struct {
	Base              http.RoundTripper
	PublicGroupWriter bool
}

func (t Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	// Indigo encodes absent client assertion fields as empty form values.
	// Group hosts require public clients to omit them, including on nonce retries.
	if t.PublicGroupWriter && request.Method == http.MethodPost && request.Header.Get("Content-Type") == "application/x-www-form-urlencoded" {
		formRequest := request.Clone(request.Context())
		err := formRequest.ParseForm()
		if request.Body != nil {
			_ = request.Body.Close()
		}
		if err != nil {
			return nil, err
		}
		form := formRequest.PostForm
		for _, name := range []string{"client_assertion", "client_assertion_type"} {
			if values := form[name]; len(values) == 1 && values[0] == "" {
				form.Del(name)
			}
		}
		body := form.Encode()
		formRequest.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }
		formRequest.Body, _ = formRequest.GetBody()
		formRequest.ContentLength = int64(len(body))
		request = formRequest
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
