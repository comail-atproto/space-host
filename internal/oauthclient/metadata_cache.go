package oauthclient

import (
	"bytes"
	"io"
	"net/http"
	"sync"
	"time"
)

const maxMetadataBytes = 64 << 10

// metadataCacheTransport caches successful OAuth discovery GET responses at
// the two well-known URLs. Requests for other paths use the underlying transport
// directly. Responses that exceed maxMetadataBytes pass through in full.
type metadataCacheTransport struct {
	base    http.RoundTripper
	now     func() time.Time
	mu      sync.Mutex
	entries map[string]metadataCacheEntry
}

type metadataCacheEntry struct {
	response http.Response
	body     []byte
	expires  time.Time
}

func (t *metadataCacheTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	path := request.URL.EscapedPath()
	if request.Method != http.MethodGet || (path != "/.well-known/oauth-protected-resource" && path != "/.well-known/oauth-authorization-server") {
		return t.base.RoundTrip(request)
	}
	key := request.URL.String()
	t.mu.Lock()
	entry, ok := t.entries[key]
	t.mu.Unlock()
	if ok && t.now().Before(entry.expires) {
		response := entry.response
		response.Header = entry.response.Header.Clone()
		response.Trailer = entry.response.Trailer.Clone()
		response.Request = request
		response.Body = io.NopCloser(bytes.NewReader(entry.body))
		return &response, nil
	}
	response, err := t.base.RoundTrip(request)
	if err != nil || response.StatusCode != http.StatusOK {
		return response, err
	}
	original := response.Body
	body, err := io.ReadAll(io.LimitReader(original, maxMetadataBytes+1))
	if err != nil {
		_ = original.Close()
		return nil, err
	}
	if len(body) > maxMetadataBytes {
		response.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), original), original}
		return response, nil
	}
	_ = original.Close()
	entry = metadataCacheEntry{response: *response, body: body, expires: t.now().Add(5 * time.Minute)}
	entry.response.Header = response.Header.Clone()
	entry.response.Trailer = response.Trailer.Clone()
	entry.response.Body, entry.response.Request = nil, nil
	t.mu.Lock()
	if t.entries == nil {
		t.entries = make(map[string]metadataCacheEntry)
	}
	for url, cached := range t.entries {
		if !t.now().Before(cached.expires) {
			delete(t.entries, url)
		}
	}
	t.entries[key] = entry
	t.mu.Unlock()
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}
