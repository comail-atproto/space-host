package oauthclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/repository"
)

type cacheTestTransport func(*http.Request) (*http.Response, error)

func (f cacheTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type cacheTestBody struct {
	*strings.Reader
	closed bool
}

func (b *cacheTestBody) Close() error {
	b.closed = true
	return nil
}

const fixtureAuthServerMetadata = `{"issuer":"https://pds.example","authorization_endpoint":"https://pds.example/oauth/authorize","token_endpoint":"https://pds.example/oauth/token","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none","private_key_jwt"],"token_endpoint_auth_signing_alg_values_supported":["ES256"],"scopes_supported":["atproto"],"authorization_response_iss_parameter_supported":true,"require_pushed_authorization_requests":true,"pushed_authorization_request_endpoint":"https://pds.example/oauth/par","dpop_signing_alg_values_supported":["ES256"],"client_id_metadata_document_supported":true}`

func TestStartDetailedUsesIssuerAdvertisedByPDS(t *testing.T) {
	const pds = "https://pds.example"
	const issuer = "https://auth.example"
	store := &startAndCallbackAuthStore{}
	manager, err := New(Config{
		DID: testMemberDID, Origin: pds, SpaceKey: "mail", Resolver: fileTestResolver{},
		CallbackURL: "http://127.0.0.1:49153/oauth/callback",
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	tokenCalls, parCalls := 0, 0
	authMetadata := strings.ReplaceAll(fixtureAuthServerMetadata, pds, issuer)
	metadata := authMetadata
	transport := cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		status := http.StatusOK
		headers := make(http.Header)
		switch r.URL.String() {
		case pds + "/.well-known/oauth-protected-resource":
			body = `{"authorization_servers":["https://auth.example"]}`
		case issuer + "/.well-known/oauth-authorization-server":
			body = metadata
		case issuer + "/oauth/par":
			parCalls++
			body, status = `{"request_uri":"urn:synthetic:request","expires_in":90}`, http.StatusCreated
		case issuer + "/oauth/token":
			tokenCalls++
			headers.Set("DPoP-Nonce", "synthetic-auth-nonce")
			if r.Method != http.MethodPost || r.Header.Get("DPoP") == "" {
				t.Error("token request omitted POST or its proof")
			}
			body = `{"sub":"` + testMemberDID + `","scope":"` + strings.Join(manager.app.Config.Scopes, " ") + `","token_type":"DPoP","access_token":"synthetic-access","refresh_token":"synthetic-refresh"}`
		default:
			t.Fatalf("unexpected request: %s", r.URL)
		}
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	manager.app.Resolver.Client.Transport.(*metadataCacheTransport).base = cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != pds {
			t.Fatal("issuer request used the PDS transport")
		}
		return transport.RoundTrip(r)
	})
	manager.newIssuerClient = func(origin string) (*http.Client, error) {
		if origin != issuer {
			t.Fatalf("unexpected issuer: %s", origin)
		}
		return &http.Client{Transport: cacheTestTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme+"://"+r.URL.Host != issuer {
				t.Fatal("PDS request used the issuer transport")
			}
			return transport.RoundTrip(r)
		})}, nil
	}

	metadata = strings.ReplaceAll(authMetadata, issuer+"/oauth/authorize", pds+"/oauth/authorize")
	if _, err := manager.StartDetailed(t.Context()); !errors.Is(err, repository.ErrTarget) || parCalls != 0 {
		t.Fatalf("authorization outside the pinned issuer reached PAR or passed: calls=%d err=%v", parCalls, err)
	}
	metadata = authMetadata

	store.saveErr = errors.New("synthetic write failure")
	if started, err := manager.StartDetailed(t.Context()); !errors.Is(err, store.saveErr) || started.AuthorizationURL != "" {
		t.Fatalf("redirect with unsaved state: %v", err)
	}
	store.saveErr = nil
	started, err := manager.StartDetailed(t.Context())
	if err != nil || !strings.HasPrefix(started.AuthorizationURL, issuer+"/oauth/authorize?") {
		t.Fatalf("did not redirect to the PDS's authorization server: %v", err)
	}
	callback := url.Values{"state": {started.State}, "iss": {pds}, "code": {"synthetic-code"}}
	if _, err := manager.Finish(t.Context(), callback); !errors.Is(err, ErrInvalidCallback) || tokenCalls != 0 {
		t.Fatalf("wrong issuer reached token exchange or passed callback: calls=%d err=%v", tokenCalls, err)
	}
	callback.Set("iss", issuer)
	session, err := manager.Finish(t.Context(), callback)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearSessionSecrets(session)
	if session.Data.HostURL != pds || session.Data.AccountDID.String() != testMemberDID || tokenCalls != 1 {
		t.Fatal("callback lost the exact account or PDS binding")
	}
	resumed, err := manager.Resume(t.Context(), session.Data.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearSessionSecrets(resumed)
	doer, err := manager.sessionDoer(resumed)
	if err != nil {
		t.Fatal(err)
	}
	if err := doer.refreshSteadySession(t.Context()); err != nil || tokenCalls != 2 {
		t.Fatalf("resumed session did not refresh at the saved issuer: calls=%d err=%v", tokenCalls, err)
	}
	const endpoint = "com.atproto.space.getSpace"
	wrongPDS, err := http.NewRequestWithContext(t.Context(), http.MethodGet, issuer+"/xrpc/"+endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := doer.Do(t.Context(), wrongPDS, endpoint); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("PDS request escaped the account's PDS: %v", err)
	}
}

func TestStartDetailedCachesMetadataUntilExpiry(t *testing.T) {
	const origin = "https://pds.example"
	manager, err := New(Config{
		DID: testMemberDID, Origin: origin, SpaceKey: "mail", Resolver: fileTestResolver{},
		CallbackURL: "http://127.0.0.1:49153/oauth/callback",
	}, &testAuthStore{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	manager.now = func() time.Time { return now }
	metadata := fixtureAuthServerMetadata
	calls := make(map[string]int)
	base := cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		calls[r.URL.Path]++
		body, status := "", http.StatusOK
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			body = `{"authorization_servers":["https://pds.example"]}`
		case "/.well-known/oauth-authorization-server":
			body = metadata
		case "/oauth/par":
			if r.Method != http.MethodPost || r.Header.Get("DPoP") == "" {
				t.Error("PAR omitted its method or DPoP proof")
			}
			body, status = `{"request_uri":"urn:synthetic:request","expires_in":90}`, http.StatusCreated
		default:
			t.Errorf("unexpected request: %s", r.URL)
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	manager.app.Resolver.Client.Transport.(*metadataCacheTransport).base = base
	manager.app.Client.Transport = base
	var previousState string
	for i, elapsed := range []time.Duration{0, 5*time.Minute - time.Nanosecond, time.Nanosecond} {
		now = now.Add(elapsed)
		started, err := manager.StartDetailed(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if started.State == "" || started.State == previousState {
			t.Fatal("sign-in reused OAuth state")
		}
		previousState = started.State
		want := 1
		if i == 2 {
			want = 2
		}
		for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"} {
			if calls[path] != want {
				t.Fatalf("%s fetched %d times, want %d", path, calls[path], want)
			}
		}
		if calls["/oauth/par"] != i+1 {
			t.Fatalf("PAR requests = %d, want %d", calls["/oauth/par"], i+1)
		}
	}
	now = now.Add(5 * time.Minute)
	metadata = `{"issuer":"https://other.example"}`
	for range 2 {
		if _, err := manager.StartDetailed(t.Context()); !errors.Is(err, oauth.ErrInvalidAuthServerMetadata) {
			t.Fatalf("invalid metadata was accepted: %v", err)
		}
	}
	if calls["/.well-known/oauth-authorization-server"] != 3 || calls["/oauth/par"] != 3 {
		t.Fatalf("cached invalid metadata bypassed validation: %v", calls)
	}
}

func TestMetadataCacheOnlyCachesExactMetadataGETs(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		status, size, want int
	}{
		{"protected resource", "GET", "/.well-known/oauth-protected-resource", 200, 32, 1},
		{"authorization server", "GET", "/.well-known/oauth-authorization-server", 200, 64 << 10, 1},
		{"PAR", "POST", "/oauth/par", 200, 32, 2},
		{"token", "POST", "/oauth/token", 200, 32, 2},
		{"other GET", "GET", "/oauth/token", 200, 32, 2},
		{"POST metadata", "POST", "/.well-known/oauth-protected-resource", 200, 32, 2},
		{"HEAD metadata", "HEAD", "/.well-known/oauth-protected-resource", 200, 32, 2},
		{"path suffix", "GET", "/.well-known/oauth-protected-resource/other", 200, 32, 2},
		{"escaped path", "GET", "/.well-known/%6fauth-protected-resource", 200, 32, 2},
		{"error", "GET", "/.well-known/oauth-protected-resource", 503, 32, 2},
		{"other success", "GET", "/.well-known/oauth-protected-resource", 201, 32, 2},
		{"oversized", "GET", "/.well-known/oauth-protected-resource", 200, (64 << 10) + 1, 2},
		{"large body", "GET", "/.well-known/oauth-protected-resource", 200, 128 << 10, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			payload := strings.Repeat("x", tc.size)
			cache := &metadataCacheTransport{now: time.Now, base: cacheTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(payload)), Request: r}, nil
			})}
			for range 2 {
				r, _ := http.NewRequestWithContext(t.Context(), tc.method, "https://pds.example"+tc.path, nil)
				response, err := cache.RoundTrip(r)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || string(body) != payload || response.Request != r || response.Header.Get("Content-Type") != "application/json" {
					t.Fatalf("response changed: bytes=%d error=%v", len(body), err)
				}
				response.Header.Set("Content-Type", "changed")
			}
			if calls != tc.want {
				t.Fatalf("requests = %d, want %d", calls, tc.want)
			}
		})
	}
}

func TestMetadataCacheKeysUseExactURLs(t *testing.T) {
	calls := 0
	cache := &metadataCacheTransport{now: time.Now, base: cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(r.URL.String())), Request: r}, nil
	})}
	for range 2 {
		for _, url := range []string{
			"https://one.example/.well-known/oauth-protected-resource",
			"https://two.example/.well-known/oauth-protected-resource",
			"https://one.example:443/.well-known/oauth-protected-resource",
			"https://one.example/.well-known/oauth-protected-resource?v=1",
		} {
			r, _ := http.NewRequestWithContext(t.Context(), "GET", url, nil)
			response, err := cache.RoundTrip(r)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || string(body) != url {
				t.Fatalf("response for %s = %q, %v", url, body, err)
			}
		}
	}
	if calls != 4 {
		t.Fatalf("requests = %d, want 4", calls)
	}
}

type startAndCallbackAuthStore struct {
	callbackAuthStore
	saveErr error
}

func (s *startAndCallbackAuthStore) SaveAuthRequestInfo(_ context.Context, info oauth.AuthRequestData) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	s.request = info
	return nil
}
