package spacecredential

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestDIDWebResolverPinsWellKnownDocumentWithoutHandle(t *testing.T) {
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	did := syntax.DID("did:web:mail.example.com")
	requests := 0
	plc := httptest.NewServer(http.NotFoundHandler())
	defer plc.Close()
	resolver, err := NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	resolver.webClientFactory = func(origin string) (*http.Client, string, error) {
		if origin != "https://mail.example.com" {
			t.Fatalf("did:web origin = %q", origin)
		}
		return &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			requests++
			if request.URL.String() != "https://mail.example.com/.well-known/did.json" {
				t.Fatalf("did:web request = %q", request.URL.String())
			}
			body, _ := json.Marshal(testDIDDocument(did.String(), public.Multibase(), "https://pds.example.com", ""))
			return &http.Response{
				StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body))),
				Header: make(http.Header), Request: request,
			}, nil
		})}, origin, nil
	}

	host, resolved, err := resolver.ResolveRepoSource(context.Background(), did, false)
	if err != nil || host != "https://pds.example.com" || !resolved.Equal(public) {
		t.Fatalf("repo host=%q key=%v error=%v", host, resolved, err)
	}
	if _, _, err := resolver.ResolveRepoSource(context.Background(), did, false); err != nil || requests != 1 {
		t.Fatalf("cached did:web requests=%d error=%v", requests, err)
	}
}

func TestDIDWebResolverRejectsNonHostnameIdentifiersAndEscapedOrigins(t *testing.T) {
	plc := httptest.NewServer(http.NotFoundHandler())
	defer plc.Close()
	resolver, err := NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	resolver.webClientFactory = func(string) (*http.Client, string, error) {
		return nil, "", errors.New("network must not be reached")
	}
	for _, raw := range []string{
		"did:web:localhost",
		"did:web:127.0.0.1",
		"did:web:example.com:path",
		"did:web:example.com%3A443",
		"did:web:EXAMPLE.com",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := resolver.ResolveSpaceHost(context.Background(), syntax.DID(raw), false); err == nil || strings.Contains(err.Error(), "network must not be reached") {
				t.Fatalf("unsafe did:web result = %v", err)
			}
		})
	}
}

func TestPLCResolverPinsDIDKeyHostAndForceRefresh(t *testing.T) {
	first, _ := atcrypto.GeneratePrivateKeyP256()
	second, _ := atcrypto.GeneratePrivateKeyP256()
	firstPublic, _ := first.PublicKey()
	secondPublic, _ := second.PublicKey()
	current := firstPublic
	requests := 0
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requests++
		if request.URL.Path != "/"+testSpaceDID {
			t.Errorf("PLC path = %q", request.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(testDIDDocument(testSpaceDID, current.Multibase(), server.URL, ""))
	}))
	defer server.Close()
	resolver, err := NewPLCSigningKeyResolver(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	did := syntax.DID(testSpaceDID)
	key, err := resolver.ResolveCredentialKey(context.Background(), did, "#atproto", false)
	if err != nil || !key.Equal(firstPublic) {
		t.Fatalf("initial key = %v, error = %v", key, err)
	}
	host, err := resolver.ResolveSpaceHost(context.Background(), did, false)
	if err != nil || host != server.URL || requests != 1 {
		t.Fatalf("host=%q requests=%d error=%v", host, requests, err)
	}
	current = secondPublic
	key, err = resolver.ResolveCredentialKey(context.Background(), did, "#atproto", true)
	if err != nil || !key.Equal(secondPublic) || requests != 2 {
		t.Fatalf("rotated key=%v requests=%d error=%v", key, requests, err)
	}
}

func TestPLCResolverRejectsMismatchOversizeRedirectAndUnsupportedKey(t *testing.T) {
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	tests := []struct {
		name    string
		handler http.HandlerFunc
		check   func(*PLCSigningKeyResolver) error
	}{
		{
			name: "wrong document DID",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(testDIDDocument("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", public.Multibase(), "https://spaces.example", ""))
			},
			check: func(r *PLCSigningKeyResolver) error {
				_, err := r.ResolveSpaceHost(context.Background(), syntax.DID(testSpaceDID), false)
				return err
			},
		},
		{
			name: "oversized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("x", maxDIDDocumentBytes+1)))
			},
			check: func(r *PLCSigningKeyResolver) error {
				_, err := r.ResolveSpaceHost(context.Background(), syntax.DID(testSpaceDID), false)
				return err
			},
		},
		{
			name: "redirect",
			handler: func(w http.ResponseWriter, request *http.Request) {
				http.Redirect(w, request, "https://example.com/escape", http.StatusFound)
			},
			check: func(r *PLCSigningKeyResolver) error {
				_, err := r.ResolveSpaceHost(context.Background(), syntax.DID(testSpaceDID), false)
				return err
			},
		},
		{
			name: "unsupported credential key",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(testDIDDocument(testSpaceDID, public.Multibase(), "https://spaces.example", public.Multibase()))
			},
			check: func(r *PLCSigningKeyResolver) error {
				_, err := r.ResolveCredentialKey(context.Background(), syntax.DID(testSpaceDID), "#atproto_space", false)
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(test.handler)
			defer server.Close()
			resolver, err := NewPLCSigningKeyResolver(server.URL, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := test.check(resolver); err == nil {
				t.Fatal("expected resolver rejection")
			}
		})
	}
}

func TestPLCResolverUsesGeneralAtprotoKeyForRepoCommit(t *testing.T) {
	general, _ := atcrypto.GeneratePrivateKeyP256()
	dedicated, _ := atcrypto.GeneratePrivateKeyP256()
	generalPublic, _ := general.PublicKey()
	dedicatedPublic, _ := dedicated.PublicKey()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(testDIDDocument(
			testSpaceDID, generalPublic.Multibase(), "https://spaces.example", dedicatedPublic.Multibase(),
		))
	}))
	defer server.Close()
	resolver, err := NewPLCSigningKeyResolver(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	host, key, err := resolver.ResolveRepoSource(context.Background(), syntax.DID(testSpaceDID), false)
	if err != nil || host != "https://spaces.example" || !key.Equal(generalPublic) {
		t.Fatalf("repo host=%q key=%v error=%v", host, key, err)
	}
	if key, err := resolver.ResolveCredentialKey(context.Background(), syntax.DID(testSpaceDID), "#atproto", false); err != nil || !key.Equal(generalPublic) {
		t.Fatal("stock credentials must use the general atproto key")
	}
}

func testDIDDocument(did, atprotoKey, pds, spaceKey string) map[string]any {
	methods := []map[string]string{{
		"id": did + "#atproto", "type": "Multikey", "controller": did,
		"publicKeyMultibase": atprotoKey,
	}}
	if spaceKey != "" {
		methods = append(methods, map[string]string{
			"id": did + "#atproto_space", "type": "Multikey", "controller": did,
			"publicKeyMultibase": spaceKey,
		})
	}
	return map[string]any{
		"id": did, "verificationMethod": methods,
		"service": []map[string]string{{
			"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds,
		}},
	}
}

func TestPLCResolverReusesUnforcedLookupForTwoMinutes(t *testing.T) {
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	requests := 0
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		_ = json.NewEncoder(w).Encode(testDIDDocument(testSpaceDID, public.Multibase(), server.URL, ""))
	}))
	defer server.Close()
	resolver, err := NewPLCSigningKeyResolver(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	resolver.now = func() time.Time { return now }
	did := syntax.DID(testSpaceDID)
	for _, step := range []struct {
		advance time.Duration
		want    int
	}{{0, 1}, {119 * time.Second, 1}, {2 * time.Second, 2}} {
		now = now.Add(step.advance)
		if _, _, err := resolver.ResolveRepoSource(t.Context(), did, false); err != nil || requests != step.want {
			t.Fatalf("after %v: requests=%d want %d err=%v", step.advance, requests, step.want, err)
		}
	}
}
