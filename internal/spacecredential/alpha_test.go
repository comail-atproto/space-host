package spacecredential

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestOctoberCredentialClaims(t *testing.T) {
	issuer, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := issuer.PublicKey()
	clientKey, _ := atcrypto.GeneratePrivateKeyP256()
	clientPublic, _ := clientKey.PublicKey()
	resolver := &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public}
	claims := map[string]any{
		"iss": testSpaceDID, "sub": spaceuri.Wire(testSpaceURI), "iat": testNow.Unix(),
		"exp": testNow.Add(600 * time.Second).Unix(), "jti": "non-hex-credential-id",
		"cnf": map[string]string{"kid": clientPublic.DIDKey()},
	}
	header := credentialHeader{Algorithm: "ES256", Type: credentialTokenType, KeyID: "#atproto"}
	token := signCredentialWith(t, issuer, header, claims)
	if _, err := validateCredential(context.Background(), token, testSpaceDID, testSpaceURI, clientPublic.DIDKey(), resolver, testNow); err != nil {
		t.Fatalf("October credential rejected: %v", err)
	}
	claims["exp"] = testNow.Add(3601 * time.Second).Unix()
	token = signCredentialWith(t, issuer, header, claims)
	if _, err := validateCredential(context.Background(), token, testSpaceDID, testSpaceURI, clientPublic.DIDKey(), resolver, testNow); err == nil {
		t.Fatal("credential exceeding one hour accepted")
	}
}

func TestOctoberCredentialRequestsAndRevocation(t *testing.T) {
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("DPoP") != "" || r.Header.Get("Authorization") != "Atproto-Space-Credential synthetic-credential" {
			t.Error("credential did not use HTTP message signatures")
		}
		verifyTestSpaceSignature(t, r.Header, public.DIDKey(), testSpaceDID)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"CredentialRevoked","message":"SECRET-UPSTREAM-TEXT"}`))
	}))
	defer server.Close()
	credential := &Credential{token: "synthetic-credential", key: key, spaceURI: testSpaceURI,
		origin: server.URL, client: server.Client(), now: func() time.Time { return testNow },
		expiresAt: testNow.Add(600 * time.Second)}
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords?space="+spaceuri.Wire(testSpaceURI)+"&repo="+testSpaceDID, nil)
	for range 2 {
		response, err := credential.Do(context.Background(), request, "com.atproto.space.listRecords")
		if response != nil {
			_ = response.Body.Close()
		}
		if !errors.Is(err, repository.ErrRevoked) {
			t.Fatalf("revocation error = %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("revoked credential retried %d requests", calls)
	}
}

func TestMailboxRepoOpsRequiresExactTarget(t *testing.T) {
	const endpoint = "com.atproto.space.listRepoOps"
	credential := &Credential{spaceURI: testSpaceURI}
	exact := "space=" + spaceuri.Wire(testSpaceURI) + "&repo=" + testSpaceDID
	for _, tc := range []struct {
		method, query string
		allowed       bool
	}{
		{http.MethodGet, exact + "&since=3m3jn2yc3pk2a", true},
		{http.MethodPost, exact, false},
		{http.MethodGet, "space=" + spaceuri.Wire(testSpaceURI), false},
		{http.MethodGet, exact + "&repo=" + testSpaceDID, false},
		{http.MethodGet, exact + "&space=" + spaceuri.Wire(testSpaceURI), false},
		{http.MethodGet, "space=" + spaceuri.Wire(testSpaceURI) + "-other&repo=" + testSpaceDID, false},
		{http.MethodGet, "space=" + spaceuri.Wire(testSpaceURI) + "&repo=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", false},
	} {
		request, err := http.NewRequest(tc.method, "https://spaces.example/xrpc/"+endpoint+"?"+tc.query, nil)
		if err != nil {
			t.Fatal(err)
		}
		audience, err := credential.requestAudience(request, endpoint)
		if tc.allowed && (audience != testSpaceDID || err != nil) || !tc.allowed && !errors.Is(err, repository.ErrTarget) {
			t.Errorf("unexpected authorization for %s %s: %q, %v", tc.method, tc.query, audience, err)
		}
	}
}

func TestOctoberCredentialPinsSpaceAndAccountAudience(t *testing.T) {
	key, _ := atcrypto.GeneratePrivateKeyP256()
	public, _ := key.PublicKey()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		calls++
		verifyTestSpaceSignature(t, request.Header, public.DIDKey(), testSpaceDID)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	credential := &Credential{token: "synthetic", key: key, spaceURI: testSpaceURI, origin: server.URL,
		client: server.Client(), now: func() time.Time { return testNow }, expiresAt: testNow.Add(600 * time.Second)}
	for _, query := range []string{
		"space=" + spaceuri.Wire(testSpaceURI),
		"space=" + spaceuri.Wire(testSpaceURI) + "&repo=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
		"space=" + spaceuri.Wire(testSpaceURI) + "&repo=" + testSpaceDID + "&repo=" + testSpaceDID,
		"space=" + spaceuri.Wire(testSpaceURI) + "-other&repo=" + testSpaceDID,
	} {
		request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords?"+query, nil)
		if _, err := credential.Do(t.Context(), request, "com.atproto.space.listRecords"); !errors.Is(err, repository.ErrTarget) {
			t.Fatalf("target error = %v", err)
		}
	}
	const listWriters = "com.atproto.space.listWriters"
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/"+listWriters+"?space="+spaceuri.Wire(testSpaceURI)+"&repo="+testSpaceDID, nil)
	if _, err := credential.Do(t.Context(), request, listWriters); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("writer list accepted a repository: %v", err)
	}
	request, _ = http.NewRequest(http.MethodGet, server.URL+"/xrpc/"+listWriters+"?space="+spaceuri.Wire(testSpaceURI), nil)
	response, err := credential.Do(t.Context(), request, listWriters)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if calls != 1 {
		t.Fatalf("unsafe requests reached the host: calls=%d", calls)
	}
}

func TestCredentialReaderLifecycleIsolatesSpacesOnSameAccount(t *testing.T) {
	for _, terminal := range []string{"closed", "expired", "revoked"} {
		t.Run(terminal, func(t *testing.T) {
			key, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			spaces := []string{testSpaceURI, strings.TrimSuffix(testSpaceURI, "primary") + "secondary"}
			var calls atomic.Int64
			var revoke atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				wire := request.URL.Query().Get("space")
				space := spaceuri.Internal(wire)
				if wire != spaceuri.Wire(space) || space != spaces[0] && space != spaces[1] {
					t.Error("unexpected space reached provider")
				}
				if request.Header.Get("Authorization") != "Atproto-Space-Credential "+space {
					t.Error("credential crossed its space boundary")
				}
				verifyTestSpaceSignature(t, request.Header, public.DIDKey(), testSpaceDID)
				if revoke.Load() && space == spaces[0] {
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"CredentialRevoked"}`))
				}
			}))
			defer server.Close()
			var clock atomic.Int64
			clock.Store(testNow.Unix())
			readers := make([]*Credential, len(spaces))
			requests := make([]*http.Request, len(spaces))
			for i, space := range spaces {
				readers[i] = &Credential{token: space, key: key, spaceURI: space, origin: server.URL,
					client: server.Client(), now: func() time.Time { return time.Unix(clock.Load(), 0) },
					expiresAt: testNow.Add(time.Duration(i+1) * 10 * time.Minute)}
				defer readers[i].Close()
				requests[i], err = http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords?space="+spaceuri.Wire(space)+"&repo="+testSpaceDID, nil)
				if err != nil {
					t.Fatal(err)
				}
				response, err := readers[i].Do(t.Context(), requests[i], "com.atproto.space.listRecords")
				if err != nil {
					t.Fatal(err)
				}
				_ = response.Body.Close()
			}
			for i, reader := range readers {
				if _, err := reader.Do(t.Context(), requests[1-i], "com.atproto.space.listRecords"); !errors.Is(err, repository.ErrTarget) {
					t.Fatalf("same-account retarget error = %v", err)
				}
			}
			if calls.Load() != 2 {
				t.Fatal("retargeted reader reached provider")
			}
			var want error
			wantCalls := int64(2)
			switch terminal {
			case "closed":
				readers[0].Close()
				want = ErrCredentialClosed
			case "expired":
				clock.Store(testNow.Add(10*time.Minute + credentialClockSkew).Unix())
				want = ErrCredentialExpired
			case "revoked":
				revoke.Store(true)
				want = repository.ErrRevoked
				wantCalls++
			}
			for range 2 {
				if _, err := readers[0].Do(t.Context(), requests[0], "com.atproto.space.listRecords"); !errors.Is(err, want) {
					t.Fatalf("%s reader error = %v, want %v", terminal, err, want)
				}
			}
			if calls.Load() != wantCalls {
				t.Fatal("unusable reader retried provider")
			}
			response, err := readers[1].Do(t.Context(), requests[1], "com.atproto.space.listRecords")
			if err != nil {
				t.Fatalf("other space lost access: %v", err)
			}
			_ = response.Body.Close()
			if response.StatusCode != http.StatusOK || calls.Load() != wantCalls+1 {
				t.Fatal("other space did not remain readable")
			}
		})
	}
}

func verifyTestSpaceSignature(t *testing.T, headers http.Header, keyID, audience string) {
	t.Helper()
	params := `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
	base := `"authorization": ` + headers.Get("Authorization") + "\n" +
		`"atproto-space-audience": ` + audience + "\n" + `"@signature-params": ` + params
	if headers.Get("Signature-Input") != "sig="+params || headers.Get("Atproto-Space-Audience") != audience {
		t.Fatal("incorrect signed audience or components")
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(headers.Get("Signature"), "sig=:"), ":")
	signature, err := base64.StdEncoding.DecodeString(raw)
	public, parseErr := atcrypto.ParsePublicDIDKey(keyID)
	if err != nil || parseErr != nil || public.HashAndVerify([]byte(base), signature) != nil {
		t.Fatal("invalid HTTP message signature")
	}
}

func verifyTestExchangeSignature(t *testing.T, request *http.Request) string {
	t.Helper()
	for _, header := range []string{"Authorization", "DPoP", "Signature", "Signature-Input"} {
		if request.Header.Get(header) != "" {
			t.Fatalf("credential exchange sent %s", header)
		}
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	var input struct {
		Space           string `json:"space"`
		CredentialKey   string `json:"credentialKey"`
		DelegationToken string `json:"delegationToken"`
	}
	if json.Unmarshal(body, &input) != nil || input.Space == "" {
		t.Fatal("missing body-based credential assertions")
	}
	public, err := atcrypto.ParsePublicDIDKey(input.CredentialKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := public.(*atcrypto.PublicKeyP256); !ok {
		t.Fatal("exchange key is not P-256")
	}
	return input.CredentialKey
}

type rejectingKEMResolver struct{ calls int }

func (r *rejectingKEMResolver) ResolveRepoKEM(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	r.calls++
	return "", nil, errors.New("unexpected KEM lookup")
}

func TestVerifiedReadRejectsInvalidSignatureInputBeforeKEMLookup(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, token, audience string }{
		{"invalid audience", "synthetic", "not-a-did"},
		{"newline token", "synthetic\nvalue", testSpaceDID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &rejectingKEMResolver{}
			credential := &Credential{token: tc.token, key: key, kemKeys: resolver}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/xrpc/com.atproto.space.getRepo", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := credential.sendVerified(t.Context(), request, "com.atproto.space.getRepo", tc.audience, credential.token, credential.key); err == nil || resolver.calls != 0 {
				t.Fatalf("invalid signature input reached KEM resolver: error=%v calls=%d", err, resolver.calls)
			}
		})
	}
}

func TestRepositoryReadUsesCallerDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	wantDeadline, _ := ctx.Deadline()
	transportErr := errors.New("test transport stopped the read")
	credential := signatureCredential(t, signatureTransport(func(request *http.Request) (*http.Response, error) {
		if got, ok := request.Context().Deadline(); !ok || !got.Equal(wantDeadline) {
			t.Errorf("repository request deadline = %v, want %v", got, wantDeadline)
		}
		return nil, transportErr
	}))
	const clientTimeout = 20 * time.Second
	credential.client.Timeout = clientTimeout
	kem, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	kemPublic, err := kem.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	credential.kemKeys = &staticKEMResolver{origin: credential.origin, key: kemPublic}
	const endpoint = "com.atproto.space.getRepo"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, credential.origin+"/xrpc/"+endpoint+"?space="+spaceuri.Wire(testSpaceURI)+"&repo="+testSpaceDID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credential.Do(ctx, request, endpoint); !errors.Is(err, transportErr) {
		t.Fatalf("repository read error = %v, want %v", err, transportErr)
	}
	if got := credential.client.Timeout; got != clientTimeout {
		t.Errorf("shared HTTP client timeout = %v, want %v", got, clientTimeout)
	}
}

func TestPrivateReadKeepsProviderErrorBodyAfterStoppingWorker(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	kemPublic, err := kem.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	const providerError = `{"error":"CredentialRevoked"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Atproto-Space-Credential synthetic" || request.Header.Get("Accept-Signature") == "" {
			t.Error("private read did not use prepared authorization and response MAC")
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, providerError)
	}))
	defer server.Close()
	credential := &Credential{
		token: "synthetic", key: key, spaceURI: testSpaceURI, origin: server.URL,
		client: server.Client(), kemKeys: &staticKEMResolver{origin: server.URL, key: kemPublic},
	}
	request, err := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.getRepo?space="+spaceuri.Wire(testSpaceURI)+"&repo="+testSpaceDID, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := credential.sendVerified(t.Context(), request, "com.atproto.space.getRepo", testSpaceDID, credential.token, credential.key)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	got, err := io.ReadAll(response.Body)
	if err != nil || string(got) != providerError {
		t.Fatalf("provider error response body = %q, err=%v", got, err)
	}
}

type staticKEMResolver struct {
	origin string
	key    atcrypto.PublicKey
	err    error
}

func (r *staticKEMResolver) ResolveRepoKEM(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return r.origin, r.key, r.err
}

func TestVerifiedReadDistinguishesMovedPDSFromLookupFailure(t *testing.T) {
	kem, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := kem.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		resolver staticKEMResolver
		moved    bool
	}{
		{"network failure", staticKEMResolver{err: errors.New("network unavailable")}, false},
		{"timeout", staticKEMResolver{err: context.DeadlineExceeded}, false},
		{"directory unavailable", staticKEMResolver{err: errors.New("directory unavailable")}, false},
		{"cancelled", staticKEMResolver{err: context.Canceled}, false},
		{"missing key", staticKEMResolver{origin: "https://pds.example.test"}, false},
		{"unsupported key", staticKEMResolver{err: errors.New("repository KEM key must be P-256")}, false},
		{"different origin", staticKEMResolver{origin: "https://another.example.test", key: public}, true},
		{"failed lookup with foreign origin", staticKEMResolver{origin: "https://another.example.test", key: public, err: errors.New("lookup failed")}, false},
		{"foreign origin without key", staticKEMResolver{origin: "https://another.example.test"}, false},
		{"malformed origin", staticKEMResolver{origin: "https://another.example.test/path", key: public}, false},
		{"empty hostname", staticKEMResolver{origin: "https://:443", key: public}, false},
		{"userinfo", staticKEMResolver{origin: "https://user@another.example.test", key: public}, false},
		{"query", staticKEMResolver{origin: "https://another.example.test?key=value", key: public}, false},
		{"fragment", staticKEMResolver{origin: "https://another.example.test#fragment", key: public}, false},
		{"non-loopback HTTP", staticKEMResolver{origin: "http://another.example.test", key: public}, false},
		{"absent origin", staticKEMResolver{key: public}, false},
		{"unsupported scheme", staticKEMResolver{origin: "ftp://another.example.test", key: public}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			credential := signatureCredential(t, signatureTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("target failure sent an authenticated request")
				return nil, nil
			}))
			credential.kemKeys = &test.resolver
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, credential.origin+"/xrpc/com.atproto.space.getRepo", nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = credential.sendVerified(t.Context(), request, "com.atproto.space.getRepo", testSpaceDID, credential.token, credential.key)
			var mismatch *repository.TargetMismatchError
			moved := errors.As(err, &mismatch) && mismatch.Reason() == "repo_pds_origin"
			if !errors.Is(err, repository.ErrTarget) || moved != test.moved {
				t.Fatalf("error=%v moved=%t; want moved=%t", err, moved, test.moved)
			}
			if !test.moved && err != repository.ErrTarget {
				t.Fatalf("incomplete lookup must keep bare target error: %v", err)
			}
		})
	}
}

func TestCredentialSendsConcurrentReadsTogether(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	var arrived atomic.Int32
	both := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if arrived.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
			_, _ = io.WriteString(w, `{"records":[]}`)
		case <-time.After(5 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	}))
	defer server.Close()
	now := time.Now()
	credential := &Credential{
		token: "synthetic", key: key, spaceURI: testSpaceURI, origin: server.URL,
		client: server.Client(), now: func() time.Time { return now }, expiresAt: now.Add(time.Hour),
	}
	read := func() error {
		request, err := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords?space="+spaceuri.Wire(testSpaceURI)+"&repo="+testSpaceDID, nil)
		if err != nil {
			return err
		}
		response, err := credential.Do(t.Context(), request, "com.atproto.space.listRecords")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return errors.New(response.Status)
		}
		return nil
	}
	errs := make(chan error, 2)
	go func() { errs <- read() }()
	go func() { errs <- read() }()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("reads with one credential did not overlap: %v", err)
		}
	}
}
