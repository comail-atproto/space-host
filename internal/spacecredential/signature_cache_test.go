package spacecredential

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

func blobSignatureRequest(t testing.TB, origin string, index int) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/xrpc/com.atproto.space.getBlob?space=%s&repo=%s&cid=%d", origin, spaceuri.Wire(testSpaceURI), testSpaceDID, index), nil)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func signatureCredential(t testing.TB, transport http.RoundTripper) *Credential {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	return &Credential{token: "synthetic", key: key, spaceURI: testSpaceURI, origin: "https://pds.example.test", client: &http.Client{Transport: transport}, now: func() time.Time { return testNow }, expiresAt: testNow.Add(10 * time.Minute)}
}

type signatureTransport func(*http.Request) (*http.Response, error)

func (f signatureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func successfulSignatureTransport(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: r, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func readSignatureBlob(t testing.TB, c *Credential, index int) {
	t.Helper()
	response, err := c.Do(context.Background(), blobSignatureRequest(t, c.origin, index), "com.atproto.space.getBlob")
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("blob status %d", response.StatusCode)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBlobSignatureReusesOnePreparationFor200Reads(t *testing.T) {
	c := signatureCredential(t, signatureTransport(successfulSignatureTransport))
	defer c.Close()
	for i := range 200 {
		readSignatureBlob(t, c, i)
	}
	if c.signature.uses != 200 {
		t.Fatalf("signature uses = %d; want one preparation for 200 reads", c.signature.uses)
	}
}

func TestBlobSignatureBoundedUsesAndExpiry(t *testing.T) {
	c := signatureCredential(t, signatureTransport(successfulSignatureTransport))
	defer c.Close()
	for i := range 256 {
		readSignatureBlob(t, c, i)
	}
	if c.signature.uses != 256 {
		t.Fatal("entry did not reach its use limit")
	}
	readSignatureBlob(t, c, 256)
	if c.signature.uses != 1 {
		t.Fatal("use limit did not refresh entry")
	}
	c.now = func() time.Time { return testNow.Add(30 * time.Second) }
	readSignatureBlob(t, c, 257)
	if c.signature.uses != 1 || !c.signature.expiresAt.Equal(testNow.Add(60*time.Second)) {
		t.Fatal("TTL did not refresh entry")
	}
	c.expiresAt = testNow.Add(40 * time.Second)
	c.dropSignature()
	readSignatureBlob(t, c, 258)
	if !c.signature.expiresAt.Equal(c.expiresAt) {
		t.Fatal("cache outlives credential")
	}
	c.now = func() time.Time { return testNow.Add(time.Hour) }
	_, err := c.Do(t.Context(), blobSignatureRequest(t, c.origin, 259), "com.atproto.space.getBlob")
	if !errors.Is(err, ErrCredentialExpired) || c.signature.headers != nil {
		t.Fatal("expired credential retained its proof")
	}
}

func TestBlobSignatureIsolation(t *testing.T) {
	// Even equal tokens and keys on distinct member leases must not share storage.
	a := signatureCredential(t, signatureTransport(successfulSignatureTransport))
	b := signatureCredential(t, signatureTransport(successfulSignatureTransport))
	b.token, b.key = a.token, a.key
	defer a.Close()
	defer b.Close()
	readSignatureBlob(t, a, 0)
	readSignatureBlob(t, b, 0)
	if a.signature.uses != 1 || b.signature.uses != 1 {
		t.Fatal("member credentials shared an entry")
	}
	b.signature.headers["authorization"] = "changed"
	if a.signature.headers["authorization"] != "Atproto-Space-Credential synthetic" {
		t.Fatal("member header maps alias")
	}
	for _, change := range []func(){
		func() { a.token = "rotated" },
		func() {
			key, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			a.key = key
		},
	} {
		readSignatureBlob(t, a, 1)
		change()
		readSignatureBlob(t, a, 2)
		if a.signature.uses != 1 {
			t.Fatal("token or key rotation reused entry")
		}
	}
	// The signing helper is still restricted to the credential's current state.
	request := blobSignatureRequest(t, a.origin, 3)
	if err := a.signBlobRequest(request, a.key, "Atproto-Space-Credential "+a.token, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	if a.signature.uses != 1 || a.signature.audience == testSpaceDID {
		t.Fatal("another audience reused entry")
	}
}

func TestBlobSignatureConcurrentReads(t *testing.T) {
	c := signatureCredential(t, signatureTransport(successfulSignatureTransport))
	defer c.Close()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() { readSignatureBlob(t, c, i) })
	}
	wg.Wait()
	if c.signature.uses != 20 {
		t.Fatalf("concurrent reads used %d preparations", c.signature.uses)
	}
}

func TestBlobSignatureDropsOnFailure(t *testing.T) {
	for _, mode := range []string{"transport", "status", "revoked", "body"} {
		t.Run(mode, func(t *testing.T) {
			failing := false
			c := signatureCredential(t, signatureTransport(func(r *http.Request) (*http.Response, error) {
				response, _ := successfulSignatureTransport(r)
				if failing {
					switch mode {
					case "transport":
						return nil, errors.New("synthetic failure")
					case "status":
						response.StatusCode = http.StatusInternalServerError
					case "revoked":
						response.StatusCode = http.StatusUnauthorized
						response.Body = io.NopCloser(strings.NewReader(`{"error":"CredentialRevoked"}`))
					case "body":
						response.Body = io.NopCloser(signatureErrorReader{})
					}
				}
				return response, nil
			}))
			defer c.Close()
			readSignatureBlob(t, c, 0)
			failing = true
			response, err := c.Do(t.Context(), blobSignatureRequest(t, c.origin, 1), "com.atproto.space.getBlob")
			if mode == "revoked" && !errors.Is(err, repository.ErrRevoked) {
				t.Fatal(err)
			}
			if response != nil {
				_, _ = io.ReadAll(response.Body)
				_ = response.Body.Close()
			}
			if c.signature.headers != nil {
				t.Fatal("failed request retained its proof")
			}
			if mode != "revoked" {
				failing = false
				readSignatureBlob(t, c, 2)
				if c.signature.uses != 1 {
					t.Fatal("failure did not force new preparation")
				}
			}
		})
	}
}

type signatureErrorReader struct{}

func (signatureErrorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestBlobSignatureCloseAndHeaderOwnership(t *testing.T) {
	c := signatureCredential(t, signatureTransport(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("Signature", "changed")
		return successfulSignatureTransport(r)
	}))
	readSignatureBlob(t, c, 0)
	if c.signature.headers["signature"] == "changed" {
		t.Fatal("request mutated cached headers")
	}
	c.Close()
	if c.signature.headers != nil {
		t.Fatal("closed credential retained proof")
	}
}

// Verify the reused headers using the same independent verifier as the exchange tests.
func TestBlobSignatureRemainsValidAcrossURLs(t *testing.T) {
	var keyID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verifyTestSpaceSignature(t, r.Header, keyID, testSpaceDID)
	}))
	defer server.Close()
	c := signatureCredential(t, nil)
	c.origin, c.client = server.URL, server.Client()
	public, _ := c.key.PublicKey()
	keyID = public.DIDKey()
	defer c.Close()
	for i := range 3 {
		readSignatureBlob(t, c, i)
	}
}

func TestBlobSignatureSeedsOnlyCurrentCredential(t *testing.T) {
	c := signatureCredential(t, signatureTransport(successfulSignatureTransport))
	defer c.Close()
	readSignatureBlob(t, c, 0)
	key := c.key.(*atcrypto.PrivateKeyP256)
	headers := c.signature.headers
	c.dropSignature()
	c.seedBlobSignature(c.token, testSpaceDID, key, headers, testNow)
	headers["signature"] = "changed"
	if c.signature.headers["signature"] == "changed" {
		t.Fatal("seeded headers alias their source")
	}
	readSignatureBlob(t, c, 1)
	if c.signature.uses != 2 {
		t.Fatal("blob did not reuse paired authorization")
	}
	c.dropSignature()
	c.seedBlobSignature("other-token", testSpaceDID, key, headers, testNow)
	if c.signature.headers != nil {
		t.Fatal("another token seeded the cache")
	}
	other, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	c.seedBlobSignature(c.token, testSpaceDID, other, headers, testNow)
	if c.signature.headers != nil {
		t.Fatal("another key seeded the cache")
	}
	c.seedBlobSignature(c.token, testSpaceDID, key, headers, testNow.Add(-30*time.Second))
	if c.signature.headers != nil {
		t.Fatal("stale paired read seeded the cache")
	}
	token := c.token
	c.Close()
	c.seedBlobSignature(token, testSpaceDID, key, headers, testNow)
	if c.signature.headers != nil {
		t.Fatal("paired read restored a closed credential")
	}
}

func TestBlobSignatureRetryDropsEntry(t *testing.T) {
	fail := false
	calls := 0
	c := signatureCredential(t, signatureTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if fail {
			fail = false
			return nil, io.EOF
		}
		return successfulSignatureTransport(r)
	}))
	defer c.Close()
	readSignatureBlob(t, c, 0)
	fail = true
	readSignatureBlob(t, c, 1)
	if calls != 3 || c.signature.uses != 1 {
		t.Fatal("connection retry reused failed authorization")
	}
}
