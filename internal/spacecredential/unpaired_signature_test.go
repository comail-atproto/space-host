package spacecredential

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/repository"
)

func unpairedSignatureRequest(t *testing.T, c *Credential, endpoint string) *http.Request {
	t.Helper()
	request := blobSignatureRequest(t, c.origin, 0)
	request.URL.Path = "/xrpc/" + endpoint
	switch endpoint {
	case "com.atproto.repo.uploadBlob", "com.atproto.space.applyWrites", "com.atproto.space.createRecord", "com.atproto.space.putRecord", "com.atproto.space.deleteRecord":
		request.Method = http.MethodPost
		request.Body = io.NopCloser(strings.NewReader("synthetic"))
	}
	return request
}

// Exercise the transport branch without granting writes to the public reader.
func doUnpairedSignature(t *testing.T, c *Credential, endpoint string) (*http.Response, error) {
	t.Helper()
	return c.do(t.Context(), unpairedSignatureRequest(t, c, endpoint), endpoint, func(*http.Request, string) (string, error) { return testSpaceDID, nil })
}

func TestUnpairedSignatureSharedAcrossEndpoints(t *testing.T) {
	c := signatureCredential(t, signatureTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Signature") == "" || r.Header.Get("Accept-Signature") != "" {
			t.Error("unpaired request has missing authorization or response MAC material")
		}
		return successfulSignatureTransport(r)
	}))
	defer c.Close()
	for i, endpoint := range []string{"com.atproto.space.getBlob", "com.atproto.space.listWriters", "com.atproto.space.listRecords", "com.atproto.space.listBlobs", "com.atproto.repo.uploadBlob", "com.atproto.space.applyWrites"} {
		response, err := doUnpairedSignature(t, c, endpoint)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if c.signature.uses != i+1 {
			t.Fatalf("%s: uses=%d; want %d from one SDK preparation", endpoint, c.signature.uses, i+1)
		}
	}
}

func TestWriteSignatureFailureAndIsolation(t *testing.T) {
	for _, endpoint := range []string{"com.atproto.repo.uploadBlob", "com.atproto.space.applyWrites"} {
		for _, mode := range []string{"transport", "status", "revoked", "body", "close"} {
			t.Run(endpoint+"/"+mode, func(t *testing.T) {
				failing := false
				a := signatureCredential(t, signatureTransport(func(r *http.Request) (*http.Response, error) {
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
						case "close":
							response.Body = signatureCloseError{}
						}
					}
					return response, nil
				}))
				b := signatureCredential(t, signatureTransport(successfulSignatureTransport))
				b.token, b.key = a.token, a.key
				defer a.Close()
				defer b.Close()
				for _, c := range []*Credential{a, b} {
					response, err := doUnpairedSignature(t, c, endpoint)
					if err != nil {
						t.Fatal(err)
					}
					_ = response.Body.Close()
					if c.signature.uses != 1 {
						t.Fatal("write did not prepare an isolated cache entry")
					}
				}
				failing = true
				response, err := doUnpairedSignature(t, a, endpoint)
				if mode == "revoked" && !errors.Is(err, repository.ErrRevoked) {
					t.Fatal(err)
				}
				if response != nil {
					_, _ = io.ReadAll(response.Body)
					_ = response.Body.Close()
				}
				if a.signature.headers != nil || b.signature.uses != 1 {
					t.Fatal("failure retained authorization or changed another credential")
				}
				if mode != "revoked" {
					failing = false
					response, err = doUnpairedSignature(t, a, endpoint)
					if err != nil {
						t.Fatal(err)
					}
					_ = response.Body.Close()
					if a.signature.uses != 1 {
						t.Fatal("failure did not force fresh preparation")
					}
				}
			})
		}
	}
}

type signatureCloseError struct{}

func (signatureCloseError) Read([]byte) (int, error) { return 0, io.EOF }
func (signatureCloseError) Close() error             { return errors.New("synthetic close failure") }

func TestReaderCredentialStillRejectsWrites(t *testing.T) {
	c := signatureCredential(t, signatureTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("reader sent a write")
		return nil, nil
	}))
	defer c.Close()
	for _, endpoint := range []string{"com.atproto.repo.uploadBlob", "com.atproto.space.applyWrites", "com.atproto.space.createRecord", "com.atproto.space.putRecord", "com.atproto.space.deleteRecord"} {
		_, err := c.Do(t.Context(), unpairedSignatureRequest(t, c, endpoint), endpoint)
		if !errors.Is(err, repository.ErrTarget) {
			t.Fatalf("%s: %v", endpoint, err)
		}
	}
}

func TestWriteSignatureBounds(t *testing.T) {
	for _, endpoint := range []string{"com.atproto.repo.uploadBlob", "com.atproto.space.applyWrites"} {
		t.Run(endpoint, func(t *testing.T) {
			c := signatureCredential(t, signatureTransport(successfulSignatureTransport))
			defer c.Close()
			for i := range 257 {
				response, err := doUnpairedSignature(t, c, endpoint)
				if err != nil {
					t.Fatal(err)
				}
				_ = response.Body.Close()
				if c.signature.uses != i%256+1 {
					t.Fatal("write exceeded the shared use limit")
				}
			}
			c.now = func() time.Time { return testNow.Add(30 * time.Second) }
			response, err := doUnpairedSignature(t, c, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			if c.signature.uses != 1 || !c.signature.expiresAt.Equal(testNow.Add(time.Minute)) {
				t.Fatal("write reused an entry at the TTL boundary")
			}
			c.now = func() time.Time { return c.expiresAt }
			response, err = doUnpairedSignature(t, c, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			if !c.signature.expiresAt.Equal(c.expiresAt) || c.signature.uses != 1 {
				t.Fatal("authorization outlives credential expiry")
			}
			c.now = func() time.Time { return c.expiresAt.Add(credentialClockSkew) }
			if _, err := doUnpairedSignature(t, c, endpoint); !errors.Is(err, ErrCredentialExpired) || c.signature.headers != nil {
				t.Fatal("expired write retained authorization")
			}
			c.Close()
			if _, err := doUnpairedSignature(t, c, endpoint); !errors.Is(err, ErrCredentialClosed) || c.signature.headers != nil {
				t.Fatal("closed write retained authorization")
			}
		})
	}
}

func TestPairedReadsKeepFreshMACRequestsWithCachedAuthorization(t *testing.T) {
	kem, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := kem.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	c := signatureCredential(t, signatureTransport(func(r *http.Request) (*http.Response, error) {
		header := r.Header.Get("Accept-Signature")
		if header == "" || seen[header] {
			t.Error("paired read reused or omitted its response MAC request")
		}
		seen[header] = true
		response, _ := successfulSignatureTransport(r)
		response.StatusCode = http.StatusNotFound
		return response, nil
	}))
	defer c.Close()
	c.kemKeys = &staticKEMResolver{origin: c.origin, key: public}
	for _, endpoint := range []string{"com.atproto.space.getLatestCommit", "com.atproto.space.getRecord", "com.atproto.space.getRepo", "com.atproto.space.listRepoOps"} {
		for range 2 {
			request := unpairedSignatureRequest(t, c, endpoint)
			if err := c.signSpaceRequest(request, c.key, "Atproto-Space-Credential "+c.token, testSpaceDID); err != nil {
				t.Fatal(err)
			}
			response, err := c.Do(t.Context(), request, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			if c.signature.headers != nil {
				t.Fatal("failed paired read retained authorization")
			}
		}
	}
	if len(seen) != 8 {
		t.Fatal("paired reads did not each prepare a fresh MAC request")
	}
}
