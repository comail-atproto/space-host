package oauthcompat

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIndigoRetriesNonceChallengesAcrossClientErrors(t *testing.T) {
	for _, resource := range []bool{false, true} {
		for _, status := range []int{400, 401, 403, 429} {
			t.Run(fmt.Sprintf("resource=%t/status=%d", resource, status), func(t *testing.T) {
				key, err := atcrypto.GeneratePrivateKeyP256()
				if err != nil {
					t.Fatal(err)
				}
				config := oauth.NewLocalhostConfig("http://127.0.0.1:1/callback", []string{"atproto"})
				calls := 0
				var firstProof string
				transport := Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					proof := r.Header.Get("DPoP")
					if proof == "" {
						t.Fatal("missing DPoP proof")
					}
					claimsBytes, err := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[1])
					if err != nil {
						t.Fatal(err)
					}
					var claims struct {
						Nonce string `json:"nonce"`
					}
					if err := json.Unmarshal(claimsBytes, &claims); err != nil {
						t.Fatal(err)
					}
					header := make(http.Header)
					header.Set("DPoP-Nonce", "fresh-nonce")
					responseStatus := http.StatusOK
					body := `{"access_token":"new-access","refresh_token":"new-refresh","scope":"atproto","token_type":"DPoP"}`
					if calls == 1 {
						firstProof = proof
						responseStatus = status
						body = `{"error":"use_dpop_nonce"}`
						if resource {
							header.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
						}
					} else if proof == firstProof || claims.Nonce != "fresh-nonce" {
						t.Error("retry did not use a fresh proof with the server nonce")
					}
					return &http.Response{StatusCode: responseStatus, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				})}
				client := &http.Client{Transport: transport}
				session := &oauth.ClientSession{Client: client, Config: &config, DPoPPrivateKey: key,
					Data:                   &oauth.ClientSessionData{AccessToken: "old-access", RefreshToken: "old-refresh", AuthServerURL: "https://auth.example", AuthServerTokenEndpoint: "https://auth.example/token"},
					PersistSessionCallback: func(context.Context, *oauth.ClientSessionData) {},
				}
				if resource {
					request, err := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.repo.getRecord", nil)
					if err != nil {
						t.Fatal(err)
					}
					response, err := session.DoWithAuth(client, request, syntax.NSID("com.atproto.repo.getRecord"))
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					if response.StatusCode != http.StatusOK {
						t.Fatalf("status = %d", response.StatusCode)
					}
				} else {
					token, err := session.RefreshTokens(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					if token != "new-access" {
						t.Fatalf("access token = %q", token)
					}
				}
				if calls != 2 {
					t.Fatalf("requests = %d, want 2", calls)
				}
			})
		}
	}
}

func TestTransportPreservesUnrelatedResponses(t *testing.T) {
	for _, test := range []struct {
		status                                       int
		body, nonce, challenge, proof, authorization string
	}{
		{403, `{"error":"invalid_token"}`, "fresh", "", "proof", ""},
		{403, `{"error":"use_dpop_nonce"}`, "", "", "proof", ""},
		{403, `{"error":"use_dpop_nonce"}`, "fresh", "", "", ""},
		{200, `{"error":"use_dpop_nonce"}`, "fresh", "", "proof", ""},
		{500, `{"error":"use_dpop_nonce"}`, "fresh", "", "proof", ""},
		{403, "not JSON", "fresh", "", "proof", ""},
		{403, strings.Repeat("x", 70000), "fresh", "", "proof", ""},
		{403, `{"error":"use_dpop_nonce"}`, "fresh", "", "proof", "DPoP token"},
	} {
		request, _ := http.NewRequest(http.MethodPost, "https://auth.example/token", nil)
		request.Header.Set("DPoP", test.proof)
		request.Header.Set("Authorization", test.authorization)
		header := make(http.Header)
		header.Set("DPoP-Nonce", test.nonce)
		header.Set("WWW-Authenticate", test.challenge)
		transport := Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: test.status, Header: header, Body: io.NopCloser(strings.NewReader(test.body)), Request: r}, nil
		})}
		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != test.body || response.StatusCode != test.status {
			t.Fatalf("response changed: status=%d error=%v", response.StatusCode, err)
		}
	}
}

func TestIndigoNonceRetriesRemainBounded(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.NewLocalhostConfig("http://127.0.0.1:1/callback", []string{"atproto"})
	calls := 0
	client := &http.Client{Transport: Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		header := make(http.Header)
		header.Set("DPoP-Nonce", "unchanged-nonce")
		header.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		return &http.Response{StatusCode: 403, Header: header, Body: io.NopCloser(strings.NewReader(`{"error":"use_dpop_nonce"}`)), Request: r}, nil
	})}}
	session := &oauth.ClientSession{Client: client, Config: &config, DPoPPrivateKey: key,
		Data: &oauth.ClientSessionData{AccessToken: "access"}, PersistSessionCallback: func(context.Context, *oauth.ClientSessionData) {},
	}
	request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.repo.getRecord", nil)
	response, err := session.DoWithAuth(client, request, syntax.NSID("com.atproto.repo.getRecord"))
	if response != nil {
		response.Body.Close()
	}
	if err == nil || calls != 2 {
		t.Fatalf("requests=%d error=%v, want rejection after two requests", calls, err)
	}
}

func TestTransportKeepsAdaptedStatusConsistent(t *testing.T) {
	client := &http.Client{Transport: Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		header := make(http.Header)
		header.Set("DPoP-Nonce", "nonce")
		header.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		return &http.Response{StatusCode: 429, Status: "429 Too Many Requests", Header: header, Body: io.NopCloser(strings.NewReader(`{"error":"use_dpop_nonce"}`)), Request: r}, nil
	})}}
	request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.repo.getRecord", nil)
	request.Header.Set("DPoP", "proof")
	request.Header.Set("Authorization", "DPoP token")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if want := fmt.Sprintf("%d %s", response.StatusCode, http.StatusText(response.StatusCode)); response.Status != want {
		t.Fatalf("status = %q, code = %d", response.Status, response.StatusCode)
	}
}

func TestIndigoNonceExhaustionDoesNotReturnAnUnauthorizedResponse(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.NewLocalhostConfig("http://127.0.0.1:1/callback", []string{"atproto"})
	calls := 0
	client := &http.Client{Transport: Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		header := make(http.Header)
		header.Set("DPoP-Nonce", fmt.Sprintf("nonce-%d", calls))
		header.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		return &http.Response{StatusCode: 429, Status: "429 Too Many Requests", Header: header, Body: io.NopCloser(strings.NewReader(`{"error":"use_dpop_nonce"}`)), Request: r}, nil
	})}}
	session := &oauth.ClientSession{Client: client, Config: &config, DPoPPrivateKey: key, Data: &oauth.ClientSessionData{AccessToken: "access"}, PersistSessionCallback: func(context.Context, *oauth.ClientSessionData) {}}
	request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.repo.getRecord", nil)
	response, err := session.DoWithAuth(client, request, syntax.NSID("com.atproto.repo.getRecord"))
	if response != nil {
		response.Body.Close()
	}
	if response != nil || err == nil || calls != 3 {
		t.Fatalf("response=%v error=%v requests=%d", response, err, calls)
	}
}

func TestExpectedNonceRetryDoesNotWarn(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	config := oauth.NewLocalhostConfig("http://127.0.0.1:1/callback", []string{"atproto"})
	calls := 0
	client := &http.Client{Transport: Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		header := make(http.Header)
		header.Set("DPoP-Nonce", "fresh-nonce")
		status, body := http.StatusOK, `{"access_token":"new-access","refresh_token":"new-refresh","scope":"atproto","token_type":"DPoP"}`
		if calls == 1 {
			status, body = http.StatusBadRequest, `{"error":"use_dpop_nonce","error_description":"DPoP \"nonce\" mismatch"}`
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}}
	session := &oauth.ClientSession{Client: client, Config: &config, DPoPPrivateKey: key,
		Data:                   &oauth.ClientSessionData{RefreshToken: "old-refresh", AuthServerURL: "https://auth.example", AuthServerTokenEndpoint: "https://auth.example/token"},
		PersistSessionCallback: func(context.Context, *oauth.ClientSessionData) {},
	}
	if _, err := session.RefreshTokens(context.Background()); err != nil || calls != 2 {
		t.Fatalf("refresh error=%v requests=%d", err, calls)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("expected nonce retry logged a warning:\n%s", logs.String())
	}
}
