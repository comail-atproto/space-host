package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
)

// Some PDSs answer an expired OAuth access token with 401 ExpiredToken and no
// invalid_token challenge. The doer refreshes once, as it does for the challenge.
func TestExpiredTokenReplyRefreshesOnce(t *testing.T) {
	const delegationToken = "e30.e30.c2ln"
	for _, test := range []struct {
		name, refresh string
		replies       []int // status of each delegation reply; 0 answers with a token
		replyBody     string
		refreshes     int
		reauthorize   bool
		reason        string
	}{
		{name: "refresh then success", replies: []int{401, 0}, replyBody: `{"error":"ExpiredToken"}`, refreshes: 1},
		{name: "second ExpiredToken", replies: []int{401, 401}, replyBody: `{"error":"ExpiredToken"}`, refreshes: 1, reauthorize: true},
		{name: "dead refresh token", refresh: `{"error":"invalid_grant"}`, replies: []int{401}, replyBody: `{"error":"ExpiredToken"}`, refreshes: 1, reauthorize: true},
		{name: "other 401 name", replies: []int{401}, replyBody: `{"error":"AccountDeactivated"}`, reason: "http_status"},
		{name: "400 ExpiredToken", replies: []int{400}, replyBody: `{"error":"ExpiredToken"}`, reason: "http_status"},
	} {
		t.Run(test.name, func(t *testing.T) {
			delegations, refreshes := 0, 0
			var scopes []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("DPoP-Nonce", "synthetic-nonce")
				if r.URL.Path == "/oauth/token" {
					refreshes++
					if test.refresh != "" {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(test.refresh))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-refreshed-access", "refresh_token": "synthetic-refresh"})
					return
				}
				status := test.replies[min(delegations, len(test.replies)-1)]
				delegations++
				if status == 0 {
					_ = json.NewEncoder(w).Encode(map[string]string{"token": delegationToken})
					return
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(test.replyBody))
			}))
			defer server.Close()
			doer, session := newTestSessionDoer(t, server.URL)
			scopes = session.Data.Scopes
			config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", session.Data.Scopes)
			session.Config = &config
			session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
			_, err := doer.MintDelegation(context.Background())
			if refreshes != test.refreshes {
				t.Fatalf("refreshes = %d, want %d (err %v)", refreshes, test.refreshes, err)
			}
			switch {
			case test.reauthorize:
				if !errors.Is(err, ErrReauthorizationRequired) {
					t.Fatalf("err = %v, want reauthorization", err)
				}
			case test.reason != "":
				var failure interface{ FailureReason() string }
				if !errors.As(err, &failure) || failure.FailureReason() != test.reason || errors.Is(err, ErrReauthorizationRequired) {
					t.Fatalf("err = %v, want reason %s", err, test.reason)
				}
			default:
				if err != nil || session.Data.AccessToken != "synthetic-refreshed-access" {
					t.Fatalf("err = %v, access token refreshed = %t", err, session.Data.AccessToken == "synthetic-refreshed-access")
				}
			}
		})
	}
}

func TestUnrefreshedUnauthorizedReplyKeepsItsBody(t *testing.T) {
	body := `{"error":"AccountDeactivated","message":"` + strings.Repeat("p", 5000) + `"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	doer, _ := newTestSessionDoer(t, server.URL)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/xrpc/com.atproto.server.getSession", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := doer.Do(t.Context(), request, "com.atproto.server.getSession")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusUnauthorized || string(data) != body {
		t.Fatalf("status=%d bytes=%d err=%v; caller lost the reply body", response.StatusCode, len(data), err)
	}
}
