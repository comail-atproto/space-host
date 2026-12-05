package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

type callbackAuthStore struct {
	testAuthStore
	request oauth.AuthRequestData
}

func (s *callbackAuthStore) GetAuthRequestInfo(context.Context, string) (*oauth.AuthRequestData, error) {
	return &s.request, nil
}

func testLoginCallback(t *testing.T, scopes, missingSetup []string, spaceKey string, newManager func(Config, oauth.ClientAuthStore) (*Manager, error)) {
	t.Helper()
	for _, scenario := range []string{"accepted", "wrong subject", "wrong issuer", "missing setup scope"} {
		t.Run(scenario, func(t *testing.T) {
			granted := scopes
			subject := loginMemberDID
			if scenario == "missing setup scope" {
				granted = missingSetup
			}
			if scenario == "wrong subject" {
				subject = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			}
			tokenCalls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth/revoke" {
					w.WriteHeader(http.StatusOK)
					return
				}
				tokenCalls++
				if r.Header.Get("DPoP") == "" {
					t.Error("callback exchange omitted DPoP")
				}
				json.NewEncoder(w).Encode(map[string]string{"sub": subject, "scope": strings.Join(granted, " "), "token_type": "DPoP", "access_token": "synthetic-access", "refresh_token": "synthetic-refresh"})
			}))
			defer server.Close()
			key, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			did := syntax.DID(loginMemberDID)
			store := &callbackAuthStore{request: oauth.AuthRequestData{State: "one-auth-state", AccountDID: &did, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", PKCEVerifier: "synthetic-pkce", DPoPPrivateKeyMultibase: key.Multibase()}}
			manager, err := newManager(Config{DID: loginMemberDID, Origin: server.URL, SpaceKey: spaceKey, CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, store)
			if err != nil {
				t.Fatal(err)
			}
			issuer := server.URL
			if scenario == "wrong issuer" {
				issuer = "https://wrong.example.test"
			}
			session, err := manager.Finish(t.Context(), url.Values{"state": {"one-auth-state"}, "iss": {issuer}, "code": {"one-auth-code"}})
			if scenario == "accepted" {
				if err != nil {
					t.Fatal(err)
				}
				ClearSessionSecrets(session)
				if store.deleted {
					t.Fatal("accepted combined grant revoked")
				}
			} else if err == nil {
				t.Fatal("unproven combined callback accepted")
			}
			var shape *GrantShapeError
			if scenario == "missing setup scope" && (!errors.As(err, &shape) || shape.Total != len(missingSetup) || shape.Space != 1 || shape.Atproto != 1) {
				t.Fatalf("rejected grant did not report its scope counts: %v", err)
			}
			if scenario == "wrong issuer" && tokenCalls != 0 {
				t.Fatal("wrong issuer reached token exchange")
			}
		})
	}
}
