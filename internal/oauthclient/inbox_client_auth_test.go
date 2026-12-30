package oauthclient

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/golang-jwt/jwt/v5"
)

func TestInboxRefreshAuthenticatesNewGrantsAndPreservesOldMailClients(t *testing.T) {
	const currentID = "https://broker.example/oauth/client/fullclient/steady.json"
	const legacyID = "https://broker.example/oauth/client/mailclient/steady.json"
	const sharedID = "https://broker.example/oauth-client-metadata.json"
	for _, clientID := range []string{legacyID, currentID, sharedID} {
		t.Run(clientID, func(t *testing.T) {
			legacy, shared := clientID == legacyID, clientID == sharedID
			key, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			sharedKey, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			public, _ := key.PublicKey()
			if shared {
				public, _ = sharedKey.PublicKey()
			}
			scopes, _ := InboxLoginScopes(testMemberDID, "primary")
			if clientID == currentID {
				scopes, _ = allAppsInboxScopes(testMemberDID, "primary")
			} else if legacy {
				scopes, _ = MailboxLoginScopes(testMemberDID, "primary")
			}
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.ParseForm() != nil || r.Form.Get("refresh_token") != "synthetic-refresh" || r.Header.Get("DPoP") == "" {
					t.Error("refresh authentication was incomplete")
				}
				if legacy {
					if r.Form.Get("client_id") != legacyID || r.Form.Get("client_assertion") != "" {
						t.Error("old mail grant changed client identity or authentication method")
					}
				} else {
					if r.Form.Get("client_id") != clientID || r.Form.Get("client_assertion_type") != oauth.ClientAssertionJWTBearer {
						t.Error("full grant omitted confidential client authentication")
					}
					parts := strings.Split(r.Form.Get("client_assertion"), ".")
					if len(parts) != 3 {
						t.Error("client assertion missing")
						w.WriteHeader(400)
						return
					}
					signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
					if public.HashAndVerify([]byte(parts[0]+"."+parts[1]), signature) != nil {
						t.Error("client assertion signature was not verified by published key")
					}
					payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
					var claims struct {
						Issuer   string           `json:"iss"`
						Subject  string           `json:"sub"`
						Audience jwt.ClaimStrings `json:"aud"`
						ID       string           `json:"jti"`
						Issued   int64            `json:"iat"`
						Expires  int64            `json:"exp"`
					}
					if json.Unmarshal(payload, &claims) != nil || claims.Issuer != clientID || claims.Subject != clientID || len(claims.Audience) != 1 || claims.Audience[0] != "http://"+r.Host || claims.ID == "" || claims.Expires <= time.Now().Unix() || claims.Expires-claims.Issued > 300 {
						t.Error("client assertion was not bound to this client and provider")
					}
				}
				w.Header().Set("DPoP-Nonce", "synthetic-nonce")
				refreshed := scopes
				if shared {
					refreshed = SharedInboxLoginScopes()
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "token_type": "DPoP", "scope": strings.Join(refreshed, " "), "access_token": "synthetic-next-access", "refresh_token": "synthetic-next-refresh"})
			}))
			defer server.Close()
			_, store := inboxTestManager(t, scopes, server.URL)
			store.session.AuthServerURL, store.session.AuthServerTokenEndpoint = server.URL, server.URL+"/oauth/token"
			if shared {
				data := store.session
				if err := (sharedInboxAuthStore{store, sharedInboxSessionPrefix}).SaveSession(t.Context(), data); err != nil {
					t.Fatal(err)
				}
				if store.session.SessionID != sharedInboxSessionPrefix+data.SessionID {
					t.Fatal("shared grant lost its client identity at storage")
				}
			}
			manager, err := NewInboxLogin(Config{DID: testMemberDID, Origin: server.URL, SpaceKey: "primary", ClientID: currentID, LegacyClientID: legacyID, CallbackURL: "https://broker.example/oauth/steady/callback", AllowHTTP: true, ClientAssertionKey: key, ClientAssertionKeyID: "synthetic-client-key", SharedInboxKey: sharedKey}, store)
			if err != nil {
				t.Fatal(err)
			}
			view, err := manager.AcquireDoer(t.Context(), store.session.SessionID)
			if err != nil {
				t.Fatal(err)
			}
			err = view.refreshSteadySession(t.Context())
			view.Close()
			if err != nil || calls != 1 || store.session.RefreshToken != "synthetic-next-refresh" || !sameStringSet(store.session.Scopes, scopes) {
				t.Fatalf("grant did not refresh with its own client identity: %v calls=%d", err, calls)
			}
		})
	}
}

func TestInboxProductionLoginRejectsAnUnauthenticatedServer(t *testing.T) {
	_, err := NewInboxLogin(Config{DID: testMemberDID, Origin: "https://pds.example", SpaceKey: "mail", ClientID: "https://broker.example/oauth/client/fullclient/steady.json", CallbackURL: "https://broker.example/oauth/steady/callback"}, &testAuthStore{})
	if err == nil {
		t.Fatal("production Inbox login could force repeated consent as a public client")
	}
}
