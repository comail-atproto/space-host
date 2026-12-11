package oauthclient

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
)

const loginMemberDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

func TestMailboxLoginScopesCombineOnlyExactSetupAndAppendOnlyAccess(t *testing.T) {
	scopes, err := MailboxLoginScopes(loginMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMailboxLoginGrant(scopes, loginMemberDID, "primary"); err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 3 || scopes[2] != expandedMailboxScope(strings.ReplaceAll(testSteadySpaceScope, testMemberDID, loginMemberDID))+"&manage=create" {
		t.Fatalf("unexpected grant: %v", scopes)
	}
	for _, change := range [][2]string{
		{"&manage=create", ""}, {"manage=create", "manage=create&manage=update"},
		{"manage=create", "manage=create&manage=delete"}, {"action=create", "action=create&action=delete"},
		{"skey=primary", "skey=*"}, {"authority=" + loginMemberDID, "authority=did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"},
		{"collection=email.atmos.folderRevision", "collection=app.example.private"},
	} {
		modified := append([]string(nil), scopes...)
		modified[2] = strings.ReplaceAll(modified[2], change[0], change[1])
		if ValidateMailboxLoginGrant(modified, loginMemberDID, "primary") == nil {
			t.Fatalf("accepted widened/omitted grant %v", change)
		}
	}
	legacy, _ := MailboxScopes(loginMemberDID, "primary")
	manager := &Manager{did: loginMemberDID, spaceKey: "primary", profile: grantMailboxLogin}
	if manager.validateGrant(legacy) == nil {
		t.Fatal("fresh callback accepted grant without setup permission")
	}
	if manager.validateResumedGrant(legacy) != nil {
		t.Fatal("existing steady session lost compatibility")
	}
}

func TestMailboxLoginManagerResumesLegacySessionWithoutSetup(t *testing.T) {
	scopes, _ := MailboxScopes(loginMemberDID, "primary")
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	configScopes, _ := MailboxLoginScopes(loginMemberDID, "primary")
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", configScopes)
	data := oauth.ClientSessionData{AccountDID: syntax.DID(loginMemberDID), SessionID: "legacy", HostURL: "http://127.0.0.1:49999", Scopes: scopes, AccessToken: "synthetic-access", DPoPPrivateKeyMultibase: key.Multibase()}
	store := &testAuthStore{session: data}
	manager := &Manager{app: oauth.NewClientApp(&config, store), did: syntax.DID(loginMemberDID), origin: data.HostURL, spaceKey: "primary", profile: grantMailboxLogin, allowHTTP: true}
	doer, err := manager.AcquireDoer(t.Context(), "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if doer.profile != grantSteady {
		t.Fatal("old grant was promoted to setup authority")
	}
	doer.Close()
	if manager.EnsureMailbox(t.Context(), "legacy") == nil {
		t.Fatal("setup accepted old steady grant")
	}
	if store.deleted {
		t.Fatal("legacy session was revoked")
	}
}

func TestCombinedGrantRefreshKeepsExactCapabilities(t *testing.T) {
	scopes, _ := MailboxLoginScopes(loginMemberDID, "primary")
	requested := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested++
		if r.Header.Get("DPoP") == "" {
			t.Error("refresh omitted DPoP")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("scope") != "" {
			t.Error("refresh did not reuse the authorized exact grant")
		}
		w.Header().Set("DPoP-Nonce", "refreshed-nonce")
		json.NewEncoder(w).Encode(map[string]string{"sub": loginMemberDID, "token_type": "DPoP", "scope": strings.Join(scopes, " "), "access_token": "synthetic-next-access", "refresh_token": "synthetic-next-refresh"})
	}))
	defer server.Close()
	doer, session := newTestSessionDoer(t, server.URL)
	doer.did = loginMemberDID
	session.Data.AccountDID = syntax.DID(loginMemberDID)
	defer doer.Close()
	doer.profile = grantMailboxLogin
	session.Data.Scopes = scopes
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
	session.Config = &config
	session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
	if err := doer.refreshSteadySession(t.Context()); err != nil {
		t.Fatal(err)
	}
	if requested != 1 || session.Data.RefreshToken != "synthetic-next-refresh" || ValidateMailboxLoginGrant(session.Data.Scopes, loginMemberDID, "primary") != nil {
		t.Fatal("combined refresh changed its capabilities")
	}
}

func TestCombinedGrantCreatesPrivateMailboxAndRetainsDurableSession(t *testing.T) {
	scopes, _ := MailboxLoginScopes(loginMemberDID, "primary")
	var server *httptest.Server
	requests := []string{}
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		if r.Header.Get("DPoP") == "" || r.Header.Get("Authorization") == "" {
			t.Error("setup omitted authentication")
		}
		w.Header().Set("DPoP-Nonce", "mailbox-nonce")
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.createSpace":
			io.WriteString(w, `{"uri":"at:space/`+loginMemberDID+`/email.atmos.mailbox/primary"}`)
		case "/xrpc/com.atproto.space.getSpace":
			io.WriteString(w, `{"uri":"at:space/`+loginMemberDID+`/email.atmos.mailbox/primary","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case "/xrpc/com.atproto.memberspace.listMembers":
			io.WriteString(w, `{"members":[]}`)
		default:
			t.Error("unexpected request", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(loginMemberDID), SessionID: "combined", HostURL: server.URL, Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", DPoPPrivateKeyMultibase: key.Multibase()}
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", scopes)
	store := &testAuthStore{session: data}
	app := oauth.NewClientApp(&config, store)
	client, _, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	manager := &Manager{app: app, did: syntax.DID(loginMemberDID), origin: server.URL, spaceKey: "primary", profile: grantMailboxLogin, allowHTTP: true, client: client}
	if err := manager.EnsureMailbox(t.Context(), data.SessionID); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 3 || store.deleted || store.session.RefreshToken != data.RefreshToken {
		t.Fatal("setup did not retain one durable grant")
	}
	assertReturnedSessionSecretsCleared(t, store)
}

func TestCombinedCallbackVerifiesSubjectIssuerAndExactScopeBeforeSetup(t *testing.T) {
	scopes, _ := MailboxLoginScopes(loginMemberDID, "primary")
	missingSetup, _ := MailboxScopes(loginMemberDID, "primary")
	testLoginCallback(t, scopes, missingSetup, "primary", NewMailboxLogin)
}

func TestMailboxLoginRetainsRejectedGrantUntilRevocationCanBeConfirmed(t *testing.T) {
	scopes, _ := MailboxLoginScopes(loginMemberDID, "primary")
	scopes[2] += "&manage=update"
	rejectRevocation := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rejectRevocation {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(loginMemberDID), SessionID: "rejected-callback", HostURL: server.URL, AuthServerURL: server.URL, AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", DPoPPrivateKeyMultibase: key.Multibase()}
	configScopes, _ := MailboxLoginScopes(loginMemberDID, "primary")
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", configScopes)
	store := &testAuthStore{session: data}
	app := oauth.NewClientApp(&config, store)
	client, _, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	manager := &Manager{app: app, did: syntax.DID(loginMemberDID), origin: server.URL, spaceKey: "primary", profile: grantMailboxLogin, allowHTTP: true, client: client}
	app.Client = client
	session, err := manager.sessionFromCallbackData(&data)
	if err != nil {
		t.Fatal(err)
	}
	rejected := manager.rejectSession(t.Context(), syntax.DID(loginMemberDID), data.SessionID, session, repository.ErrUnauthorized)
	if RetainedSessionID(rejected) != data.SessionID || store.deleted {
		t.Fatal("lost the rejected grant's cleanup handle")
	}
	rejectRevocation = false
	if err := manager.RetryRejectedCleanup(t.Context(), data.SessionID); err != nil {
		t.Fatal(err)
	}
	if !store.deleted {
		t.Fatal("confirmed rejection cleanup retained OAuth secrets")
	}
}
