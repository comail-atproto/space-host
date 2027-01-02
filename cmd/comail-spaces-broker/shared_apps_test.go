package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
)

const sharedAppsBroker = "https://inbox.example"

func sharedAppsVault(t *testing.T, name string) (*authvault.Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file, key := filepath.Join(dir, name+".vault"), filepath.Join(dir, name+".key")
	vault, err := authvault.Create(file, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	return vault, file, key
}

// tokenPDS says that every access token is too old, and notes which client asks
// for the next one.
func tokenPDS(t *testing.T) (*httptest.Server, func() (string, bool)) {
	t.Helper()
	client, signed := "", false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth/token" {
			client, signed = r.FormValue("client_id"), r.FormValue("client_assertion") != ""
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
	}))
	t.Cleanup(server.Close)
	return server, func() (string, bool) { return client, signed }
}

func TestEachAppRefreshesWithTheClientOfItsSession(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	fixture, _, options, _, _, _ := calendarBuildFixture(t)
	public, assertionKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	inbox := &inboxLoginRuntime{sharedKey: key}
	server, refreshed := tokenPDS(t)
	keys := options.signingKeys.(calendarKeys)
	keys.origin = server.URL
	options.inbox, options.signingKeys, options.repoKeys = inbox, keys, keys
	appOptions := contactBuildOptions{inbox: inbox, allowHTTP: true, signingKeys: keys, repoKeys: keys}

	apps := map[string]func(t *testing.T) (vault *authvault.Store, profile, ownClient string, scopes []string, use func()){
		"calendar": func(t *testing.T) (*authvault.Store, string, string, []string, func()) {
			vault, file, vaultKey := sharedAppsVault(t, "calendar")
			c := calendarAccountConfig(calendarConfig{Enabled: true, PerAccount: true, Epoch: officialspaces.CalendarCanonicalEpoch, InboxIssuer: fixture.InboxIssuer, ReturnURL: "https://inbox.comail.at/en/calendar",
				InboxAssertionKeyFile: fixture.InboxAssertionKeyFile, VaultFile: file, VaultKeyFile: vaultKey}, onboardingbroker.Account{DID: testAccountDID, PDSOrigin: server.URL, SpaceKey: "primary"})
			handler, err := buildCalendarAccountHandler(t.Context(), sharedAppsBroker, c, vault, options)
			if err != nil {
				t.Fatal(err)
			}
			scopes, _ := oauthclient.CalendarAccountScopes(testAccountDID, "primary", calendar.CanonicalSpaceType)
			return vault, c.OwnerProfileID, calendarOwnerOAuthConfig(sharedAppsBroker, c, c.OwnerProfileID).ClientID, scopes, func() {
				const path = "/calendar/api/v1/calendars"
				bound, digest, now := calendarAccountAssertion(c), sha256.Sum256(nil), time.Now().UTC()
				token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, calendarapi.ActorClaims{CalendarID: bound.CalendarID, SpaceURI: bound.SpaceURI, OwnerDID: bound.OwnerDID, Epoch: bound.Epoch,
					ProfileID: bound.OwnerProfileID, Method: http.MethodGet, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
					RegisteredClaims: jwt.RegisteredClaims{Issuer: bound.Issuer, Subject: testAccountDID, Audience: jwt.ClaimStrings{bound.Audience}, IssuedAt: jwt.NewNumericDate(now),
						ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: rand.Text()}}).SignedString(assertionKey)
				if err != nil {
					t.Fatal(err)
				}
				request := httptest.NewRequest(http.MethodGet, sharedAppsBroker+path, nil)
				request.RequestURI = path
				request.Header.Set("Authorization", "Bearer "+token)
				handler.ServeHTTP(httptest.NewRecorder(), request)
			}
		},
		"contacts": func(t *testing.T) (*authvault.Store, string, string, []string, func()) {
			vault, file, vaultKey := sharedAppsVault(t, "contacts")
			c := *configuredContacts()
			c.PDSOrigin, c.VaultFile, c.VaultKeyFile, c.SessionIDFile, c.ReturnURL = server.URL, file, vaultKey, "", "https://inbox.comail.at/en/contacts"
			personal, _, cleanup, err := buildContactsConsent(t.Context(), sharedAppsBroker, c, appOptions)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cleanup)
			scopes, _ := oauthclient.PersonalAccountScopes("contacts", testAccountDID, "personal")
			return vault, c.ProfileID, contactsOAuthConfig(sharedAppsBroker, c, true, nil).ClientID, scopes, func() { _, _ = personal.Read(t.Context()) }
		},
		"files": func(t *testing.T) (*authvault.Store, string, string, []string, func()) {
			vault, file, vaultKey := sharedAppsVault(t, "files")
			c := *configuredFiles()
			c.PDSOrigin, c.VaultFile, c.VaultKeyFile = server.URL, file, vaultKey
			services, err := buildFilesServices(t.Context(), sharedAppsBroker, c, appOptions)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(services.cleanup)
			scopes, _ := oauthclient.PersonalAccountScopes("files", testAccountDID, "private")
			return vault, c.ProfileID, filesOAuthConfig(sharedAppsBroker, c, appOptions).ClientID, scopes, func() { _ = services.access.Verify(t.Context()) }
		},
		"dropbat": func(t *testing.T) (*authvault.Store, string, string, []string, func()) {
			vault, file, vaultKey := sharedAppsVault(t, "dropbat")
			drive := &dropbatVault{file: file, key: vaultKey}
			t.Cleanup(drive.close)
			runtime := &dropbatRuntime{origin: sharedAppsBroker, did: testAccountDID, pdsOrigin: server.URL, files: *configuredFiles(), options: appOptions, vault: drive}
			scopes, _ := oauthclient.DropbatScopes(testAccountDID)
			profile := dropbatProfile(testAccountDID)
			return vault, profile, sharedAppsBroker + "/oauth/dropbat/client/" + profile + "/metadata.json", scopes, func() { _, _ = runtime.List(t.Context(), false) }
		},
		"atdrive": func(t *testing.T) (*authvault.Store, string, string, []string, func()) {
			vault, file, vaultKey := sharedAppsVault(t, "atdrive")
			drive := &dropbatVault{file: file, key: vaultKey}
			t.Cleanup(drive.close)
			runtime := &atdriveRuntime{origin: sharedAppsBroker, did: testAccountDID, pdsOrigin: server.URL, files: *configuredFiles(), options: appOptions, vault: drive}
			scopes, _ := oauthclient.AtdriveScopes(testAccountDID)
			profile := atdriveProfile(testAccountDID)
			return vault, profile, sharedAppsBroker + "/oauth/atdrive/client/" + profile + "/metadata.json", scopes, func() { _, _ = runtime.List(t.Context()) }
		},
	}
	for name, app := range apps {
		t.Run(name, func(t *testing.T) {
			vault, profile, ownClient, scopes, use := app(t)
			dpop, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			state := strings.Repeat("A", 22)
			for id, want := range map[string]string{state: ownClient, oauthclient.SharedAppSessionID(state): sharedAppsBroker + "/oauth-client-metadata.json"} {
				if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(testAccountDID), SessionID: id, HostURL: server.URL, AuthServerURL: server.URL,
					AuthServerTokenEndpoint: server.URL + "/oauth/token", AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", Scopes: slices.Clone(scopes), DPoPPrivateKeyMultibase: dpop.Multibase()}); err != nil {
					t.Fatal(err)
				}
				if ref, err := calendarprofile.Read(t.Context(), vault, profile); err == nil {
					if err := calendarprofile.Forget(t.Context(), vault, profile, ref); err != nil {
						t.Fatal(err)
					}
				}
				if err := calendarprofile.Promote(t.Context(), vault, profile, id); err != nil {
					t.Fatal(err)
				}
				use()
				if client, signed := refreshed(); client != want || signed != (want != ownClient || name == "dropbat" || name == "atdrive") {
					t.Fatalf("session %q refreshed as %q, signed=%t", id, client, signed)
				}
			}
		})
	}
}

// sharedFlowManager starts a sign-in without a PDS.
type sharedFlowManager struct {
	calendaroauth.Manager
	state string
}

func (m sharedFlowManager) ClientMetadata() oauth.ClientMetadata { return oauth.ClientMetadata{} }
func (m sharedFlowManager) StartDetailed(context.Context) (oauthclient.StartResult, error) {
	return oauthclient.StartResult{AuthorizationURL: "https://pds.example/authorize", State: m.state, SharedApp: true}, nil
}

func startSharedFlow(t *testing.T, vault *authvault.Store, kind, did, state string) {
	t.Helper()
	returnPage := kind
	if kind == calendaroauth.KindDropbat {
		returnPage = "files"
	}
	browser, err := calendaroauth.New(calendaroauth.Config{Kind: kind, BrokerOrigin: sharedAppsBroker, ReturnURL: "https://inbox.comail.at/en/" + returnPage, OwnerDID: did, Store: vault, Secure: true,
		OwnerData: calendaroauth.Profile{ID: "profile", DID: did, Origin: "https://pds.example", Manager: sharedFlowManager{state: state}}, PrepareOwner: func(context.Context, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issueOwnerConsent(t.Context(), browser)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	browser.ServeHTTP(response, httptest.NewRequest(http.MethodGet, sharedAppsBroker+"/oauth/"+kind+"/tickets/"+ticket, nil))
	if response.Code != http.StatusSeeOther {
		t.Fatal("start", response.Code)
	}
}

type markedRuntime struct{ http.Handler }

func (markedRuntime) Close() {}

func TestSharedCallbackGoesToTheAccountThatStartedIt(t *testing.T) {
	accounts := []onboardingbroker.Account{}
	states := map[string]string{}
	for _, letter := range []string{"a", "b"} {
		did := "did:plc:" + strings.Repeat(letter, 24)
		accounts = append(accounts, onboardingbroker.Account{DID: did, PDSOrigin: "https://" + letter + ".example", SpaceKey: "primary"})
		states[did] = strings.Repeat(letter, 21) + "A"
	}
	directory, err := onboardingbroker.NewAccountDirectory(accounts)
	if err != nil {
		t.Fatal(err)
	}
	mark := func(did string) markedRuntime {
		return markedRuntime{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Account", did) })}
	}
	contacts, files := *configuredContacts(), *configuredFiles()
	contacts.PerAccount, files.PerAccount = true, true
	for _, kind := range []string{"calendar", "contacts", "files", calendaroauth.KindDropbat} {
		t.Run(kind, func(t *testing.T) {
			vault, file, vaultKey := sharedAppsVault(t, kind)
			var runtime http.Handler
			path := "/oauth/" + kind + "/callback/" + oauthclient.SharedCallbackID
			if kind == "calendar" {
				path = "/oauth/calendar/owner/callback/" + oauthclient.SharedCallbackID
				accountsRuntime := newCalendarAccountsRuntime(sharedAppsBroker, calendarConfig{Enabled: true, PerAccount: true, VaultFile: file, VaultKeyFile: vaultKey}, directory, nil,
					func(_ context.Context, c calendarConfig, _ *authvault.Store) (http.Handler, error) {
						return mark(c.OwnerDID), nil
					})
				accountsRuntime.inboxLogin = true
				t.Cleanup(accountsRuntime.Close)
				runtime = accountsRuntime
			} else {
				contacts.VaultFile, contacts.VaultKeyFile, files.VaultFile, files.VaultKeyFile = file, vaultKey, file, vaultKey
				groupware := newContactsAccountsRuntime(sharedAppsBroker, contacts, directory, contactBuildOptions{})
				switch kind {
				case "files":
					groupware = newFilesAccountsRuntime(sharedAppsBroker, files, directory, contactBuildOptions{})
				case calendaroauth.KindDropbat:
					var closeRuntime func()
					groupware, closeRuntime = newDropbatAccountsRuntime(sharedAppsBroker, files, directory, contactBuildOptions{})
					t.Cleanup(closeRuntime)
				}
				groupware.build = func(account onboardingbroker.Account) groupwareRuntime { return mark(account.DID) }
				runtime = groupware
			}
			for did, state := range states {
				startSharedFlow(t, vault, kind, did, state)
			}
			unknown, outsider := strings.Repeat("c", 21)+"A", strings.Repeat("d", 21)+"A"
			startSharedFlow(t, vault, kind, "did:plc:dddddddddddddddddddddddd", outsider)
			want := map[string]string{unknown: "", outsider: "", "": "", "not a state": ""}
			for did, state := range states {
				want[state] = did
			}
			for state, did := range want {
				response := httptest.NewRecorder()
				query := url.Values{"state": {state}, "iss": {"https://pds.example"}, "code": {"code"}}
				runtime.ServeHTTP(response, httptest.NewRequest(http.MethodGet, sharedAppsBroker+path+"?"+query.Encode(), nil))
				if got := response.Header().Get("Account"); got != did || did == "" && response.Code != http.StatusNotFound {
					t.Fatalf("state %q went to %q, want %q (%d)", state, got, did, response.Code)
				}
			}
		})
	}
}

func TestOnlyTheSharedKeyChangesTheClientOfAnApp(t *testing.T) {
	var cfg oauthclient.Config
	(*inboxLoginRuntime)(nil).shareClient(&cfg)
	(&inboxLoginRuntime{}).shareClient(&cfg)
	if cfg.SharedInboxKey != nil || cfg.StartWithSharedInbox {
		t.Fatal("an app uses a client that has no key")
	}
}
