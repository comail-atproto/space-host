package oauthclient

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/repository"
)

const calendarAuthorityDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
const calendarDelegation = "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl"

func calendarSessionConfig(did, origin string) CalendarConfig {
	return CalendarConfig{Config: Config{DID: did, Origin: origin, SpaceKey: "shared", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, AuthorityDID: calendarAuthorityDID}
}
func calendarSessionVault(t *testing.T) (*authvault.Store, string, string) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	vault, key := filepath.Join(directory, "oauth.enc"), filepath.Join(directory, "oauth.key")
	store, err := authvault.Create(vault, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store, vault, key
}
func saveCalendarAuthRequest(t *testing.T, store *authvault.Store, did, origin string) {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	subject := syntax.DID(did)
	err = store.SaveAuthRequestInfo(t.Context(), oauth.AuthRequestData{State: "calendar-auth-state", AccountDID: &subject, AuthServerURL: origin, AuthServerTokenEndpoint: origin + "/oauth/token", AuthServerRevocationEndpoint: origin + "/oauth/revoke", PKCEVerifier: "synthetic-pkce", DPoPPrivateKeyMultibase: key.Multibase()})
	if err != nil {
		t.Fatal(err)
	}
}
func calendarCallback(origin string) url.Values {
	return url.Values{"state": {"calendar-auth-state"}, "iss": {origin}, "code": {"synthetic-code"}}
}

func TestCalendarSessionPersistsAcrossRestartRefreshesAndMintsExactForeignSpaceDelegation(t *testing.T) {
	for _, namespace := range []string{"email.atmos.calendarPrototype", "email.atmos.calendar"} {
		t.Run(namespace, func(t *testing.T) { testCalendarSessionProfile(t, namespace) })
	}
}

func testCalendarSessionProfile(t *testing.T, namespace string) {
	for _, actor := range []struct{ name, did string }{{"member", testMemberDID}, {"owner", calendarAuthorityDID}} {
		t.Run(actor.name, func(t *testing.T) {
			did := actor.did
			scopes, err := CalendarScopes(calendarAuthorityDID, "shared", did == calendarAuthorityDID, namespace)
			if err != nil {
				t.Fatal(err)
			}
			tokenCalls, delegationCalls, revocations := 0, 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("DPoP") == "" {
					t.Error("OAuth request omitted DPoP")
				}
				w.Header().Set("DPoP-Nonce", "calendar-provider-nonce")
				switch r.URL.Path {
				case "/oauth/token":
					tokenCalls++
					if err := r.ParseForm(); err != nil {
						t.Error(err)
						return
					}
					access, refresh := "synthetic-calendar-access", "synthetic-calendar-refresh"
					if tokenCalls == 2 {
						if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != refresh || r.Form.Get("scope") != "" {
							t.Error("refresh changed authorized grant")
						}
						access, refresh = "synthetic-rotated-access", "synthetic-rotated-refresh"
					} else if r.Form.Get("grant_type") != "authorization_code" {
						t.Error("callback did not exchange authorization code")
					}
					json.NewEncoder(w).Encode(map[string]string{"sub": did, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": access, "refresh_token": refresh})
				case "/xrpc/com.atproto.space.getDelegationToken":
					delegationCalls++
					want := "at:space/" + calendarAuthorityDID + "/" + namespace + "/shared"
					if r.Method != http.MethodGet || len(r.URL.Query()) != 1 || r.URL.Query().Get("space") != want {
						t.Error("delegation substituted actor mailbox for calendar authority")
					}
					if delegationCalls == 1 {
						w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					if r.Header.Get("Authorization") != "DPoP synthetic-rotated-access" {
						t.Error("resource did not use persisted rotated token")
					}
					json.NewEncoder(w).Encode(map[string]string{"token": calendarDelegation})
				case "/oauth/revoke":
					revocations++
				default:
					t.Error("unexpected OAuth request")
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			store, vault, key := calendarSessionVault(t)
			cfg := calendarSessionConfig(did, server.URL)
			cfg.CalendarNamespace = namespace
			manager, err := NewCalendar(cfg, store)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(strings.Fields(manager.ClientMetadata().Scope), scopes) {
				t.Fatal("metadata did not request exact calendar role")
			}
			saveCalendarAuthRequest(t, store, did, server.URL)
			session, err := manager.Finish(t.Context(), calendarCallback(server.URL))
			if err != nil {
				t.Fatal(err)
			}
			sessionID := session.Data.SessionID
			ClearSessionSecrets(session)
			if _, err := manager.Finish(t.Context(), calendarCallback(server.URL)); !errors.Is(err, ErrInvalidCallback) || tokenCalls != 1 {
				t.Fatal("callback replay reached token exchange")
			}
			if err := manager.EnsureMailbox(t.Context(), sessionID); !errors.Is(err, repository.ErrUnauthorized) {
				t.Fatal("calendar session can provision mailbox")
			}
			store.Close()
			reopened, err := authvault.Open(vault, key)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			manager, err = NewCalendar(cfg, reopened)
			if err != nil {
				t.Fatal(err)
			}
			doer, err := manager.AcquireDoer(t.Context(), sessionID)
			if err != nil {
				t.Fatal(err)
			}
			err = doer.WithDelegation(t.Context(), func(token string) error {
				if token != calendarDelegation {
					t.Fatal("delegation token mismatch")
				}
				return nil
			})
			doer.Close()
			if err != nil {
				t.Fatal(err)
			}
			saved, err := reopened.GetSession(t.Context(), syntax.DID(did), sessionID)
			if err != nil || saved.AccessToken != "synthetic-rotated-access" || saved.RefreshToken != "synthetic-rotated-refresh" || ValidateCalendarGrant(saved.Scopes, calendarAuthorityDID, "shared", did == calendarAuthorityDID, namespace) != nil || tokenCalls != 2 || delegationCalls != 2 {
				t.Fatal("calendar refresh did not persist exact session")
			}
			encoded, err := os.ReadFile(vault)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), saved.AccessToken) || strings.Contains(string(encoded), saved.RefreshToken) || strings.Contains(string(encoded), did) {
				t.Fatal("calendar session persisted in plaintext")
			}
			if err := manager.RevokeAndDelete(t.Context(), sessionID); err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.GetSession(t.Context(), syntax.DID(did), sessionID); !errors.Is(err, authvault.ErrNotFound) || revocations != 2 {
				t.Fatal("calendar retirement did not revoke both tokens before deletion")
			}
		})
	}
}

func TestCalendarCallbackRejectsWrongIdentityIssuerAndCapabilities(t *testing.T) {
	for _, scenario := range []string{"wrong subject", "wrong issuer", "mailbox", "owner escalation", "other authority", "other key", "blob", "manage", "update"} {
		t.Run(scenario, func(t *testing.T) {
			scopes, _ := CalendarScopes(calendarAuthorityDID, "shared", false)
			subject := testMemberDID
			switch scenario {
			case "wrong subject":
				subject = calendarAuthorityDID
			case "mailbox":
				scopes, _ = MailboxScopes(testMemberDID, "shared")
			case "owner escalation":
				scopes, _ = CalendarScopes(calendarAuthorityDID, "shared", true)
			case "other authority":
				scopes, _ = CalendarScopes(testMemberDID, "shared", false)
			case "other key":
				scopes, _ = CalendarScopes(calendarAuthorityDID, "other", false)
			case "blob":
				scopes = append(scopes, "blob:message/rfc822")
			case "manage":
				scopes[1] += "&manage=update"
			case "update":
				scopes[1] += "&action=update"
			}
			tokenCalls, revocations := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth/revoke" {
					revocations++
					return
				}
				tokenCalls++
				json.NewEncoder(w).Encode(map[string]string{"sub": subject, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-rejected-access", "refresh_token": "synthetic-rejected-refresh"})
			}))
			defer server.Close()
			store, _, _ := calendarSessionVault(t)
			manager, err := NewCalendar(calendarSessionConfig(testMemberDID, server.URL), store)
			if err != nil {
				t.Fatal(err)
			}
			saveCalendarAuthRequest(t, store, testMemberDID, server.URL)
			callback := calendarCallback(server.URL)
			if scenario == "wrong issuer" {
				callback.Set("iss", "https://foreign.example")
			}
			if session, err := manager.Finish(t.Context(), callback); err == nil || session != nil {
				t.Fatal("invalid calendar callback accepted")
			}
			if _, err := store.GetSession(t.Context(), syntax.DID(testMemberDID), "calendar-auth-state"); !errors.Is(err, authvault.ErrNotFound) {
				t.Fatal("rejected grant retained as usable session")
			}
			if scenario == "wrong issuer" && tokenCalls != 0 {
				t.Fatal("foreign issuer reached token exchange")
			}
			if scenario != "wrong issuer" && scenario != "wrong subject" && revocations != 2 {
				t.Fatal("rejected calendar grant not revoked")
			}
		})
	}
}

func TestCalendarMetadataBindsAuthoritySeparatelyFromMember(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	cfg := calendarSessionConfig(testMemberDID, server.URL)
	cfg.CallbackURL = "https://spaces.example/oauth/calendar/callback"
	base := "https://spaces.example/oauth/calendar/client-metadata.json"
	cfg.ClientID = base + "?" + (url.Values{"authority": {calendarAuthorityDID}, "skey": {"shared"}}).Encode()
	if _, err := NewCalendar(cfg, &testAuthStore{}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*CalendarConfig){
		func(c *CalendarConfig) { c.AuthorityDID = "*" },
		func(c *CalendarConfig) { c.SpaceKey = "*" },
		func(c *CalendarConfig) {
			c.ClientID = base + "?" + (url.Values{"authority": {testMemberDID}, "skey": {"shared"}}).Encode()
		},
	} {
		changed := cfg
		change(&changed)
		if _, err := NewCalendar(changed, &testAuthStore{}); err == nil {
			t.Fatal("mismatched calendar metadata accepted")
		}
	}
	mailbox, err := New(cfg.Config, &testAuthStore{})
	if err == nil || mailbox != nil {
		t.Fatal("mailbox manager accepted foreign calendar metadata")
	}
}

func TestCalendarRefreshRejectsRoleOrTargetChangesBeforePersistingTokens(t *testing.T) {
	for _, scenario := range []string{"owner escalation", "other authority", "wrong subject", "mailbox"} {
		t.Run(scenario, func(t *testing.T) {
			original, _ := CalendarScopes(calendarAuthorityDID, "shared", false)
			granted := original
			subject := testMemberDID
			switch scenario {
			case "owner escalation":
				granted, _ = CalendarScopes(calendarAuthorityDID, "shared", true)
			case "other authority":
				granted, _ = CalendarScopes(testMemberDID, "shared", false)
			case "wrong subject":
				subject = calendarAuthorityDID
			case "mailbox":
				granted, _ = MailboxScopes(testMemberDID, "shared")
			}
			tokenCalls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tokenCalls++
				if r.URL.Path != "/oauth/token" || r.Header.Get("DPoP") == "" {
					t.Error("unexpected refresh request")
				}
				w.Header().Set("DPoP-Nonce", "rotated-auth-nonce")
				json.NewEncoder(w).Encode(map[string]string{"sub": subject, "scope": strings.Join(granted, " "), "token_type": "DPoP", "access_token": "synthetic-widened-access", "refresh_token": "synthetic-widened-refresh"})
			}))
			defer server.Close()
			store, _, _ := calendarSessionVault(t)
			key, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			data := oauth.ClientSessionData{AccountDID: syntax.DID(testMemberDID), SessionID: "calendar-session", HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", Scopes: original, AccessToken: "synthetic-original-access", RefreshToken: "synthetic-original-refresh", DPoPPrivateKeyMultibase: key.Multibase()}
			if err := store.SaveSession(t.Context(), data); err != nil {
				t.Fatal(err)
			}
			manager, err := NewCalendar(calendarSessionConfig(testMemberDID, server.URL), store)
			if err != nil {
				t.Fatal(err)
			}
			doer, err := manager.AcquireDoer(t.Context(), data.SessionID)
			if err != nil {
				t.Fatal(err)
			}
			defer doer.Close()
			if err := doer.refreshSteadySession(t.Context()); !errors.Is(err, repository.ErrUnauthorized) {
				t.Fatal("changed refresh grant accepted")
			}
			saved, err := store.GetSession(t.Context(), data.AccountDID, data.SessionID)
			if err != nil || saved.AccessToken != data.AccessToken || saved.RefreshToken != data.RefreshToken || !reflect.DeepEqual(saved.Scopes, data.Scopes) || tokenCalls != 1 {
				t.Fatal("rejected token rotation changed durable session")
			}
		})
	}
}

func TestCalendarAndMailboxManagersRejectEachOthersResumedSessions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("invalid resumed grant reached provider") }))
	defer server.Close()
	for _, calendarManager := range []bool{true, false} {
		store, _, _ := calendarSessionVault(t)
		key, err := atcrypto.GeneratePrivateKeyP256()
		if err != nil {
			t.Fatal(err)
		}
		var scopes []string
		var manager *Manager
		cfg := calendarSessionConfig(testMemberDID, server.URL)
		if calendarManager {
			scopes, _ = MailboxScopes(testMemberDID, "shared")
			manager, err = NewCalendar(cfg, store)
		} else {
			scopes, _ = CalendarScopes(calendarAuthorityDID, "shared", false)
			manager, err = New(cfg.Config, store)
		}
		if err != nil {
			t.Fatal(err)
		}
		data := oauth.ClientSessionData{AccountDID: syntax.DID(testMemberDID), SessionID: "wrong-profile", HostURL: server.URL, Scopes: scopes, AccessToken: "synthetic-access", DPoPPrivateKeyMultibase: key.Multibase()}
		if err := store.SaveSession(t.Context(), data); err != nil {
			t.Fatal(err)
		}
		if doer, err := manager.AcquireDoer(t.Context(), data.SessionID); !errors.Is(err, repository.ErrUnauthorized) || doer != nil {
			t.Fatal("foreign profile resumed as authorized session")
		}
	}
}
