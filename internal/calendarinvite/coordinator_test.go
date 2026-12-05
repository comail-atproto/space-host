package calendarinvite

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const owner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
const member = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
const space = "at://" + owner + "/space/email.atmos.calendarPrototype/shared"
const origin = "https://member.example"

var testNow = time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
var nonce = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
var authState = base64.RawURLEncoding.EncodeToString([]byte("synthetic-state!"))

type scriptedOAuth struct {
	mu                         sync.Mutex
	beforeFinish               func()
	scopes                     []string
	finished, resumed, started int
	session                    *oauth.ClientSessionData
	finishErr                  error
	finishHook                 func(*oauth.ClientSessionData)
}

func (d *scriptedOAuth) ClientMetadata() oauth.ClientMetadata {
	return oauth.ClientMetadata{Scope: strings.Join(d.scopes, " ")}
}
func (d *scriptedOAuth) StartDetailed(context.Context) (oauthclient.StartResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.started++
	return oauthclient.StartResult{State: authState, AuthorizationURL: origin + "/authorize?request_uri=synthetic"}, nil
}
func (d *scriptedOAuth) Finish(_ context.Context, values url.Values) (*oauth.ClientSession, error) {
	if d.beforeFinish != nil {
		d.beforeFinish()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.finished++
	if d.finishErr != nil {
		return nil, d.finishErr
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(member), SessionID: values.Get("state"), HostURL: origin, Scopes: d.scopes, AccessToken: "synthetic-oauth-access", RefreshToken: "synthetic-oauth-refresh"}
	if d.finishHook != nil {
		d.finishHook(&data)
	}
	d.session = &data
	copy := data
	return &oauth.ClientSession{Data: &copy}, nil
}
func (d *scriptedOAuth) Resume(_ context.Context, id string) (*oauth.ClientSession, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.resumed++
	if d.session == nil || d.session.SessionID != id {
		return nil, errors.New("no session")
	}
	copy := *d.session
	return &oauth.ClientSession{Data: &copy}, nil
}
func testCoordinator(t *testing.T) (*Coordinator, *authvault.Store, *scriptedOAuth, string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, key := filepath.Join(dir, "oauth.enc"), filepath.Join(dir, "oauth.key")
	store, err := authvault.Create(vault, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	scopes, err := oauthclient.CalendarScopes(owner, "shared", false)
	if err != nil {
		t.Fatal(err)
	}
	driver := &scriptedOAuth{scopes: scopes}
	c, err := newCoordinator(Config{SpaceURI: space, MemberDID: member, MemberOrigin: origin, Role: "editor", PolicyID: "policy-one", ExpiresAt: testNow.Add(time.Hour)}, store, driver)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow }
	return c, store, driver, vault, key
}
func callback() url.Values {
	return url.Values{"state": {authState}, "iss": {origin}, "code": {"synthetic-code"}}
}

func TestInvitationRequiresFreshCallbackPersistsAndRetriesAfterRestart(t *testing.T) {
	c, store, driver, vault, key := testCoordinator(t)
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); err == nil {
		t.Fatal("invitation alone accepted")
	}
	started, err := c.Start(t.Context(), invitation.Token, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if started.AuthorizationURL == "" {
		t.Fatal("no authorization URL")
	}
	repeated, err := c.Start(t.Context(), invitation.Token, nonce)
	if err != nil || repeated != started || driver.started != 1 {
		t.Fatal("start retry created another OAuth flow")
	}
	receipt, err := c.Accept(t.Context(), invitation.Token, nonce, callback())
	if err != nil {
		t.Fatal(err)
	}
	if receipt.MemberDID != member || receipt.SpaceURI != space || receipt.Role != "editor" || receipt.PolicyID != "policy-one" || driver.finished != 1 {
		t.Fatal("receipt does not bind accepted invitation")
	}
	store.Close()
	reopened, err := authvault.Open(vault, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restored, err := newCoordinator(c.config, reopened, driver)
	if err != nil {
		t.Fatal(err)
	}
	restored.now = c.now
	retry, err := restored.Accept(t.Context(), invitation.Token, nonce, callback())
	if err != nil || retry != receipt || driver.finished != 1 {
		t.Fatal("lost response did not return original acceptance")
	}
	encoded, err := os.ReadFile(vault)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{invitation.Token, nonce, space, member, "synthetic-code", "synthetic-oauth-access", "synthetic-oauth-refresh"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("private invitation material stored in plaintext")
		}
	}
	if strings.Contains(receipt.String(), member) || strings.Contains(invitation.String(), invitation.Token) {
		t.Fatal("formatted invitation leaks private data")
	}
}
func TestInvitationRejectsSubstitutedBrowserStateCallbackAndGrant(t *testing.T) {
	for _, scenario := range []string{"nonce", "state", "issuer", "duplicate state", "owner grant", "wrong subject", "wrong PDS", "wrong session", "empty access token"} {
		t.Run(scenario, func(t *testing.T) {
			c, _, driver, _, _ := testCoordinator(t)
			invitation, err := c.Create(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
				t.Fatal(err)
			}
			values := callback()
			browser := nonce
			switch scenario {
			case "nonce":
				browser = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
			case "state":
				values.Set("state", "other")
			case "issuer":
				values.Set("iss", "https://foreign.example")
			case "duplicate state":
				values.Add("state", authState)
			case "empty access token":
				driver.finishHook = func(data *oauth.ClientSessionData) { data.AccessToken = "" }
			case "owner grant":
				driver.scopes, _ = oauthclient.CalendarScopes(owner, "shared", true)
			case "wrong subject", "wrong PDS", "wrong session":
				driver.finishErr = errors.New("lost callback response")
				if _, err := c.Accept(t.Context(), invitation.Token, nonce, values); err == nil {
					t.Fatal("failed callback accepted")
				}
				driver.finishErr = nil
				driver.session = &oauth.ClientSessionData{AccountDID: syntax.DID(member), SessionID: authState, HostURL: origin, Scopes: driver.scopes, AccessToken: "synthetic-recovered-access"}
				if scenario == "wrong subject" {
					driver.session.AccountDID = syntax.DID(owner)
				}
				if scenario == "wrong PDS" {
					driver.session.HostURL = "https://foreign.example"
				}
				if scenario == "wrong session" {
					driver.session.SessionID = "another-session"
				}
			}
			if _, err := c.Accept(t.Context(), invitation.Token, browser, values); err == nil {
				t.Fatal("substituted invitation acceptance succeeded")
			}
		})
	}
}

type failAcceptanceStore struct {
	recordStore
	fail bool
}

func (s *failAcceptanceStore) CompareAndSwapRecord(ctx context.Context, name string, old, next []byte, expiry time.Time) (bool, error) {
	if s.fail && strings.Contains(string(next), `"status":"accepted"`) {
		return false, errors.New("SECRET persistence failure")
	}
	return s.recordStore.CompareAndSwapRecord(ctx, name, old, next, expiry)
}
func TestInvitationRecoversCallbackAfterAcceptancePersistenceFailure(t *testing.T) {
	c, store, driver, _, _ := testCoordinator(t)
	failure := &failAcceptanceStore{recordStore: store, fail: true}
	c.store = failure
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "SECRET") {
		t.Fatal("failed persistence acknowledged or leaked")
	}
	failure.fail = false
	restored, err := newCoordinator(c.config, store, driver)
	if err != nil {
		t.Fatal(err)
	}
	restored.now = c.now
	receipt, err := restored.Accept(t.Context(), invitation.Token, nonce, callback())
	if err != nil || receipt.MemberDID != member || driver.finished != 1 || driver.resumed != 1 {
		t.Fatal("persisted callback session not recovered")
	}
	changed := callback()
	changed.Set("code", "different-code")
	if _, err := restored.Accept(t.Context(), invitation.Token, nonce, changed); err == nil {
		t.Fatal("reused callback identity with another code")
	}
}
func TestInvitationExpiresWithoutAcceptingOrExchangingTokens(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(16 * time.Minute) }
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); !errors.Is(err, ErrExpired) || driver.finished != 0 {
		t.Fatal("expired browser flow accepted")
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if _, err := c.Start(t.Context(), invitation.Token, nonce); !errors.Is(err, ErrExpired) {
		t.Fatal("expired invitation started")
	}
}

func TestConcurrentCallbacksExchangeOneCodeAndAcknowledgeOneReceipt(t *testing.T) {
	c, store, driver, _, _ := testCoordinator(t)
	other, err := newCoordinator(c.config, store, driver)
	if err != nil {
		t.Fatal(err)
	}
	other.now = c.now
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	driver.beforeFinish = func() { close(entered); <-release }
	done := make(chan error, 1)
	go func() { _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); done <- err }()
	<-entered
	if _, err := other.Accept(t.Context(), invitation.Token, nonce, callback()); !errors.Is(err, ErrAuthentication) {
		t.Fatal("unfinished callback acknowledged")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := other.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil || driver.finished != 1 {
		t.Fatal("concurrent callback exchanged another code")
	}
}
func TestInvitationRejectsChangedConfigAndCorruptPrivateState(t *testing.T) {
	for _, scenario := range []string{"role", "policy", "space", "member", "origin", "corrupt", "duplicate JSON"} {
		t.Run(scenario, func(t *testing.T) {
			c, store, driver, _, _ := testCoordinator(t)
			invitation, err := c.Create(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			cfg := c.config
			switch scenario {
			case "role":
				cfg.Role = "viewer"
			case "policy":
				cfg.PolicyID = "policy-two"
			case "space":
				cfg.SpaceURI = strings.Replace(space, "shared", "another", 1)
				driver.scopes, _ = oauthclient.CalendarScopes(owner, "another", false)
			case "member":
				cfg.MemberDID = "did:plc:cccccccccccccccccccccccc"
			case "origin":
				cfg.MemberOrigin = "https://another.example"
			case "corrupt", "duplicate JSON":
				name, _ := recordName(invitation.Token)
				value := []byte(`{"version":1}`)
				if scenario == "duplicate JSON" {
					old, err := store.GetRecord(t.Context(), name)
					if err != nil {
						t.Fatal(err)
					}
					value = []byte(strings.Replace(string(old), `"version":1`, `"version":1,"version":1`, 1))
				}
				if err := store.SetRecord(t.Context(), name, value, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			changed, err := newCoordinator(cfg, store, driver)
			if err != nil {
				t.Fatal(err)
			}
			changed.now = c.now
			if _, err := changed.Start(t.Context(), invitation.Token, nonce); !errors.Is(err, ErrInvalid) || driver.started != 0 {
				t.Fatal("changed invitation reached OAuth")
			}
		})
	}
}
func TestInvitationRequiresExactMemberGrantAndSafeConfig(t *testing.T) {
	c, store, driver, _, _ := testCoordinator(t)
	for _, alter := range []func(*Config){
		func(c *Config) { c.Role = "owner" }, func(c *Config) { c.MemberDID = owner },
		func(c *Config) { c.PolicyID = "*" }, func(c *Config) { c.SpaceURI = strings.Replace(c.SpaceURI, "calendarPrototype", "mailbox", 1) },
		func(c *Config) { c.MemberOrigin = "http://public.example"; c.AllowHTTP = true },
	} {
		cfg := c.config
		alter(&cfg)
		if _, err := newCoordinator(cfg, store, driver); !errors.Is(err, ErrInvalid) {
			t.Fatal("unsafe invitation configuration accepted")
		}
	}
	driver.scopes, _ = oauthclient.CalendarScopes(owner, "shared", true)
	if _, err := newCoordinator(c.config, store, driver); !errors.Is(err, ErrInvalid) {
		t.Fatal("owner grant used for invited member")
	}
}

type initialRequestRuntime struct {
	*oauthclient.Manager
	store              *authvault.Store
	origin             string
	revocationEndpoint string
}

func (r initialRequestRuntime) StartDetailed(ctx context.Context) (oauthclient.StartResult, error) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		return oauthclient.StartResult{}, err
	}
	did := syntax.DID(member)
	err = r.store.SaveAuthRequestInfo(ctx, oauth.AuthRequestData{State: authState, AccountDID: &did, AuthServerURL: r.origin, AuthServerTokenEndpoint: r.origin + "/oauth/token", AuthServerRevocationEndpoint: r.revocationEndpoint, PKCEVerifier: "synthetic-pkce", DPoPPrivateKeyMultibase: key.Multibase()})
	return oauthclient.StartResult{State: authState, AuthorizationURL: r.origin + "/authorize?request_uri=synthetic"}, err
}
func TestInvitationRecoversRealCalendarOAuthCallbackFromEncryptedVault(t *testing.T) {
	c, store, _, vault, key := testCoordinator(t)
	scopes, err := oauthclient.CalendarScopes(owner, "shared", false)
	if err != nil {
		t.Fatal(err)
	}
	calls, liveCalls := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("DPoP") == "" {
			t.Error("missing callback/live DPoP")
		}
		w.Header().Set("DPoP-Nonce", "synthetic-server-nonce")
		switch r.URL.Path {
		case "/oauth/token":
			calls++
			json.NewEncoder(w).Encode(map[string]string{"sub": member, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-real-access", "refresh_token": "synthetic-real-refresh"})
		case "/xrpc/com.atproto.server.getSession":
			liveCalls++
			json.NewEncoder(w).Encode(map[string]any{"did": member, "handle": "member.example", "active": true})
		case "/xrpc/com.atproto.space.getDelegationToken":
			liveCalls++
			if r.URL.Query().Get("space") != spaceuri.Wire(space) {
				t.Error("substituted live read target")
			}
			json.NewEncoder(w).Encode(map[string]string{"token": "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl"})
		default:
			t.Error("callback/live authorization escaped configured endpoints")
		}
	}))
	defer server.Close()
	cfg := oauthclient.CalendarConfig{Config: oauthclient.Config{DID: member, Origin: server.URL, SpaceKey: "shared", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, AuthorityDID: owner}
	manager, err := oauthclient.NewCalendar(cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	config := c.config
	config.MemberOrigin = server.URL
	config.AllowHTTP = true
	c, err = New(config, store, manager)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow }
	c.oauth = initialRequestRuntime{Manager: manager, store: store, origin: server.URL}
	failure := &failAcceptanceStore{recordStore: store, fail: true}
	c.store = failure
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	values := callback()
	values.Set("iss", server.URL)
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, values); !errors.Is(err, ErrUnavailable) {
		t.Fatal("failed acceptance write acknowledged")
	}
	if _, err := store.GetSession(t.Context(), syntax.DID(member), authState); err != nil {
		t.Fatal("callback did not persist its state-bound OAuth session")
	}
	store.Close()
	reopened, err := authvault.Open(vault, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	manager, err = oauthclient.NewCalendar(cfg, reopened)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := New(config, reopened, manager)
	if err != nil {
		t.Fatal(err)
	}
	restored.now = func() time.Time { return testNow }
	receipt, err := restored.Accept(t.Context(), invitation.Token, nonce, values)
	if err != nil || receipt.MemberDID != member || calls != 1 {
		t.Fatal("restart exchanged callback code again or lost consent")
	}
	actions := 0
	action := func(a Acceptance) error {
		actions++
		if a != receipt {
			t.Error("changed persisted acceptance")
		}
		return nil
	}
	if err := restored.WithAcceptedAuthorization(t.Context(), invitation.Token, action); err != nil || actions != 1 || calls != 1 || liveCalls != 2 {
		t.Fatal("encrypted acceptance did not recheck live member authorization")
	}
	if err := reopened.DeleteSession(t.Context(), syntax.DID(member), authState); err != nil {
		t.Fatal(err)
	}
	if err := restored.WithAcceptedAuthorization(t.Context(), invitation.Token, action); !errors.Is(err, ErrAuthentication) || actions != 1 || liveCalls != 2 {
		t.Fatal("retired accepted session reached admission")
	}
}
