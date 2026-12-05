package calendarinvite

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

type retirementOAuth struct {
	*browserOAuth
	calls   []string
	failed  string
	retired map[string]bool
}

func (d *retirementOAuth) RevokeAndDelete(_ context.Context, id string) error {
	d.calls = append(d.calls, id)
	if id == d.failed {
		return errors.New("synthetic private revocation failure")
	}
	if d.retired[id] {
		return authvault.ErrNotFound
	}
	d.retired[id] = true
	if d.session != nil && d.session.SessionID == id {
		d.session = nil
	}
	return nil
}

func TestRetirementKeepsFailedHandlesAndRetriesAllAcceptedSessionsAfterRestart(t *testing.T) {
	c, store, driver, vaultPath, keyPath := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}
	c.oauth = runtime
	invitation, err := c.CreateOnceForPolicy(t.Context(), "policy-one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.StartForPolicy(t.Context(), "policy-one", invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	next := "AQEBAQEBAQEBAQEBAQEBAQ"
	driver.session.SessionID = next
	if err = c.PromoteAcceptedSession(t.Context(), invitation.Token, next); err != nil {
		t.Fatal(err)
	}
	changed := c.config
	changed.PolicyID = "policy-two"
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Hour)
	changed.Role = "viewer"
	reconfigured, err := newCoordinator(changed, store, runtime)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := reconfigured.ProtectedSessionStates(t.Context())
	if err != nil || !protected[authState] || !protected[next] || len(protected) != 2 {
		t.Fatalf("accepted current and retained grants not protected after configuration change: states=%v err=%v", protected, err)
	}
	runtime.failed = authState
	if err = c.RetireAcceptedSessions(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed retirement succeeded: %v", err)
	}
	if !runtime.retired[next] || runtime.retired[authState] {
		t.Fatal("failure prevented independent retirement or discarded failed grant")
	}
	_, _, record, err := c.load(t.Context(), invitation.Token)
	if err != nil || record.AuthState != next || len(record.RetainedAuth) != 1 || record.RetainedAuth[0] != authState {
		t.Fatal("retirement discarded its retry handles")
	}
	store.Close()
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted, err := newCoordinator(c.config, reopened, runtime)
	if err != nil {
		t.Fatal(err)
	}
	runtime.failed = ""
	if err = restarted.RetireAcceptedSessions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !runtime.retired[authState] {
		t.Fatal("restart lost failed retirement")
	}
	if err = restarted.RetireAcceptedSessions(t.Context()); err != nil {
		t.Fatalf("confirmed retirement cannot be replayed: %v", err)
	}
	if _, _, _, err = restarted.load(t.Context(), invitation.Token); err != nil {
		t.Fatal("consent history was lost")
	}
}

func TestRetirementWithoutAcceptedConsentDoesNotProvisionAnything(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}
	c.oauth = runtime
	if err := c.RetireAcceptedSessions(t.Context()); err != nil || len(runtime.calls) != 0 || driver.started != 0 {
		t.Fatalf("retirement created consent: %v", err)
	}
}

func TestConsentExpiringDuringExchangeRetiresSavedGrant(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}
	c.oauth = runtime
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	driver.finishHook = func(_ *oauth.ClientSessionData) {
		c.now = func() time.Time { return testNow.Add(16 * time.Minute) }
	}
	if _, err = c.Accept(t.Context(), invitation.Token, nonce, callback()); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired exchange admitted member: %v", err)
	}
	if !runtime.retired[authState] || driver.session != nil {
		t.Fatal("expiry left the exchanged OAuth grant active")
	}
	if _, err = c.ExistingAcceptedInvitation(t.Context()); !errors.Is(err, ErrNotIssued) {
		t.Fatal("expired exchange saved accepted membership")
	}
}

func TestExpiredConsentDoesNotReplaceUnconfirmedOAuthHandle(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}, failed: authState}
	c.oauth = runtime
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(16 * time.Minute) }
	if _, err = c.Start(t.Context(), invitation.Token, nonce); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("retry replaced an unretired flow: %v", err)
	}
	if driver.started != 1 || len(runtime.calls) != 1 || runtime.calls[0] != authState {
		t.Fatal("retry started another flow before confirming retirement")
	}
}

func TestExpiredConsentCleanupRetriesDurableHandleAfterRestartAndOfferChange(t *testing.T) {
	c, store, driver, vaultPath, keyPath := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}, failed: authState}
	c.oauth = runtime
	invitation, err := c.CreateOnceForPolicy(t.Context(), "policy-old")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.StartForPolicy(t.Context(), "policy-old", invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err = c.RetireExpiredInvitations(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unconfirmed retirement succeeded")
	}
	_, _, record, err := c.load(t.Context(), invitation.Token)
	if err != nil || record.Status != "pending" || len(record.ExpiredAuth) != 1 || record.ExpiredAuth[0] != authState {
		t.Fatal("expired handle was lost before confirmed retirement")
	}
	store.Close()
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	config := c.config
	config.ExpiresAt = testNow.Add(24 * time.Hour)
	config.PolicyID, config.Role = "policy-new", "viewer"
	restarted, err := newCoordinator(config, reopened, runtime)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = c.now
	runtime.failed = ""
	if err = restarted.RetireExpiredInvitations(t.Context()); err != nil || !runtime.retired[authState] {
		t.Fatal("restart lost an older policy offer's cleanup handle")
	}
	if err = restarted.RetireExpiredInvitations(t.Context()); err != nil {
		t.Fatal("confirmed cleanup could not be retried")
	}
}

type lateRetirementOAuth struct {
	*browserOAuth
	retired int
}

func (d *lateRetirementOAuth) RevokeAndDelete(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.session == nil || d.session.SessionID != id {
		return authvault.ErrNotFound
	}
	d.session = nil
	d.retired++
	return nil
}

func TestLateExchangeCannotSurviveExpiredConsentClaim(t *testing.T) {
	c, store, driver, _, _ := testCoordinator(t)
	runtime := &lateRetirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}}
	c.oauth = runtime
	other, err := newCoordinator(c.config, store, runtime)
	if err != nil {
		t.Fatal(err)
	}
	other.now = func() time.Time { return testNow.Add(16 * time.Minute) }
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	driver.beforeFinish = func() { close(entered); <-release }
	done := make(chan error, 1)
	go func() {
		_, err := c.Accept(t.Context(), invitation.Token, nonce, callback())
		done <- err
	}()
	<-entered
	cleanupErr := other.RetireExpiredInvitations(t.Context())
	close(release)
	acceptErr := <-done
	if cleanupErr != nil || !errors.Is(acceptErr, ErrConflict) || runtime.retired != 1 || driver.session != nil {
		t.Fatalf("late callback survived expiry claim: cleanup=%v acceptance=%v", cleanupErr, acceptErr)
	}
	if _, err = c.ExistingAcceptedInvitation(t.Context()); !errors.Is(err, ErrNotIssued) {
		t.Fatal("late callback admitted a member")
	}
}

func TestExpiredOfferDoesNotRetireAcceptedMembership(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}
	c.oauth = runtime
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err = c.RetireExpiredInvitations(t.Context()); err != nil || len(runtime.calls) != 0 || driver.session == nil {
		t.Fatal("offer expiry retired an accepted member's ongoing grant")
	}
	if _, err = c.ExistingAcceptedInvitation(t.Context()); err != nil {
		t.Fatal("expiry discarded accepted consent history")
	}
}

func TestUninstalledConsentRetirementRequiresOfferExpiry(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprint(expired), func(t *testing.T) {
			c, _, driver, _, _ := testCoordinator(t)
			runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}
			c.oauth = runtime
			invitation, err := c.CreateOnce(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
				t.Fatal(err)
			}
			if _, err = c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
				t.Fatal(err)
			}
			if expired {
				c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
			}
			if err = c.RetireExpiredInvitationsWithoutMembership(t.Context()); err != nil {
				t.Fatal(err)
			}
			if runtime.retired[authState] != expired || len(runtime.calls) != map[bool]int{false: 0, true: 1}[expired] {
				t.Fatal("uninstalled consent was not retired exactly once after expiry")
			}
		})
	}
}

func TestUninstalledConsentCleanupRetriesOlderAcceptedHandlesAfterRestart(t *testing.T) {
	c, store, driver, vaultPath, keyPath := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}, failed: authState}
	c.oauth = runtime
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	next := "AQEBAQEBAQEBAQEBAQEBAQ"
	driver.session.SessionID = next
	if err = c.PromoteAcceptedSession(t.Context(), invitation.Token, next); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err = c.RetireExpiredInvitationsWithoutMembership(t.Context()); !errors.Is(err, ErrUnavailable) || !runtime.retired[next] || runtime.retired[authState] {
		t.Fatal("failed retirement discarded a grant or skipped an independent handle")
	}
	store.Close()
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	config := c.config
	config.ExpiresAt, config.PolicyID, config.Role = testNow.Add(24*time.Hour), "policy-new", "viewer"
	restarted, err := newCoordinator(config, reopened, runtime)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = c.now
	runtime.failed = ""
	if err = restarted.RetireExpiredInvitationsWithoutMembership(t.Context()); err != nil || !runtime.retired[authState] {
		t.Fatal("restart lost an older accepted offer's retirement handles")
	}
	if err = restarted.RetireExpiredInvitationsWithoutMembership(t.Context()); err != nil {
		t.Fatal("confirmed cleanup cannot be replayed")
	}
}

type sequentialRetirementOAuth struct {
	*retirementOAuth
	next int
}

func (d *sequentialRetirementOAuth) StartDetailed(context.Context) (oauthclient.StartResult, error) {
	d.next++
	state := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("synthetic-state-%03d", d.next)))
	return oauthclient.StartResult{State: state, AuthorizationURL: origin + "/authorize?request_uri=synthetic"}, nil
}

func TestExpiredConsentSweepIsBoundedAndVisitsOlderPolicies(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	runtime := &sequentialRetirementOAuth{retirementOAuth: &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}}
	c.oauth = runtime
	for i := 0; i < 10; i++ {
		policy := fmt.Sprintf("policy-%02d", i)
		invitation, err := c.CreateOnceForPolicy(t.Context(), policy)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.StartForPolicy(t.Context(), policy, invitation.Token, nonce); err != nil {
			t.Fatal(err)
		}
	}
	c.now = func() time.Time { return testNow.Add(16 * time.Minute) }
	if err := c.RetireExpiredInvitations(t.Context()); err != nil || len(runtime.calls) != 8 {
		t.Fatalf("cleanup was not limited to eight offers: %v", err)
	}
	if err := c.RetireExpiredInvitations(t.Context()); err != nil || len(runtime.retired) != 10 {
		t.Fatal("bounded cleanup starved an older policy offer")
	}
}

func TestExpiredConsentSweepDoesNotSelectAnotherClientProfile(t *testing.T) {
	c, store, driver, _, _ := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}
	c.oauth = runtime
	foreignMetadata := browserMetadata(driver)
	foreignMetadata.ClientID += "-another-profile"
	foreignRuntime := &browserOAuth{scriptedOAuth: driver, metadata: foreignMetadata}
	foreign, err := newCoordinator(c.config, store, foreignRuntime)
	if err != nil {
		t.Fatal(err)
	}
	foreign.now = c.now
	invitation, err := foreign.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = foreign.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err = c.RetireExpiredInvitations(t.Context()); err != nil || len(runtime.calls) != 0 {
		t.Fatal("cleanup selected another OAuth client's grant")
	}
	if _, err = foreign.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	if err = c.RetireExpiredInvitationsWithoutMembership(t.Context()); err != nil || len(runtime.calls) != 0 {
		t.Fatal("uninstalled-consent cleanup selected another OAuth client's accepted grant")
	}
}

func TestExpiredConsentRetryPreservesItsNewAcceptedGrant(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	runtime := &sequentialRetirementOAuth{retirementOAuth: &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}}
	c.oauth = runtime
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.Start(t.Context(), invitation.Token, nonce)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(16 * time.Minute) }
	second, err := c.Start(t.Context(), invitation.Token, nonce)
	if err != nil || second.State == first.State || !runtime.retired[first.State] {
		t.Fatal("expired flow could not safely start a fresh consent")
	}
	values := callback()
	values.Set("state", second.State)
	if _, err = c.Accept(t.Context(), invitation.Token, nonce, values); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err = c.RetireExpiredInvitations(t.Context()); err != nil || driver.session == nil || driver.session.SessionID != second.State || runtime.retired[second.State] {
		t.Fatal("cleanup of the first flow revoked the new accepted grant")
	}
	if err = c.PromoteAcceptedSession(t.Context(), invitation.Token, first.State); !errors.Is(err, ErrAuthentication) {
		t.Fatal("expired flow was promoted back into membership")
	}
}

func TestExpiredConsentRestartLimitKeepsEveryCleanupHandle(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	c.config.ExpiresAt = testNow.Add(24 * time.Hour)
	runtime := &sequentialRetirementOAuth{retirementOAuth: &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}}
	c.oauth = runtime
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	current := testNow
	c.now = func() time.Time { return current }
	for i := 0; i < 32; i++ {
		if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
			t.Fatal(err)
		}
		current = current.Add(16 * time.Minute)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); !errors.Is(err, ErrUnavailable) || runtime.next != 32 {
		t.Fatal("restart limit created an untracked grant")
	}
	_, _, record, err := c.load(t.Context(), invitation.Token)
	if err != nil || record.Status != "pending" || len(record.ExpiredAuth) != 32 || len(runtime.retired) != 32 {
		t.Fatal("restart limit discarded an expired OAuth handle")
	}
}

func TestExpiredConsentSweepRejectsSubstitutedEncryptedOffer(t *testing.T) {
	c, store, driver, _, _ := testCoordinator(t)
	runtime := &retirementOAuth{browserOAuth: &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}, retired: map[string]bool{}}
	c.oauth = runtime
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	name, err := c.issueName()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := store.GetRecord(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.CreateRecord(t.Context(), "calendar-issued/substituted", encoded, time.Time{}); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err = c.RetireExpiredInvitations(t.Context()); !errors.Is(err, ErrInvalid) || len(runtime.calls) != 0 {
		t.Fatal("substituted offer reached grant revocation")
	}
}

func TestExpiredConsentConfirmsBothRealOAuthTokensBeforeVaultDeletion(t *testing.T) {
	baseline, store, driver, vaultPath, keyPath := testCoordinator(t)
	var expired, failRevocation atomic.Bool
	failRevocation.Store(true)
	var mu sync.Mutex
	retired := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("DPoP") == "" {
			t.Error("calendar OAuth request omitted DPoP")
		}
		switch r.URL.Path {
		case "/oauth/token":
			expired.Store(true)
			json.NewEncoder(w).Encode(map[string]string{"sub": member, "scope": strings.Join(driver.scopes, " "), "token_type": "DPoP", "access_token": "synthetic-expired-access", "refresh_token": "synthetic-expired-refresh"})
		case "/oauth/revoke":
			if failRevocation.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if err := r.ParseForm(); err != nil {
				t.Error("invalid revocation form")
				return
			}
			mu.Lock()
			retired[r.Form.Get("token")] = true
			mu.Unlock()
		default:
			t.Error("calendar OAuth escaped its pinned endpoints")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	managerConfig := oauthclient.CalendarConfig{Config: oauthclient.Config{DID: member, Origin: server.URL, SpaceKey: "shared", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, AuthorityDID: owner}
	manager, err := oauthclient.NewCalendar(managerConfig, store)
	if err != nil {
		t.Fatal(err)
	}
	config := baseline.config
	config.MemberOrigin, config.AllowHTTP = server.URL, true
	c, err := New(config, store, manager)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time {
		if expired.Load() {
			return testNow.Add(16 * time.Minute)
		}
		return testNow
	}
	c.oauth = initialRequestRuntime{Manager: manager, store: store, origin: server.URL, revocationEndpoint: server.URL + "/oauth/revoke"}
	invitation, err := c.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	values := callback()
	values.Set("iss", server.URL)
	if _, err = c.Accept(t.Context(), invitation.Token, nonce, values); !errors.Is(err, ErrExpired) {
		t.Fatal("expired real OAuth exchange admitted a member")
	}
	if _, err = store.GetSession(t.Context(), syntax.DID(member), authState); err != nil {
		t.Fatal("failed remote revocation deleted its encrypted session")
	}
	store.Close()
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	manager, err = oauthclient.NewCalendar(managerConfig, reopened)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := New(config, reopened, manager)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = c.now
	failRevocation.Store(false)
	if err = restarted.RetireExpiredInvitations(t.Context()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	confirmed := len(retired) == 2 && retired["synthetic-expired-access"] && retired["synthetic-expired-refresh"]
	mu.Unlock()
	if !confirmed {
		t.Fatal("both real OAuth tokens were not confirmed retired")
	}
	if _, err = reopened.GetSession(t.Context(), syntax.DID(member), authState); !errors.Is(err, authvault.ErrNotFound) {
		t.Fatal("confirmed retirement retained the OAuth session")
	}
	if err = restarted.RetireExpiredInvitations(t.Context()); err != nil {
		t.Fatal("confirmed cleanup retry was not idempotent")
	}
}
