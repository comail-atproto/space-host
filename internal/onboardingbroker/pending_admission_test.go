package onboardingbroker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
)

const newMemberPDS = "https://pds.example.test"

type releasingPreparer struct {
	released []string
	prepare  func(Account) error
}

func (p *releasingPreparer) PrepareAdmission(ctx context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
	if p.prepare != nil {
		if err := p.prepare(admission.Account); err != nil {
			return OAuthRuntime{}, authorityv3.Binding{}, err
		}
	}
	return prepareAdmissionTestRuntime(ctx, admission)
}

func (p *releasingPreparer) ReleaseAdmission(admission Admission) {
	p.released = append(p.released, admission.Account.DID+" "+admission.Account.PDSOrigin)
}

func savedAccounts(t *testing.T, registry *AdmissionRegistry) int {
	t.Helper()
	admissions, err := registry.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return len(admissions)
}

// A new member gets one consent screen. It proves their identity and sets up the
// mailbox. Nothing is saved for a visitor who never finishes it.
func TestNewMemberSignsInWithOneConsent(t *testing.T) {
	t.Run("PDS signs its own members in", func(t *testing.T) { testNewMemberConsent(t, newMemberPDS) })
	t.Run("separate sign-in server", func(t *testing.T) { testNewMemberConsent(t, "https://signin.example.test") })
}

func testNewMemberConsent(t *testing.T, signInServer string) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, _, _ := newAdmissionControllerRuntimeTest(t, registry, &releasingPreparer{})
	other := Account{DID: "did:web:other.example.test", PDSOrigin: newMemberPDS, SpaceKey: "primary"}
	server, driver, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{other}, controller)
	handler := server.Config.Handler.(*Handler)
	handler.admitter, handler.directory, handler.store = controller, controller.accounts, store
	driver.authorizationOrigin, driver.authorizationIssuer = signInServer, signInServer
	client := noRedirectClient(server.Client())
	raw := bytes.Repeat([]byte{9}, 32)
	digest := sha256.Sum256(raw)
	complete := map[string]any{"version": 2, "did": testDID, "pdsOrigin": newMemberPDS, "loginNonce": base64.RawURLEncoding.EncodeToString(raw)}

	response := postLogin(t, client, server.URL, map[string]any{
		"version": 2, "did": testDID, "handle": testHandle, "pdsOrigin": newMemberPDS,
		"loginChallenge": base64.RawURLEncoding.EncodeToString(digest[:]),
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("start: %d %s", response.StatusCode, readBody(response))
	}
	var started startResponse
	decodeResponse(t, response, &started)
	entry := get(t, client, started.AuthorizationURL)
	_ = entry.Body.Close()
	if !strings.HasPrefix(entry.Header.Get("Location"), signInServer) {
		t.Fatalf("entry went to %q", entry.Header.Get("Location"))
	}
	if n := savedAccounts(t, registry); n != 0 {
		t.Fatalf("%d accounts saved before the member proved anything", n)
	}
	if _, ok := controller.accounts.Resolve(testDID, ""); ok {
		t.Fatal("an unproven account can be addressed")
	}
	if early := postLogin(t, client, server.URL, complete); early.StatusCode != http.StatusGone {
		t.Fatalf("completion before consent: %d", early.StatusCode)
	}

	callback := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss="+url.QueryEscape(signInServer)+"&code=combined-code")
	_ = callback.Body.Close()
	if callback.Header.Get("Location") != testReturnURL {
		t.Fatalf("callback went to %q, not back to Inbox", callback.Header.Get("Location"))
	}
	if n := savedAccounts(t, registry); n != 1 {
		t.Fatalf("%d accounts saved after consent, want 1", n)
	}
	done := postLogin(t, client, server.URL, complete)
	if done.StatusCode != http.StatusOK {
		t.Fatalf("complete: %d %s", done.StatusCode, readBody(done))
	}
	_ = done.Body.Close()
	consents := 0
	for _, event := range driver.events {
		if strings.HasPrefix(event, "start-") {
			consents++
		}
	}
	if consents != 1 {
		t.Fatalf("a new member saw %d consent screens, want 1: %v", consents, driver.events)
	}

	restarted, _, _ := newAdmissionControllerRuntimeTest(t, registry, &releasingPreparer{})
	if err := restarted.ActivateAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if account, ok := restarted.accounts.Resolve(testDID, ""); !ok || account.PDSOrigin != newMemberPDS {
		t.Fatalf("account after restart: %+v", account)
	}
}

// Only a sign-in that Space Host started can set up a mailbox, so an account
// that it refuses never gets that far.
func TestRefusedAccountNeverReachesMailboxSetup(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	controller, _, _ := newAdmissionControllerRuntimeTest(t, registry, &releasingPreparer{})
	other := Account{DID: "did:web:other.example.test", PDSOrigin: newMemberPDS, SpaceKey: "primary"}
	if _, err := controller.EnsureAdmission(t.Context(), other.DID, "", other.PDSOrigin); err != nil {
		t.Fatal(err)
	}
	server, driver, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{other}, controller)
	handler := server.Config.Handler.(*Handler)
	handler.admitter, handler.directory, handler.store = controller, controller.accounts, store
	client := noRedirectClient(server.Client())
	login := map[string]any{
		"version": 2, "did": testDID, "handle": testHandle, "pdsOrigin": newMemberPDS,
		"loginChallenge": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
	}
	full := postLogin(t, client, server.URL, login)
	if body := readBody(full); full.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "admission_full") {
		t.Fatalf("no free place: %d %s", full.StatusCode, body)
	}
	handler.admitter = nil // Closed: no account can be added.
	if closed := postLogin(t, client, server.URL, login); closed.StatusCode != http.StatusForbidden {
		t.Fatalf("closed: %d %s", closed.StatusCode, readBody(closed))
	}
	callback := get(t, client, server.URL+"/oauth/steady/callback?state=made-up&iss="+url.QueryEscape(newMemberPDS)+"&code=combined-code")
	_ = callback.Body.Close()
	if len(driver.events) != 0 || savedAccounts(t, registry) != 1 {
		t.Fatalf("a refused account got to its PDS: %v", driver.events)
	}
}

func TestManySignInsAtOnceSaveOneAccount(t *testing.T) {
	const signIns = 40
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	controller, _, _ := newAdmissionControllerRuntimeTest(t, registry, &releasingPreparer{})
	var staged sync.WaitGroup
	staged.Add(signIns)
	errs := make(chan error, signIns)
	for range signIns {
		go func() {
			account, err := controller.StageAdmission(t.Context(), testDID, testHandle, newMemberPDS)
			staged.Done()
			staged.Wait()
			if err == nil {
				err = controller.CommitAdmission(t.Context(), account)
			}
			errs <- err
		}()
	}
	for range signIns {
		if err := <-errs; err != nil {
			t.Error("sign-in: ", err)
		}
	}
	if n := savedAccounts(t, registry); n != 1 {
		t.Fatalf("%d accounts saved, want 1", n)
	}
}

func TestUnfinishedSignInsStayBoundedAndUseNoPlace(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	preparer := &releasingPreparer{}
	controller, driver, _ := newAdmissionControllerRuntimeTest(t, registry, preparer)
	now := time.Now()
	controller.signups.now = func() time.Time { return now }
	did := func(i int) string { return fmt.Sprintf("did:web:visitor-%d.example.test", i) }

	for i := range maxPendingAdmissions {
		if _, err := controller.StageAdmission(t.Context(), did(i), "", newMemberPDS); err != nil {
			t.Fatalf("visitor %d: %v", i, err)
		}
	}
	// One more visitor takes the place of the oldest one, not of a new member.
	now = now.Add(time.Second)
	for _, i := range []int{0, maxPendingAdmissions} {
		if _, err := controller.StageAdmission(t.Context(), did(i), "", newMemberPDS); err != nil {
			t.Fatalf("visitor %d: %v", i, err)
		}
	}
	if len(controller.signups.byDID) != maxPendingAdmissions || driver.pending != maxPendingAdmissions || len(preparer.released) != 1 {
		t.Fatalf("staged=%d pending=%d released=%d", len(controller.signups.byDID), driver.pending, len(preparer.released))
	}
	first, err := controller.StageAdmission(t.Context(), did(0), "", newMemberPDS)
	if err != nil {
		t.Fatalf("second try of the same visitor: %v", err)
	}
	if n := savedAccounts(t, registry); n != 0 {
		t.Fatalf("%d unproven accounts saved", n)
	}

	// A visitor who moved to another PDS replaces the unfinished sign-in.
	moved, err := controller.StageAdmission(t.Context(), did(0), "", "https://new.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.CommitAdmission(t.Context(), first); !errors.Is(err, errAdmissionNotStaged) {
		t.Fatalf("replaced sign-in was saved: %v", err)
	}
	for range 2 {
		if err := controller.CommitAdmission(t.Context(), moved); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := controller.ResolveAuthorityTarget(t.Context(), moved.DID, moved.PDSOrigin); err != nil {
		t.Fatal(err)
	}

	// Another path that already proved the member takes over their unfinished sign-in.
	if _, err := controller.EnsureAdmission(t.Context(), did(1), "", newMemberPDS); err != nil {
		t.Fatal(err)
	}
	if _, err := controller.StageAdmission(t.Context(), did(2), "", newMemberPDS); !errors.Is(err, ErrAdmissionFull) {
		t.Fatalf("no free place: %v", err)
	}
	if account, err := controller.StageAdmission(t.Context(), did(1), "", newMemberPDS); err != nil || account.DID != did(1) {
		t.Fatalf("saved member with no free place: %+v %v", account, err)
	}

	registry.limit, registry.signupLimit = 3, 3
	now = now.Add(pendingAdmissionTTL)
	if _, err := controller.StageAdmission(t.Context(), did(3), "", newMemberPDS); err != nil {
		t.Fatal(err)
	}
	if len(controller.signups.byDID) != 1 || driver.pending != 1 || len(driver.runtimes) != 3 {
		t.Fatalf("expired sign-ins remain: staged=%d pending=%d runtimes=%d", len(controller.signups.byDID), driver.pending, len(driver.runtimes))
	}
	// Every start but the saved one and the last one.
	if want := maxPendingAdmissions + 1; len(preparer.released) != want {
		t.Fatalf("released %d prepared sign-ins, want %d", len(preparer.released), want)
	}
}

// The signup limit holds back new people only. Everyone who is a member, or who
// already gave the consent, goes on as before.
func TestSignupLimitRefusesOnlyNewPeople(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, _, _ := newAdmissionControllerRuntimeTest(t, registry, &releasingPreparer{})
	const member, consenting, group = "did:web:member.example.test", "did:web:consenting.example.test", "did:web:group.example.test"
	if _, err := controller.EnsureAdmission(t.Context(), member, "", newMemberPDS); err != nil {
		t.Fatal(err)
	}
	registry.signupLimit = 2
	started, err := controller.StageAdmission(t.Context(), consenting, "", newMemberPDS)
	if err != nil {
		t.Fatalf("a person below the limit was refused: %v", err)
	}

	registry.signupLimit = 1
	if _, err := controller.StageAdmission(t.Context(), "did:web:late.example.test", "", newMemberPDS); !errors.Is(err, ErrAdmissionFull) {
		t.Fatalf("a new person at the limit: %v", err)
	}
	if _, err := controller.StageAdmission(t.Context(), member, "", newMemberPDS); err != nil {
		t.Fatalf("a member could not sign in at the limit: %v", err)
	}
	if _, err := controller.StageAdmission(t.Context(), consenting, "", newMemberPDS); err != nil {
		t.Fatalf("a person who already saw the consent could not try again: %v", err)
	}
	if err := controller.CommitAdmission(t.Context(), started); err != nil {
		t.Fatalf("a person who gave the consent lost the place: %v", err)
	}
	if _, err := controller.EnsureGroupAdmission(t.Context(), group, "", newMemberPDS); err != nil {
		t.Fatalf("a member could not add a group mailbox at the limit: %v", err)
	}

	// The broker starts with more accounts than the limit, and serves them all.
	t.Setenv("COMAIL_SPACES_SIGNUP_LIMIT", "1")
	reopened, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatalf("restart past the limit: %v", err)
	}
	if reopened.signupLimit != 1 {
		t.Fatalf("signup limit after a restart is %d, want 1", reopened.signupLimit)
	}
	restarted, _, _ := newAdmissionControllerRuntimeTest(t, reopened, &releasingPreparer{})
	if err := restarted.ActivateAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, did := range []string{member, consenting, group} {
		if _, ok := restarted.accounts.Resolve(did, ""); !ok {
			t.Errorf("%s is gone after a restart", did)
		}
	}
}

func TestSlowOrFailingServerStopsNobodyElse(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	const slow, other = "did:web:slow.example.test", "did:web:other.example.test"
	started, finish := make(chan struct{}), make(chan struct{})
	preparer := &releasingPreparer{}
	broken := errors.New("synthetic DNS failure")
	preparer.prepare = func(account Account) error {
		if account.DID == slow {
			started <- struct{}{}
			<-finish
			return broken
		}
		return nil
	}
	controller, driver, _ := newAdmissionControllerRuntimeTest(t, registry, preparer)
	failed := make(chan error, 2)
	go func() {
		_, err := controller.StageAdmission(t.Context(), slow, "", newMemberPDS)
		failed <- err
	}()
	<-started
	account, err := controller.StageAdmission(t.Context(), other, "", newMemberPDS)
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.CommitAdmission(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	// A second click waits for the first, and then tries by itself.
	go func() {
		_, err := controller.StageAdmission(t.Context(), slow, "", newMemberPDS)
		failed <- err
	}()
	finish <- struct{}{}
	<-started
	finish <- struct{}{}
	for range 2 {
		if err := <-failed; !errors.Is(err, broken) {
			t.Fatal(err)
		}
	}
	if len(preparer.released) != 2 || driver.pending != 0 {
		t.Fatalf("a failed start left something behind: released=%v pending=%d", preparer.released, driver.pending)
	}
	preparer.prepare = nil
	if _, err := controller.StageAdmission(t.Context(), slow, "", newMemberPDS); err != nil {
		t.Fatalf("the member cannot try again: %v", err)
	}
}
