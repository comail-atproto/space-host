package oauthclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
)

type lockingAuthStore struct {
	*testAuthStore
	locks, releases int
	lockedDID       string
	fail            error
}

func (*lockingAuthStore) AccountLocksEnabled() bool { return true }

func (s *lockingAuthStore) LockAccount(_ context.Context, did string) (func(), error) {
	if s.fail != nil {
		return nil, s.fail
	}
	s.locks++
	s.lockedDID = did
	if s.getCalls != 0 {
		panic("session resumed before the account lock")
	}
	return func() { s.releases++ }, nil
}

func lockingInboxManager(t *testing.T, origin string, fail error) (*Manager, *lockingAuthStore) {
	t.Helper()
	scopes, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	_, inner := inboxTestManager(t, scopes, origin)
	store := &lockingAuthStore{testAuthStore: inner, fail: fail}
	manager, err := NewInboxLogin(Config{DID: testMemberDID, Origin: origin, SpaceKey: "mail", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, store)
	if err != nil {
		t.Fatal(err)
	}
	return manager, store
}

func TestAcquireDoerHoldsTheAccountLockUntilClose(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	manager, store := lockingInboxManager(t, server.URL, nil)
	doer, err := manager.AcquireDoer(t.Context(), "inbox-shared")
	if err != nil {
		t.Fatal(err)
	}
	if store.locks != 1 || store.lockedDID != testMemberDID || store.releases != 0 {
		t.Fatalf("locks=%d did=%q releases=%d", store.locks, store.lockedDID, store.releases)
	}
	doer.Close()
	if store.releases != 1 {
		t.Fatalf("releases = %d after Close", store.releases)
	}
}

func TestAcquireDoerFailsClosedWhenTheAccountIsBusy(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	busy := errors.New("synthetic busy lock")
	manager, store := lockingInboxManager(t, server.URL, busy)
	if _, err := manager.AcquireDoer(t.Context(), "inbox-shared"); !errors.Is(err, busy) {
		t.Fatalf("err = %v, want the busy error", err)
	}
	if store.getCalls != 0 || store.deleted {
		t.Fatalf("busy lock resumed (%d) or deleted (%v) the session", store.getCalls, store.deleted)
	}
	// The in-process lease must be released, or the next request would hang.
	store.fail = nil
	doer, err := manager.AcquireDoer(t.Context(), "inbox-shared")
	if err != nil {
		t.Fatalf("lease leaked after a busy lock: %v", err)
	}
	doer.Close()
}

func TestAcquireDoerBoundsTheWholeWait(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	previous := acquireWaitLimit
	acquireWaitLimit = 100 * time.Millisecond
	t.Cleanup(func() { acquireWaitLimit = previous })
	manager, _ := lockingInboxManager(t, server.URL, nil)
	held, err := manager.AcquireDoer(t.Context(), "inbox-shared")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	started := time.Now()
	// The caller's context has no deadline; the queue wait still ends.
	if _, err := manager.AcquireDoer(context.Background(), "inbox-shared"); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, authvault.ErrAccountBusy) {
		t.Fatalf("queued acquire err = %v", err)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("queued acquire waited %s", waited)
	}
}

func TestRevokeAndDeleteTakesTheAccountLock(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	busy := errors.New("synthetic busy lock")
	manager, store := lockingInboxManager(t, server.URL, busy)
	store.session.AuthServerURL = server.URL
	store.session.AuthServerRevocationEndpoint = server.URL + "/oauth/revoke"
	if err := manager.RevokeAndDelete(t.Context(), "inbox-shared"); !errors.Is(err, busy) {
		t.Fatalf("retirement while the account is busy: err = %v", err)
	}
	if store.deleted || requests != 0 || store.getCalls != 0 {
		t.Fatalf("busy retirement touched the session: deleted=%v requests=%d loads=%d", store.deleted, requests, store.getCalls)
	}
	store.fail = nil
	_ = manager.RevokeAndDelete(t.Context(), "inbox-shared")
	if store.locks != 1 || store.releases != 1 {
		t.Fatalf("retirement locks=%d releases=%d", store.locks, store.releases)
	}
}

func TestAcquireDoerWithoutAccountLocksKeepsTheCallersWait(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	previous := acquireWaitLimit
	acquireWaitLimit = 50 * time.Millisecond
	t.Cleanup(func() { acquireWaitLimit = previous })
	scopes, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	// A store without account locks, like the calendar, contacts and files vaults.
	manager, _ := inboxTestManager(t, scopes, server.URL)
	held, err := manager.AcquireDoer(t.Context(), "inbox-shared")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = manager.AcquireDoer(ctx, "inbox-shared")
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, authvault.ErrAccountBusy) || time.Since(started) < 250*time.Millisecond {
		t.Fatalf("err = %v after %s, want the caller's own deadline", err, time.Since(started))
	}
}
