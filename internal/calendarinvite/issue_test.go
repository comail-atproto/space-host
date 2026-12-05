package calendarinvite

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
)

func TestIssueOnceSurvivesConcurrentRequestsAndEncryptedRestart(t *testing.T) {
	c, store, driver, vaultPath, keyPath := testCoordinator(t)
	c.oauth = &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}
	if _, err := c.ExistingInvitation(t.Context()); !errors.Is(err, ErrNotIssued) {
		t.Fatal("unissued profile has an invitation")
	}
	results := make(chan Invitation, 8)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			inv, err := c.CreateOnce(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			results <- inv
		})
	}
	workers.Wait()
	close(results)
	var first Invitation
	for inv := range results {
		if first.Token == "" {
			first = inv
		}
		if inv != first {
			t.Fatal("concurrent issuance made different offers")
		}
	}
	if first.Token == "" {
		t.Fatal("no invitation issued")
	}
	store.Close()
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restored, err := newCoordinator(c.config, reopened, c.oauth)
	if err != nil {
		t.Fatal(err)
	}
	restored.now = c.now
	got, err := restored.ExistingInvitation(t.Context())
	if err != nil || got != first {
		t.Fatal("restart lost the issued link")
	}
	got, err = restored.CreateOnce(t.Context())
	if err != nil || got != first {
		t.Fatal("retry replaced the invitation")
	}
	changed := c.config
	changed.Role = "viewer"
	other, err := newCoordinator(changed, reopened, c.oauth)
	if err != nil {
		t.Fatal(err)
	}
	other.now = c.now
	if _, err := other.ExistingInvitation(t.Context()); !errors.Is(err, ErrNotIssued) {
		t.Fatal("changed offer reused another consent")
	}
}

func browserMetadata(driver *scriptedOAuth) oauth.ClientMetadata {
	return oauth.ClientMetadata{ClientID: brokerOrigin + metadataPath, RedirectURIs: []string{brokerOrigin + callbackPath}, Scope: strings.Join(driver.scopes, " ")}
}

type lostIssueStore struct {
	recordStore
	fail bool
}

func (s *lostIssueStore) CreateRecord(ctx context.Context, name string, data []byte, expiry time.Time) error {
	err := s.recordStore.CreateRecord(ctx, name, data, expiry)
	if err == nil && s.fail && strings.HasPrefix(name, "calendar-invitation/") {
		s.fail = false
		return errors.New("synthetic lost write response")
	}
	return err
}
func TestIssueRecoversLostPersistenceResponseAndPreservesCleanupHandles(t *testing.T) {
	c, store, driver, vaultPath, keyPath := testCoordinator(t)
	c.oauth = &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}
	c.store = &lostIssueStore{recordStore: store, fail: true}
	if _, err := c.CreateOnce(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("lost response acknowledged")
	}
	store.Close()
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restored, err := newCoordinator(c.config, reopened, c.oauth)
	if err != nil {
		t.Fatal(err)
	}
	restored.now = c.now
	got, err := restored.CreateOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	existing, err := restored.ExistingInvitation(t.Context())
	if err != nil || existing != got {
		t.Fatal("lost response did not recover original offer")
	}
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), got.Token) || strings.Contains(string(data), space) {
		t.Fatal("issuance stored plaintext")
	}
	capture := &retentionStore{recordStore: reopened, t: t}
	restored.store = capture
	if _, err := restored.Start(t.Context(), got.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Accept(t.Context(), got.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	if capture.swaps != 3 {
		t.Fatal("consent transitions not checked")
	}
	restored.now = func() time.Time { return c.config.ExpiresAt.Add(time.Second) }
	if _, err := restored.CreateOnce(t.Context()); !errors.Is(err, ErrExpired) {
		t.Fatal("expired offer reissued")
	}
	if got, err := restored.ExistingInvitation(t.Context()); err != nil || got != existing {
		t.Fatal("expired offer discarded encrypted cleanup handle")
	}
}

type retentionStore struct {
	recordStore
	t     *testing.T
	swaps int
}

func (s *retentionStore) CompareAndSwapRecord(ctx context.Context, name string, old, next []byte, expiry time.Time) (bool, error) {
	if !expiry.IsZero() {
		s.t.Fatal("unretired session handle may expire")
	}
	s.swaps++
	return s.recordStore.CompareAndSwapRecord(ctx, name, old, next, expiry)
}

type interruptedIssueStore struct {
	recordStore
	prefix      string
	beforeWrite bool
	failed      bool
}

func (s *interruptedIssueStore) CreateRecord(ctx context.Context, name string, data []byte, expiry time.Time) error {
	if !s.failed && strings.HasPrefix(name, s.prefix) {
		s.failed = true
		if !s.beforeWrite {
			if err := s.recordStore.CreateRecord(ctx, name, data, expiry); err != nil {
				return err
			}
		}
		return errors.New("synthetic interrupted issue")
	}
	return s.recordStore.CreateRecord(ctx, name, data, expiry)
}
func TestIssueRecoversEveryPersistenceBoundaryWithoutChangingConsent(t *testing.T) {
	for _, mode := range []struct {
		name, prefix string
		before       bool
	}{
		{"lost index response", "calendar-issued/", false},
		{"missing consent record", "calendar-invitation/", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			c, store, driver, _, _ := testCoordinator(t)
			c.oauth = &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}
			c.store = &interruptedIssueStore{recordStore: store, prefix: mode.prefix, beforeWrite: mode.before}
			if _, err := c.CreateOnce(t.Context()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("interruption acknowledged")
			}
			reserved, err := c.issued(t.Context())
			if err != nil {
				t.Fatal("reserved link missing")
			}
			if mode.before {
				if _, err := c.ExistingInvitation(t.Context()); !errors.Is(err, ErrUnavailable) {
					t.Fatal("partial issue exposed")
				}
			}
			inv, err := c.CreateOnce(t.Context())
			if err != nil || inv != reserved {
				t.Fatal("recovery changed reserved link")
			}
			if _, err := c.Start(t.Context(), inv.Token, nonce); err != nil {
				t.Fatal(err)
			}
			if _, err := c.CreateOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Accept(t.Context(), inv.Token, nonce, callback()); err != nil {
				t.Fatal("issue retry reset consent flow")
			}
			if _, err := c.CreateOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := c.WithAcceptedAuthorization(t.Context(), inv.Token, func(Acceptance) error { return nil }); err != nil {
				t.Fatal("issue retry reset acceptance")
			}
		})
	}
}
