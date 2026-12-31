package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
)

// rotatingPDS keeps the rules of the reference PDS: each refresh token works
// once, and using an old one ends the whole sign-in.
type rotatingPDS struct {
	mu              sync.Mutex
	scopes          []string
	refresh, access string
	revoked         bool
	refreshes       int
	// rotated runs after the token is replaced and before the reply.
	rotated func()
}

func (pds *rotatingPDS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("DPoP-Nonce", "synthetic-nonce")
	reply := func(status int, body map[string]string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	pds.mu.Lock()
	if r.URL.Path != "/oauth/token" {
		valid := !pds.revoked && r.Header.Get("Authorization") == "DPoP "+pds.access
		pds.mu.Unlock()
		if !valid {
			reply(http.StatusUnauthorized, map[string]string{"error": "ExpiredToken"})
			return
		}
		reply(http.StatusOK, map[string]string{"token": "e30.e30.c2ln"})
		return
	}
	_ = r.ParseForm()
	if pds.revoked || r.PostForm.Get("refresh_token") != pds.refresh {
		pds.revoked = true
		pds.mu.Unlock()
		reply(http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	pds.refreshes++
	pds.refresh, pds.access = pds.refresh+"+", "fresh-access"
	body := map[string]string{"sub": testMemberDID, "scope": strings.Join(pds.scopes, " "), "token_type": "DPoP", "access_token": pds.access, "refresh_token": pds.refresh}
	pds.mu.Unlock()
	if pds.rotated != nil {
		pds.rotated()
	}
	reply(http.StatusOK, body)
}

// fullDiskStore refuses every save while full is set.
type fullDiskStore struct {
	*authvault.Store
	full atomic.Bool
}

func (s *fullDiskStore) SaveSession(ctx context.Context, data oauth.ClientSessionData) error {
	if s.full.Load() {
		return errors.New("no space left on device")
	}
	return s.Store.SaveSession(ctx, data)
}

// signedInMailbox returns a function that makes the member's manager, as each
// start of the broker does.
func signedInMailbox(t *testing.T, pds *rotatingPDS) (func() *Manager, *fullDiskStore) {
	t.Helper()
	server := httptest.NewServer(pds)
	t.Cleanup(server.Close)
	vault, _, _ := calendarSessionVault(t)
	store := &fullDiskStore{Store: vault}
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	if pds.scopes, err = MailboxScopes(testMemberDID, "primary"); err != nil {
		t.Fatal(err)
	}
	pds.refresh = "refresh"
	if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(testMemberDID), SessionID: "mail-session",
		HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", Scopes: pds.scopes,
		AccessToken: "expired-access", RefreshToken: "refresh", DPoPHostNonce: "synthetic-nonce", DPoPPrivateKeyMultibase: key.Multibase()}); err != nil {
		t.Fatal(err)
	}
	return func() *Manager {
		manager, err := New(Config{DID: testMemberDID, Origin: server.URL, SpaceKey: "primary", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, store)
		if err != nil {
			t.Fatal(err)
		}
		return manager
	}, store
}

func openMailbox(ctx context.Context, manager *Manager) error {
	doer, err := manager.AcquireDoer(ctx, "mail-session")
	if err != nil {
		return err
	}
	defer doer.Close()
	_, err = doer.MintDelegation(ctx)
	return err
}

// The member closes the tab while the PDS answers a token refresh. The PDS has
// already replaced the refresh token, and a second request is waiting.
func TestMemberStaysSignedInWhenACallerLeavesDuringRefresh(t *testing.T) {
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	pds := &rotatingPDS{}
	start, _ := signedInMailbox(t, pds)
	manager := start()
	second := make(chan error, 1)
	pds.rotated = func() {
		leave()
		go func() { second <- openMailbox(t.Context(), manager) }()
		if err := WaitForRefreshes(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("a stopping broker does not wait for the running refresh: %v", err)
		}
	}
	if err := openMailbox(ctx, manager); !errors.Is(err, context.Canceled) {
		t.Errorf("the caller that left got %v", err)
	}
	if err := WaitForRefreshes(t.Context()); err != nil {
		t.Error(err)
	}
	if err := <-second; err != nil {
		t.Errorf("the member is signed out: %v", err)
	}
	if err := openMailbox(t.Context(), start()); err != nil {
		t.Errorf("the member is signed out after a restart: %v", err)
	}
	if pds.refreshes != 1 {
		t.Errorf("refreshes = %d, want 1", pds.refreshes)
	}
}

func TestMemberStaysSignedInWhenTheVaultCannotSaveARefresh(t *testing.T) {
	pds := &rotatingPDS{}
	start, store := signedInMailbox(t, pds)
	manager := start()
	store.full.Store(true)
	for range 2 {
		if err := openMailbox(t.Context(), manager); err != nil {
			t.Errorf("mail stops while the vault is full: %v", err)
		}
	}
	// The vault stays full until the refreshed access token has expired too.
	pds.mu.Lock()
	pds.access = "expired"
	pds.mu.Unlock()
	for range 2 {
		if err := openMailbox(t.Context(), manager); err != nil {
			t.Errorf("the member is signed out after a second refresh: %v", err)
		}
	}
	store.full.Store(false)
	if err := openMailbox(t.Context(), manager); err != nil {
		t.Errorf("the member is signed out: %v", err)
	}
	if err := openMailbox(t.Context(), start()); err != nil {
		t.Errorf("the kept token was never saved: %v", err)
	}
	if pds.refreshes != 2 {
		t.Errorf("refreshes = %d, want 2", pds.refreshes)
	}
	if len(manager.unsaved) != 0 {
		t.Error("a saved token is still kept in memory")
	}
}
