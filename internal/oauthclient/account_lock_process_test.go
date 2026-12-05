package oauthclient

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
)

const refreshRounds = 4

// refreshRoundsIn rotates the stored session's refresh token several times
// through a real vault, as the broker and an operator command would.
func refreshRoundsIn(t testing.TB, store *authvault.Store, origin string) error {
	manager, err := NewCalendar(calendarSessionConfig(testMemberDID, origin), store)
	if err != nil {
		return err
	}
	for range refreshRounds {
		doer, err := manager.AcquireDoer(t.Context(), "calendar-session")
		if err != nil {
			return err
		}
		err = doer.refreshSteadySession(t.Context())
		doer.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func TestTwoProcessesNeverReuseARotatedRefreshToken(t *testing.T) {
	scopes, _ := CalendarScopes(calendarAuthorityDID, "shared", false)
	var mu sync.Mutex
	used := map[string]bool{}
	issued, replays := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		presented := r.PostForm.Get("refresh_token")
		mu.Lock()
		replay := used[presented]
		used[presented] = true
		if replay {
			replays++
		} else {
			issued++
		}
		next := fmt.Sprintf("synthetic-refresh-%d", issued)
		mu.Unlock()
		// Widen the window in which two unlocked processes would both hold
		// the same refresh token.
		time.Sleep(40 * time.Millisecond)
		w.Header().Set("DPoP-Nonce", "synthetic-auth-nonce")
		if replay {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-access", "refresh_token": next})
	}))
	defer server.Close()
	store, vaultPath, keyPath := calendarSessionVault(t)
	release, err := store.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(testMemberDID), SessionID: "calendar-session", HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh-0", DPoPPrivateKeyMultibase: key.Multibase()}
	if err := store.SaveSession(t.Context(), data); err != nil {
		t.Fatal(err)
	}

	child := exec.Command(os.Args[0], "-test.run=^TestAccountLockRefreshHelperProcess$")
	child.Env = append(os.Environ(), "OAUTH_LOCK_HELPER_ORIGIN="+server.URL, "OAUTH_LOCK_HELPER_VAULT="+vaultPath, "OAUTH_LOCK_HELPER_KEY="+keyPath)
	var output strings.Builder
	child.Stdout, child.Stderr = &output, &output
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	parentErr := refreshRoundsIn(t, store, server.URL)
	if err := child.Wait(); err != nil || parentErr != nil {
		t.Fatalf("parent=%v child=%v %s", parentErr, err, output.String())
	}
	saved, err := store.GetSession(t.Context(), data.AccountDID, data.SessionID)
	mu.Lock()
	defer mu.Unlock()
	if replays != 0 || issued != 2*refreshRounds {
		t.Fatalf("replays=%d issued=%d", replays, issued)
	}
	if err != nil || saved.RefreshToken != fmt.Sprintf("synthetic-refresh-%d", issued) {
		t.Fatalf("stored refresh token is not the last one issued: %v", err)
	}
}

// TestAccountLockRefreshHelperProcess runs only as the second process above.
func TestAccountLockRefreshHelperProcess(t *testing.T) {
	origin := os.Getenv("OAUTH_LOCK_HELPER_ORIGIN")
	if origin == "" {
		return
	}
	store, err := authvault.Open(os.Getenv("OAUTH_LOCK_HELPER_VAULT"), os.Getenv("OAUTH_LOCK_HELPER_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UseAccountLocks(); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("OAUTH_LOCK_HELPER_MODE") == "hold" {
		manager, err := NewCalendar(calendarSessionConfig(testMemberDID, origin), store)
		if err != nil {
			t.Fatal(err)
		}
		doer, err := manager.AcquireDoer(t.Context(), "calendar-session")
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout.WriteString("held\n")
		time.Sleep(300 * time.Millisecond)
		err = doer.refreshSteadySession(t.Context())
		doer.Close()
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := refreshRoundsIn(t, store, origin); err != nil {
		t.Fatal(err)
	}
}

func TestRetirementWaitsForAnotherProcessUsingTheSession(t *testing.T) {
	scopes, _ := CalendarScopes(calendarAuthorityDID, "shared", false)
	var mu sync.Mutex
	var events []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		events = append(events, r.URL.Path)
		mu.Unlock()
		w.Header().Set("DPoP-Nonce", "synthetic-auth-nonce")
		if r.URL.Path == "/oauth/revoke" {
			w.WriteHeader(http.StatusOK)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-access", "refresh_token": "synthetic-refresh-late"})
	}))
	defer server.Close()
	store, vaultPath, keyPath := calendarSessionVault(t)
	release, err := store.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(testMemberDID), SessionID: "calendar-session", HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh-0", DPoPPrivateKeyMultibase: key.Multibase()}
	if err := store.SaveSession(t.Context(), data); err != nil {
		t.Fatal(err)
	}
	// The child holds the session, then refreshes and saves it late, as the
	// dry run would.
	child := exec.Command(os.Args[0], "-test.run=^TestAccountLockRefreshHelperProcess$")
	child.Env = append(os.Environ(), "OAUTH_LOCK_HELPER_ORIGIN="+server.URL, "OAUTH_LOCK_HELPER_VAULT="+vaultPath, "OAUTH_LOCK_HELPER_KEY="+keyPath, "OAUTH_LOCK_HELPER_MODE=hold")
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make([]byte, 64)
	if n, _ := stdout.Read(ready); !strings.Contains(string(ready[:n]), "held") {
		t.Fatalf("child did not take the session: %q", ready[:n])
	}
	manager, err := NewCalendar(calendarSessionConfig(testMemberDID, server.URL), store)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.RevokeAndDelete(t.Context(), data.SessionID); err != nil {
		t.Fatalf("retirement: %v", err)
	}
	if err := child.Wait(); err != nil {
		t.Fatalf("child: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	// Revocation covers both tokens, so it may send more than one request.
	if len(events) < 2 || events[0] != "/oauth/token" || slices.ContainsFunc(events[1:], func(event string) bool { return event != "/oauth/revoke" }) {
		t.Fatalf("events = %v, want the late refresh before the revocation", events)
	}
	// The late save happened before the delete, so nothing recreated the session.
	if _, err := store.GetSession(t.Context(), data.AccountDID, data.SessionID); err == nil {
		t.Fatal("the retired session exists again")
	}
}
