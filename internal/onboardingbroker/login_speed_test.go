package onboardingbroker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
)

type warmingDriver struct {
	*fakeOAuthDriver
	warmed  chan string
	release chan struct{}
}

func (d *warmingDriver) WarmMailbox(_ context.Context, account Account) error {
	d.warmed <- account.DID
	<-d.release
	return nil
}

// loginOverOldSession signs in once, replacing a session, up to the callback.
func loginOverOldSession(t *testing.T, retireDelay time.Duration) (*Handler, *warmingDriver, func() int) {
	t.Helper()
	account := Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	target := authorityv3.Target{ProviderID: "official-spaces-transport@test", Origin: account.PDSOrigin, RepoDID: account.DID, SpaceURI: "at://" + account.DID + "/space/email.atmos.mailbox/primary"}
	server, fake, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{account}, &fakeAuthorityTargetResolver{target: target})
	fake.authorizationOrigin = account.PDSOrigin
	driver := &warmingDriver{fake, make(chan string, 4), make(chan struct{})}
	handler := server.Config.Handler.(*Handler)
	handler.driver, handler.retireDelay = driver, retireDelay
	client := noRedirectClient(server.Client())
	fake.readySessions["old-session"] = true
	putReadyRecord(t, handler.store, account, "old-session", nil)

	raw := bytes.Repeat([]byte{5}, 32)
	digest := sha256.Sum256(raw)
	started := postLogin(t, client, server.URL, map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": base64.RawURLEncoding.EncodeToString(digest[:])})
	var begun startResponse
	decodeResponse(t, started, &begun)
	entry := get(t, client, begun.AuthorizationURL)
	entry.Body.Close()
	callback := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(fake.steadyState)+"&iss="+url.QueryEscape(account.PDSOrigin)+"&code=code")
	callback.Body.Close()
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != testReturnURL {
		t.Fatalf("callback = %d %s", callback.StatusCode, callback.Header.Get("Location"))
	}
	return handler, driver, func() int {
		done := postLogin(t, client, server.URL, map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": base64.RawURLEncoding.EncodeToString(raw)})
		done.Body.Close()
		return done.StatusCode
	}
}

func TestCompletedLoginReadsTheMailListAheadOnce(t *testing.T) {
	handler, driver, complete := loginOverOldSession(t, 0)
	if len(driver.warmed) != 0 {
		t.Fatal("the mail list was read before the login completed")
	}
	// The response must not wait for the read, which is still blocked here.
	if status := complete(); status != http.StatusOK {
		t.Fatalf("complete = %d", status)
	}
	if did := <-driver.warmed; did != testDID {
		t.Fatalf("warmed %q", did)
	}
	if status := complete(); status != http.StatusGone {
		t.Fatalf("replay = %d", status)
	}
	close(driver.release)
	handler.background.Wait()
	if len(driver.warmed) != 0 {
		t.Fatal("a replayed login read the mail list again")
	}
}

func TestLoginRevokesTheReplacedSessionAfterItsCompletion(t *testing.T) {
	t.Parallel()
	handler, driver, complete := loginOverOldSession(t, time.Second)
	close(driver.release)
	if status := complete(); status != http.StatusOK {
		t.Fatalf("complete = %d", status)
	}
	retired := func() []string {
		driver.mu.Lock()
		defer driver.mu.Unlock()
		return append([]string(nil), driver.retired...)
	}
	if early := retired(); len(early) != 0 {
		t.Fatalf("revoked %v while the login still needed the account lock", early)
	}
	handler.background.Wait()
	if got := retired(); len(got) != 1 || got[0] != "old-session" {
		t.Fatalf("revoked = %v", got)
	}
}
