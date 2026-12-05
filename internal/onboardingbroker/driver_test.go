package onboardingbroker

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

type stubProvisioningOAuth struct {
	metadata  oauth.ClientMetadata
	started   oauthclient.StartResult
	starts    int
	outcome   oauthclient.ProvisioningOutcome
	finishErr error
	retryErr  error
	retried   []string
}

func (s *stubProvisioningOAuth) StartDetailed(context.Context) (oauthclient.StartResult, error) {
	s.starts++
	return s.started, nil
}

func (s *stubProvisioningOAuth) FinishDetailed(context.Context, url.Values) (oauthclient.ProvisioningOutcome, error) {
	return s.outcome, s.finishErr
}

func (s *stubProvisioningOAuth) RetryCleanup(_ context.Context, sessionID string) error {
	s.retried = append(s.retried, sessionID)
	return s.retryErr
}

func (s *stubProvisioningOAuth) ClientMetadata() oauth.ClientMetadata { return s.metadata }

type stubSteadyOAuth struct {
	finishErr  error
	supportErr error
	startCalls int
	metadata   oauth.ClientMetadata
	session    *oauth.ClientSession
	revokeErr  error
}

func (s *stubSteadyOAuth) CheckSpacesSupport(context.Context) error { return s.supportErr }

func (s *stubSteadyOAuth) StartDetailed(context.Context) (oauthclient.StartResult, error) {
	s.startCalls++
	return oauthclient.StartResult{}, nil
}

func (s *stubSteadyOAuth) Finish(context.Context, url.Values) (*oauth.ClientSession, error) {
	if s.finishErr != nil {
		return nil, s.finishErr
	}
	return s.session, nil
}

func (s *stubSteadyOAuth) RevokeAndDelete(context.Context, string) error { return s.revokeErr }
func (s *stubSteadyOAuth) ClientMetadata() oauth.ClientMetadata          { return s.metadata }

func TestExactOAuthDriverRoutesTwoAccountsOnlyToTheirExactRuntimes(t *testing.T) {
	origin := "https://inbox.comail.at"
	accounts := []Account{
		{DID: testDID, Handle: testHandle, PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary"},
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Handle: "second.spaces-alpha.bsky.network", PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary"},
	}
	provisioning := make([]*stubProvisioningOAuth, len(accounts))
	runtimes := make([]OAuthRuntime, 0, len(accounts))
	for index, account := range accounts {
		slug := fmt.Sprintf("opaque%d", index+1)
		provisionPath := "/oauth/client/" + slug + "/provision.json"
		steadyPath := "/oauth/client/" + slug + "/steady.json"
		provisioning[index] = &stubProvisioningOAuth{
			metadata: oauth.ClientMetadata{
				ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"},
			},
			started: oauthclient.StartResult{State: "state-" + slug, AuthorizationURL: account.PDSOrigin + "/oauth/authorize?account=" + slug},
		}
		runtimes = append(runtimes, OAuthRuntime{
			Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath,
			Provisioning: provisioning[index],
			Steady: &stubSteadyOAuth{metadata: oauth.ClientMetadata{
				ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"},
			}},
			ProveSteady:     func(context.Context, string) error { return nil },
			InitializeReady: func(context.Context) error { return nil },
		})
	}

	driver, err := NewExactOAuthDriver(origin, runtimes)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{1, 0} {
		started, err := driver.StartProvisioning(t.Context(), accounts[index])
		if err != nil || started.State != fmt.Sprintf("state-opaque%d", index+1) {
			t.Fatalf("account %d start = %#v, error = %v", index, started, err)
		}
	}
	for index, runtime := range provisioning {
		if runtime.starts != 1 {
			t.Fatalf("account %d provisioning starts = %d", index, runtime.starts)
		}
	}

	crossed := accounts[0]
	crossed.PDSOrigin = "https://other-pds.example.com"
	if _, err := driver.StartProvisioning(t.Context(), crossed); err == nil {
		t.Fatal("cross-provider runtime tuple was accepted")
	}
}

func TestExactOAuthDriverKeepsLegacyMetadataBoundToTheBroker(t *testing.T) {
	const origin = "https://inbox.comail.at"
	for _, clientID := range []string{
		origin + "/oauth/client/legacy1/steady.json",
		"https://foreign.example/oauth/client/legacy1/steady.json",
		origin + "/oauth/client/current1/steady.json",
		origin + "/oauth/client/" + testDID + "/steady.json",
	} {
		t.Run(clientID, func(t *testing.T) {
			runtime := OAuthRuntime{
				Account:                  Account{DID: testDID, PDSOrigin: "https://pds.example", SpaceKey: "primary"},
				ProvisioningMetadataPath: "/oauth/client/current1/provision.json", SteadyMetadataPath: "/oauth/client/current1/steady.json",
				Provisioning:         &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + "/oauth/client/current1/provision.json", RedirectURIs: []string{origin + "/oauth/provision/callback"}}},
				Steady:               &stubSteadyOAuth{metadata: oauth.ClientMetadata{ClientID: origin + "/oauth/client/current1/steady.json", RedirectURIs: []string{origin + "/oauth/steady/callback"}}},
				LegacySteadyMetadata: &oauth.ClientMetadata{ClientID: clientID, RedirectURIs: []string{origin + "/oauth/steady/callback"}},
				ProveSteady:          func(context.Context, string) error { return nil }, InitializeReady: func(context.Context) error { return nil },
			}
			driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{runtime})
			if clientID != origin+"/oauth/client/legacy1/steady.json" {
				if err == nil {
					t.Fatal("unsafe or duplicate legacy metadata was registered")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if metadata, ok := driver.ClientMetadata("/oauth/client/legacy1/steady.json"); !ok || metadata.ClientID != clientID {
				t.Fatal("legacy metadata was not served at its original URL")
			}
		})
	}
}

func TestExactOAuthDriverAddsHandlelessRuntimeConcurrentlyAndIdempotently(t *testing.T) {
	origin := "https://inbox.comail.at"
	account := Account{
		DID: "did:web:mail.example.com", PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}
	provisionPath := "/oauth/client/handleless1/provision.json"
	steadyPath := "/oauth/client/handleless1/steady.json"
	provisioning := &stubProvisioningOAuth{
		metadata: oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}},
		started:  oauthclient.StartResult{State: "handleless-state", AuthorizationURL: account.PDSOrigin + "/oauth/authorize"},
	}
	runtime := OAuthRuntime{
		Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath,
		Provisioning: provisioning,
		Steady: &stubSteadyOAuth{metadata: oauth.ClientMetadata{
			ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"},
		}},
		ProveSteady:     func(context.Context, string) error { return nil },
		InitializeReady: func(context.Context) error { return nil },
	}
	driver, err := NewExactOAuthDriver(origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	var added atomic.Int32
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			wasAdded, addErr := driver.AddRuntime(runtime)
			if addErr != nil {
				t.Errorf("add runtime: %v", addErr)
				return
			}
			if wasAdded {
				added.Add(1)
			}
		}()
	}
	wait.Wait()
	if added.Load() != 1 {
		t.Fatalf("successful runtime installations = %d", added.Load())
	}
	started, err := driver.StartProvisioning(t.Context(), account)
	if err != nil || started.State != "handleless-state" {
		t.Fatalf("handleless runtime start = %#v, err=%v", started, err)
	}
	refreshed := account
	refreshed.Handle = "mail.example.com"
	started, err = driver.StartProvisioning(t.Context(), refreshed)
	if err != nil || started.State != "handleless-state" {
		t.Fatalf("refreshed advisory handle start = %#v, err=%v", started, err)
	}
	if metadata, ok := driver.ClientMetadata(provisionPath); !ok || metadata.ClientID != origin+provisionPath {
		t.Fatalf("handleless metadata = %#v, %t", metadata, ok)
	}
}

func TestExactOAuthDriverProvesNewSteadySessionBeforeReadiness(t *testing.T) {
	account := Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary"}
	origin := "https://inbox.comail.at"
	provisionPath := "/oauth/client/h8sKQ2eMv7/provision.json"
	steadyPath := "/oauth/client/h8sKQ2eMv7/steady.json"
	proofErr := errors.New("metadata proof failed")
	proved := 0
	steady := &stubSteadyOAuth{
		metadata: oauth.ClientMetadata{ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"}},
		session: &oauth.ClientSession{
			Data: &oauth.ClientSessionData{
				SessionID: "new-steady-session", AccessToken: "synthetic-access",
				RefreshToken: "synthetic-refresh", DPoPPrivateKeyMultibase: "synthetic-dpop-key",
			},
			PersistSessionCallback: func(context.Context, *oauth.ClientSessionData) {},
		},
	}
	driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{{
		Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath,
		Provisioning: &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}}},
		Steady:       steady,
		ProveSteady: func(_ context.Context, got string) error {
			proved++
			if got != "new-steady-session" {
				t.Fatalf("proof received session id %q", got)
			}
			return proofErr
		},
		InitializeReady: func(context.Context) error { return nil },
	}})
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := driver.FinishSteady(t.Context(), account, url.Values{"state": {"state"}})
	if !errors.Is(err, proofErr) || sessionID != "new-steady-session" || proved != 1 {
		t.Fatalf("sessionID=%q err=%v proved=%d", sessionID, err, proved)
	}
	if steady.session.Data.SessionID != "new-steady-session" || steady.session.Data.AccessToken != "" ||
		steady.session.Data.RefreshToken != "" || steady.session.Data.DPoPPrivateKeyMultibase != "" ||
		steady.session.DPoPPrivateKey != nil || steady.session.PersistSessionCallback != nil {
		t.Fatalf("callback session retained transient secret material: %#v", steady.session)
	}
}

func TestExactOAuthDriverInitializesOnlyAfterReadySessionExists(t *testing.T) {
	account := Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary"}
	origin := "https://inbox.comail.at"
	provisionPath := "/oauth/client/h8sKQ2eMv7/provision.json"
	steadyPath := "/oauth/client/h8sKQ2eMv7/steady.json"
	proved := 0
	initialized := 0
	steady := &stubSteadyOAuth{
		metadata: oauth.ClientMetadata{ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"}},
		session:  &oauth.ClientSession{Data: &oauth.ClientSessionData{SessionID: "new-steady-session"}},
	}
	driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{{
		Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath,
		Provisioning: &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}}},
		Steady:       steady,
		ProveSteady: func(context.Context, string) error {
			proved++
			return nil
		},
		InitializeReady: func(context.Context) error {
			initialized++
			return nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if sessionID, err := driver.FinishSteady(t.Context(), account, url.Values{"state": {"state"}}); err != nil || sessionID != "new-steady-session" {
		t.Fatalf("finish session=%q error=%v", sessionID, err)
	}
	if proved != 1 || initialized != 0 {
		t.Fatalf("finish proved=%d initialized=%d", proved, initialized)
	}
	if err := driver.InitializeReady(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	if proved != 1 || initialized != 1 {
		t.Fatalf("initialize proved=%d initialized=%d", proved, initialized)
	}
	if err := driver.CheckSteady(t.Context(), account, "new-steady-session"); err != nil {
		t.Fatal(err)
	}
	if proved != 2 || initialized != 2 {
		t.Fatalf("check proved=%d initialized=%d", proved, initialized)
	}
}

func TestExactOAuthDriverTreatsAlreadyDeletedRetirementAsSuccess(t *testing.T) {
	account := Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary"}
	origin := "https://inbox.comail.at"
	provisionPath := "/oauth/client/h8sKQ2eMv7/provision.json"
	steadyPath := "/oauth/client/h8sKQ2eMv7/steady.json"
	steady := &stubSteadyOAuth{
		metadata:  oauth.ClientMetadata{ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"}},
		revokeErr: authvault.ErrNotFound,
	}
	driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{{
		Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath,
		Provisioning: &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}}},
		Steady:       steady, ProveSteady: func(context.Context, string) error { return nil },
		InitializeReady: func(context.Context) error { return nil },
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.RetireSteady(t.Context(), account, "already-deleted"); err != nil {
		t.Fatalf("idempotent retirement: %v", err)
	}
}

func TestExactOAuthDriverReturnsAndRetriesRetainedProvisioningSession(t *testing.T) {
	account := Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary"}
	origin := "https://inbox.comail.at"
	provisionPath := "/oauth/client/h8sKQ2eMv7/provision.json"
	steadyPath := "/oauth/client/h8sKQ2eMv7/steady.json"
	cleanupErr := errors.New("remote revocation unconfirmed")
	provisioning := &stubProvisioningOAuth{
		metadata:  oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}},
		outcome:   oauthclient.ProvisioningOutcome{RetainedSessionID: "retained-provisioning-session"},
		finishErr: cleanupErr,
	}
	driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{{
		Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath,
		Provisioning:    provisioning,
		Steady:          &stubSteadyOAuth{metadata: oauth.ClientMetadata{ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"}}},
		ProveSteady:     func(context.Context, string) error { return nil },
		InitializeReady: func(context.Context) error { return nil },
	}})
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := driver.FinishProvisioning(t.Context(), account, url.Values{"state": {"state"}})
	if !errors.Is(err, cleanupErr) || sessionID != "retained-provisioning-session" {
		t.Fatalf("sessionID=%q err=%v", sessionID, err)
	}
	if err := driver.RetireProvisioning(t.Context(), account, sessionID); err != nil {
		t.Fatal(err)
	}
	if len(provisioning.retried) != 1 || provisioning.retried[0] != sessionID {
		t.Fatalf("retry attempts = %v", provisioning.retried)
	}
}
