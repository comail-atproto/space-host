package onboardingbroker

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func TestMailboxLoginDriverChecksSupportAndPreservesCleanupHandle(t *testing.T) {
	for _, tc := range []struct {
		name, stage, session string
		events               []string
	}{
		{"ready", "", "fresh-session", []string{"ensure", "proof"}},
		{"setup failed", "mailbox_setup", "fresh-session", []string{"ensure"}},
		{"proof failed", "mailbox_proof", "fresh-session", []string{"ensure", "proof"}},
		{"OAuth failed", "oauth_finish", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureCallbackLogs(t)
			origin := "https://broker.example.test"
			account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
			provisionPath := "/oauth/client/synthetic/provision.json"
			steadyPath := "/oauth/client/synthetic/steady.json"
			events := []string{}
			steady := &stubSteadyOAuth{metadata: oauth.ClientMetadata{ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"}}, session: &oauth.ClientSession{Data: &oauth.ClientSessionData{SessionID: "fresh-session", AccessToken: "synthetic-access"}}}
			callbackErr := errors.New("synthetic existing mailbox is not private")
			driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{{Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath, Provisioning: &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}}}, Steady: steady, EnsureMailbox: func(context.Context, string) error {
				events = append(events, "ensure")
				if tc.stage == "mailbox_setup" {
					return callbackErr
				}
				return nil
			}, ProveSteady: func(context.Context, string) error {
				events = append(events, "proof")
				if tc.stage == "mailbox_proof" {
					return callbackErr
				}
				return nil
			}, InitializeReady: func(context.Context) error { events = append(events, "initialize"); return nil }}})
			if err != nil {
				t.Fatal(err)
			}
			steady.supportErr = spaceprovision.ErrUnsupported
			if _, err := driver.StartLogin(t.Context(), account); !errors.Is(err, spaceprovision.ErrUnsupported) || steady.startCalls != 0 {
				t.Fatalf("unsupported PDS started OAuth: err=%v starts=%d", err, steady.startCalls)
			}
			steady.supportErr = nil
			if tc.stage == "oauth_finish" {
				steady.finishErr = callbackErr
			}
			session, err := driver.FinishLogin(t.Context(), account, url.Values{"state": {"combined"}})
			if session != tc.session {
				t.Fatal("unexpected callback cleanup handle")
			}
			if tc.stage != "" {
				if logs.String() != "Spaces callback failed stage="+tc.stage+" category=unknown step=none upstream_status=0 cause_type=*errors.errorString\n" {
					t.Fatal("missing fixed diagnostic or private fields in log")
				}
				if !errors.Is(err, callbackErr) {
					t.Fatal(err)
				}
			} else if logs.Len() != 0 {
				t.Fatal("successful callback emitted a failure")
			} else if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(events, tc.events) {
				t.Fatalf("callback operations %v", events)
			}
			if tc.session != "" && steady.session.Data.AccessToken != "" {
				t.Fatal("transient OAuth credential was retained")
			}
		})
	}
}

func captureCallbackLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	output, flags := log.Writer(), log.Flags()
	log.SetFlags(0)
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(output); log.SetFlags(flags) })
	return &buf
}

func TestOAuthFinishLogKeepsPrivateErrorDetailsOut(t *testing.T) {
	for _, tc := range []struct {
		err             error
		stage, category string
	}{
		{oauthclient.ErrInvalidCallback, "oauth_callback", "unknown"},
		{repository.ErrTarget, "oauth_target", "target"},
		{repository.ErrUnauthorized, "oauth_session_or_grant", "unauthorized"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			logs := captureCallbackLogs(t)
			values := url.Values{"code": {"private-code"}, "state": {"private-state"}}
			logOAuthFinishFailure(values, fmt.Errorf("private provider detail: %w", tc.err), false)
			if logs.String() != "Spaces callback failed stage="+tc.stage+" category="+tc.category+" step=none upstream_status=0 cause_type=*errors.errorString\n" {
				t.Fatalf("expected only fixed callback fields: %q", logs.String())
			}
		})
	}
}

func TestOAuthFinishLogKeepsOnlyKnownProviderErrorNames(t *testing.T) {
	for _, tc := range []struct{ reply, logged string }{
		{"invalid_scope", "invalid_scope"},
		{"temporarily_unavailable", "temporarily_unavailable"},
		{"private-account-identifier", "other"},
	} {
		t.Run(tc.logged, func(t *testing.T) {
			logs := captureCallbackLogs(t)
			logOAuthFinishFailure(url.Values{
				"error": {tc.reply}, "error_description": {"private-description"}, "state": {"private-state"},
			}, oauthclient.ErrInvalidCallback, false)
			want := "Spaces callback failed stage=provider_error_reply category=unknown step=none upstream_status=0 cause_type=*errors.errorString oauth_error=" + tc.logged + "\n"
			if got := logs.String(); got != want {
				t.Fatalf("expected only fixed callback fields: %q", got)
			}
		})
	}
}

type refreshFailure struct{ status int }

func (e refreshFailure) Error() string         { return "token refresh failed" }
func (e refreshFailure) HTTPStatus() int       { return e.status }
func (e refreshFailure) FailureReason() string { return "token_refresh" }

func TestMailboxSetupRetriesOneTransientProviderFailure(t *testing.T) {
	previousDelay := mailboxSetupRetryDelay
	mailboxSetupRetryDelay = 0
	t.Cleanup(func() { mailboxSetupRetryDelay = previousDelay })
	unavailable := &spaceprovision.StatusError{Step: "create", Status: http.StatusServiceUnavailable}
	for _, tc := range []struct {
		name        string
		errs        []error
		calls       int
		log         string
		unavailable bool
	}{
		{"recovers", []error{unavailable, nil}, 2, "", false},
		{"still unavailable", []error{unavailable, unavailable}, 2, "Spaces callback failed stage=mailbox_setup category=upstream_http step=create upstream_status=503 cause_type=*spaceprovision.StatusError\n", true},
		{"refused by provider", []error{&spaceprovision.StatusError{Step: "get", Status: http.StatusBadRequest, Code: "InvalidRequest"}}, 1, "Spaces callback failed stage=mailbox_setup category=upstream_http step=get upstream_status=400 cause_type=*spaceprovision.StatusError upstream_error=InvalidRequest\n", true},
		{"refresh rate limited", []error{refreshFailure{http.StatusTooManyRequests}, nil}, 1, "Spaces callback failed stage=mailbox_setup category=upstream_http step=none upstream_status=429 cause_type=onboardingbroker.refreshFailure\n", true},
		{"refresh unavailable", []error{refreshFailure{http.StatusServiceUnavailable}, nil}, 2, "", false},
		{"refused before authentication", []error{&spaceprovision.StatusError{Step: "get", Status: http.StatusBadRequest, Code: "InvalidToken", NonceMissing: true}}, 1, "Spaces callback failed stage=mailbox_setup category=upstream_http step=get upstream_status=400 cause_type=*spaceprovision.StatusError upstream_error=InvalidToken dpop_nonce=missing\n", true},
		{"rejected target", []error{fmt.Errorf("private detail: %w", repository.ErrTarget)}, 1, "Spaces callback failed stage=mailbox_setup category=target step=none upstream_status=0 cause_type=*errors.errorString\n", true},
		{"needs consent", []error{oauthclient.ErrReauthorizationRequired}, 1, "Spaces callback failed stage=mailbox_setup category=reauthorization_required step=none upstream_status=0 cause_type=*errors.errorString\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureCallbackLogs(t)
			origin := "https://broker.example.test"
			account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
			provisionPath := "/oauth/client/synthetic/provision.json"
			steadyPath := "/oauth/client/synthetic/steady.json"
			steady := &stubSteadyOAuth{metadata: oauth.ClientMetadata{ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"}}, session: &oauth.ClientSession{Data: &oauth.ClientSessionData{SessionID: "fresh-session", AccessToken: "synthetic-access"}}}
			calls := 0
			driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{{Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath, Provisioning: &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}}}, Steady: steady, EnsureMailbox: func(context.Context, string) error {
				calls++
				return tc.errs[calls-1]
			}, ProveSteady: func(context.Context, string) error { return nil }, InitializeReady: func(context.Context) error { return nil }}})
			if err != nil {
				t.Fatal(err)
			}
			session, err := driver.FinishLogin(t.Context(), account, url.Values{"state": {"combined"}})
			if session != "fresh-session" || calls != tc.calls || logs.String() != tc.log {
				t.Fatalf("session=%q calls=%d log=%q err=%v", session, calls, logs.String(), err)
			}
			if (tc.log == "") != (err == nil) || errors.Is(err, errCallbackUnavailable) != tc.unavailable {
				t.Fatalf("err = %v, want unavailable=%v", err, tc.unavailable)
			}
		})
	}
}

func TestRejectedGrantLogShowsOnlyScopeCounts(t *testing.T) {
	logs := captureCallbackLogs(t)
	grant := &oauthclient.GrantShapeError{Total: 3, Atproto: 1, Space: 1, Blob: 1}
	logOAuthFinishFailure(url.Values{"state": {"private-state"}}, fmt.Errorf("%w: %w", repository.ErrUnauthorized, grant), false)
	want := "Spaces callback failed stage=oauth_session_or_grant category=grant_mismatch step=none upstream_status=0 cause_type=*fmt.wrapErrors scopes=3 atproto=1 space=1 blob=1 other=0\n"
	if logs.String() != want {
		t.Fatalf("log = %q", logs.String())
	}
	logs.Reset()
	grant.Forms = []string{"first", "second"}
	logOAuthFinishFailure(url.Values{"state": {"private-state"}}, fmt.Errorf("%w: %w", repository.ErrUnauthorized, grant), false)
	if want = strings.TrimSuffix(want, "\n") + " space_forms=first;second\n"; logs.String() != want {
		t.Fatalf("log = %q", logs.String())
	}
}

func TestCancelledSetupRetryKeepsCleanupHandle(t *testing.T) {
	previousDelay := mailboxSetupRetryDelay
	mailboxSetupRetryDelay = time.Hour
	t.Cleanup(func() { mailboxSetupRetryDelay = previousDelay })
	captureCallbackLogs(t)
	origin := "https://broker.example.test"
	account := Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	provisionPath := "/oauth/client/synthetic/provision.json"
	steadyPath := "/oauth/client/synthetic/steady.json"
	// Revocation fails so the cleanup entry must stay queued.
	steady := &stubSteadyOAuth{revokeErr: errors.New("synthetic revocation outage"), metadata: oauth.ClientMetadata{ClientID: origin + steadyPath, RedirectURIs: []string{origin + "/oauth/steady/callback"}}, session: &oauth.ClientSession{Data: &oauth.ClientSessionData{SessionID: "fresh-session", AccessToken: "synthetic-access"}}}
	ctx, cancel := context.WithCancel(t.Context())
	driver, err := NewExactOAuthDriver(origin, []OAuthRuntime{{Account: account, ProvisioningMetadataPath: provisionPath, SteadyMetadataPath: steadyPath, Provisioning: &stubProvisioningOAuth{metadata: oauth.ClientMetadata{ClientID: origin + provisionPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}}}, Steady: steady, EnsureMailbox: func(context.Context, string) error {
		cancel()
		return &spaceprovision.StatusError{Step: "create", Status: http.StatusServiceUnavailable}
	}, ProveSteady: func(context.Context, string) error { return nil }, InitializeReady: func(context.Context) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{BrokerOrigin: origin, RelayToken: testRelay, ReturnURL: testReturnURL, Accounts: []Account{account}}, store, driver)
	if err != nil {
		t.Fatal(err)
	}
	challenge := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	flow := flowRecord{Version: 1, AccountFingerprint: accountFingerprint(account), LoginChallenge: challenge, InboxErrorUI: true}
	if err := handler.saveOAuthFlow(t.Context(), "steady", "combined-state", flow); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, origin+"/oauth/steady/callback?state=combined-state&iss=https%3A%2F%2Fpds.example.test&code=synthetic-code", nil)
	handler.ServeHTTP(httptest.NewRecorder(), request)
	encoded, err := store.GetRecord(t.Context(), discardedRecordName(testDID))
	var discarded discardedRecord
	if err != nil || decodeRecord(encoded, &discarded) != nil || !slices.Contains(discarded.SessionIDs, "fresh-session") {
		t.Fatalf("cancelled callback lost its cleanup handle: %v", err)
	}
}
