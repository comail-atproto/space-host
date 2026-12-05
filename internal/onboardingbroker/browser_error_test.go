package onboardingbroker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

// Error redirects contain only a fixed reason, never OAuth or account input.
func TestBrokerBrowserErrorsReturnToInbox(t *testing.T) {
	server, _, _ := newTestBroker(t)
	handler := server.Config.Handler
	for _, tc := range []struct{ name, path, reason string }{
		{"expired link", "/onboarding/" + strings.Repeat("a", 43), "expired"},
		{"invalid link", "/onboarding/invalid?secret=private-synthetic", "invalid"},
		{"provision callback", "/oauth/provision/callback?state=private-synthetic&code=private-synthetic", "access"},
		{"steady callback", "/oauth/steady/callback?state=private-synthetic&error_description=private-synthetic", "access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))
			want := testReturnURL + "?onboarding_error=" + tc.reason
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != want || len(response.Result().Cookies()) != 0 {
				t.Fatalf("unsafe error return: status=%d headers=%v", response.Code, response.Header())
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatal("missing private response headers")
			}
		})
	}
}

func TestBrokerAPIErrorStaysPlainText(t *testing.T) {
	server, _, _ := newTestBroker(t)
	response := httptest.NewRecorder()
	server.Config.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", nil))
	if response.Code != http.StatusUnauthorized || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || response.Body.String() != "unauthorized\n" {
		t.Fatalf("API changed: %d %v %s", response.Code, response.Header(), response.Body.String())
	}
}

func TestBrokerRejectedMailboxAccessHasRecoveryPage(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	start := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":"`+testHandle+`"}`)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	entry.Body.Close()
	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	provision.Body.Close()
	driver.finishErr = spaceprovision.ErrUnsupported
	denied := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	defer denied.Body.Close()
	if denied.StatusCode != http.StatusSeeOther || denied.Header.Get("Location") != testReturnURL+"?onboarding_error=unsupported" {
		t.Fatalf("unsafe unsupported return: status=%d location=%q", denied.StatusCode, denied.Header.Get("Location"))
	}
	handler := server.Config.Handler.(*Handler)
	if _, err := handler.store.GetRecord(t.Context(), readyRecordName(testDID)); err == nil {
		t.Fatal("rejected proof became ready")
	}
}

type unavailableBrowserOAuthDriver struct{ OAuthDriver }

func (unavailableBrowserOAuthDriver) StartProvisioning(context.Context, Account) (oauthclient.StartResult, error) {
	return oauthclient.StartResult{}, errors.New("private synthetic provider error")
}

func TestBrokerProviderFailureHasRecoveryPage(t *testing.T) {
	for _, inboxUI := range []bool{false, true} {
		t.Run(fmt.Sprint(inboxUI), func(t *testing.T) {
			server, _, _ := newTestBroker(t)
			handler := server.Config.Handler.(*Handler)
			handler.driver = unavailableBrowserOAuthDriver{handler.driver}
			client := noRedirectClient(server.Client())
			start := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":"`+testHandle+`"}`, inboxUI)
			var started startResponse
			decodeResponse(t, start, &started)
			response := get(t, client, started.AuthorizationURL)
			defer response.Body.Close()
			if !inboxUI {
				if response.StatusCode != http.StatusBadGateway || response.Header.Get("Location") != "" {
					t.Fatalf("old Inbox must stop at the broker: status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
				}
				return
			}
			if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != testReturnURL+"?onboarding_error=unavailable" {
				t.Fatalf("unsafe outage return: status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
			}
		})
	}
}

func TestConfiguredReturnTargetUsedForBrowserErrors(t *testing.T) {
	server, _, _ := newTestBroker(t)
	original := server.Config.Handler.(*Handler)
	cfg := Config{BrokerOrigin: "https://staging.example.com", RelayToken: testRelay, ReturnURL: "https://staging.example.com/webmail/login", Directory: original.directory}
	handler, err := New(cfg, original.store, original.driver)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/onboarding/invalid?return=https://evil.example", nil))
	if got, want := response.Header().Get("Location"), cfg.ReturnURL+"?onboarding_error=invalid"; response.Code != http.StatusSeeOther || got != want {
		t.Fatalf("status=%d location=%q, want %q", response.Code, got, want)
	}
}

func TestConfiguredReturnTargetUsedAfterAuthorization(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	handler := server.Config.Handler.(*Handler)
	handler.returnURL = "https://staging.example.com/webmail/login"
	client := noRedirectClient(server.Client())
	start := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":"`+testHandle+`"}`)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	entry.Body.Close()
	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	provision.Body.Close()
	steady := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	defer steady.Body.Close()
	if steady.StatusCode != http.StatusSeeOther || steady.Header.Get("Location") != handler.returnURL {
		t.Fatalf("unexpected redirect %q", steady.Header.Get("Location"))
	}
}

func TestBrokerRejectsUntrustedReturnTargets(t *testing.T) {
	server, _, _ := newTestBroker(t)
	original := server.Config.Handler.(*Handler)
	for _, target := range []string{
		"https://other.example/webmail/login", "https://staging.example.com/webmail/login?next=x",
		"https://staging.example.com/webmail/login#x", "https://user@staging.example.com/webmail/login",
		"http://staging.example.com/webmail/login", "https://staging.example.com/other",
	} {
		t.Run(target, func(t *testing.T) {
			_, err := New(Config{BrokerOrigin: "https://staging.example.com", RelayToken: testRelay, ReturnURL: target, Directory: original.directory}, original.store, original.driver)
			if err == nil {
				t.Fatal("accepted untrusted return target")
			}
		})
	}
}

func TestReturnURLRejectsMalformedBrokerOrigin(t *testing.T) {
	for _, origin := range []string{"http://staging.example.com", "https://user@staging.example.com", "https://staging.example.com?", "https://staging.example.com/path", "https://127.0.0.1"} {
		if ValidReturnURL(origin, origin+"/webmail/login") {
			t.Errorf("accepted malformed origin %q", origin)
		}
	}
	if !ValidReturnURL("http://127.0.0.1:1234", testReturnURL) {
		t.Fatal("legacy return target must work in loopback tests")
	}
}

func TestBrokerSetupFailureAfterConsentIsNotAnAccessDenial(t *testing.T) {
	server, driver, _ := newTestBroker(t)
	client := noRedirectClient(server.Client())
	start := postStart(t, client, server.URL, testRelay, `{"version":1,"did":"`+testDID+`","handle":"`+testHandle+`"}`)
	var started startResponse
	decodeResponse(t, start, &started)
	entry := get(t, client, started.AuthorizationURL)
	entry.Body.Close()
	provision := get(t, client, server.URL+"/oauth/provision/callback?state="+url.QueryEscape(driver.provisionState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=provision-code")
	provision.Body.Close()
	driver.finishErr = errors.Join(errors.New("synthetic provider outage"), errCallbackUnavailable)
	failed := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(driver.steadyState)+"&iss=https%3A%2F%2Fspaces-alpha.host.bsky.network&code=steady-code")
	defer failed.Body.Close()
	if failed.StatusCode != http.StatusSeeOther || failed.Header.Get("Location") != testReturnURL+"?onboarding_error=unavailable" {
		t.Fatalf("setup failure return: status=%d location=%q", failed.StatusCode, failed.Header.Get("Location"))
	}
}
