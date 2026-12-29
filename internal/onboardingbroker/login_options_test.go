package onboardingbroker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/oauthclient"
)

type optionsDriver struct {
	*fakeOAuthDriver
	uploads bool
	// mailOnly is a provider that does not take the permissions of all apps.
	mailOnly bool
	// lost is a provider that took them and then gave less.
	lost  bool
	asked []oauthclient.LoginOptions
}

func (d *optionsDriver) StartLogin(ctx context.Context, account Account) (oauthclient.StartResult, error) {
	d.asked = append(d.asked, oauthclient.LoginOptions{})
	return d.fakeOAuthDriver.StartLogin(ctx, account)
}

func (d *optionsDriver) StartLoginWithOptions(ctx context.Context, account Account, options oauthclient.LoginOptions) (oauthclient.StartResult, error) {
	d.asked = append(d.asked, options)
	started, err := d.fakeOAuthDriver.StartLogin(ctx, account)
	started.Apps = options.Apps && !d.mailOnly
	return started, err
}

func (d *optionsDriver) AppsGranted(context.Context, Account, string) bool { return !d.lost }

func (d *optionsDriver) FileUploadsGranted(context.Context, Account, string) bool { return d.uploads }

func TestLoginAsksForOptionsOnlyWhenRequestedOrAlreadyGranted(t *testing.T) {
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	server, fake, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{account}, nil)
	driver := &optionsDriver{fakeOAuthDriver: fake}
	handler := server.Config.Handler.(*Handler)
	handler.driver = driver
	client := noRedirectClient(server.Client())
	login := func(n byte, options oauthclient.LoginOptions) oauthclient.LoginOptions {
		t.Helper()
		body := map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32))}
		if options.FileUploads {
			body["fileUploads"] = true
		}
		if options.Settings {
			body["settings"] = true
		}
		if options.Apps {
			body["apps"] = true
		}
		response := postLogin(t, client, server.URL, body)
		defer response.Body.Close()
		var started startResponse
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&started) != nil {
			t.Fatal("login did not start", response.StatusCode)
		}
		entry, err := url.Parse(started.AuthorizationURL)
		if err != nil {
			t.Fatal(err)
		}
		browser, err := client.Get(server.URL + entry.Path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, browser.Body)
		browser.Body.Close()
		if browser.StatusCode != http.StatusSeeOther {
			t.Fatal("browser entry failed", browser.StatusCode)
		}
		return driver.asked[len(driver.asked)-1]
	}
	none, uploads, settings := oauthclient.LoginOptions{}, oauthclient.LoginOptions{FileUploads: true}, oauthclient.LoginOptions{Settings: true}
	both := oauthclient.LoginOptions{FileUploads: true, Settings: true}
	apps, all := oauthclient.LoginOptions{Apps: true}, oauthclient.LoginOptions{FileUploads: true, Settings: true, Apps: true}
	for index, asked := range []oauthclient.LoginOptions{none, uploads, settings, both, apps, all} {
		if login(byte(index+1), asked) != asked {
			t.Fatal("login ignored the choice", asked)
		}
	}
	ready, _ := json.Marshal(readyRecord{Version: 1, AccountFingerprint: accountFingerprint(account), SessionID: "ready-session"})
	if err := handler.store.SetRecord(t.Context(), readyRecordName(accountRecordSubject(account)), ready, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if login(11, none) != none {
		t.Fatal("a sign-in without the permission was asked for it")
	}
	driver.uploads = true
	if login(12, none) != uploads || login(13, settings) != both {
		t.Fatal("a new sign-in dropped the permission the member gave")
	}
	for _, body := range []map[string]any{
		{"version": 1, "did": account.DID, "fileUploads": true},
		{"version": 1, "did": account.DID, "settings": true},
		{"version": 1, "did": account.DID, "apps": true},
		{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32)), "fileUploads": true},
	} {
		response := postLogin(t, client, server.URL, body)
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatal("accepted an optional permission outside a login start", response.StatusCode)
		}
	}
}

// Only a sign-in that asked for all apps has a smaller one to offer. The live
// check reads from the header if the member got them.
func TestSignInForAllAppsTellsHowItEnded(t *testing.T) {
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	server, fake, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{account}, nil)
	fake.authorizationOrigin = "https://auth.example.test"
	fake.authorizationIssuer = fake.authorizationOrigin
	driver := &optionsDriver{fakeOAuthDriver: fake}
	server.Config.Handler.(*Handler).driver = driver
	client := noRedirectClient(server.Client())
	for index, test := range []struct {
		apps, mailOnly, lost bool
		code, reason, header string
	}{
		{true, false, false, "access_denied", "declined", ""},
		{true, true, false, "access_denied", "access", ""},
		{false, false, false, "access_denied", "access", ""},
		{true, false, false, "server_error", "unavailable", ""},
		{true, false, false, "", "", "all-apps"},
		{true, false, true, "", "", "mail-only"},
		{false, false, false, "", "", ""},
	} {
		driver.mailOnly, driver.lost, fake.finishErr = test.mailOnly, test.lost, nil
		answer, want := "&code=synthetic-code", testReturnURL
		if test.code != "" {
			fake.finishErr = oauthclient.ErrInvalidCallback
			answer, want = "&error="+test.code, testReturnURL+"?onboarding_error="+test.reason
		}
		body := map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32))}
		if test.apps {
			body["apps"] = true
		}
		response := postLogin(t, client, server.URL, body)
		var started startResponse
		decodeResponse(t, response, &started)
		link, err := url.Parse(started.AuthorizationURL)
		if err != nil {
			t.Fatal(err)
		}
		entry := get(t, client, server.URL+link.Path)
		entry.Body.Close()
		if entry.StatusCode != http.StatusSeeOther || !strings.Contains(entry.Header.Get("Location"), "/oauth/authorize") {
			t.Fatal("sign-in did not start", entry.StatusCode, entry.Header.Get("Location"), started)
		}
		returned := get(t, client, server.URL+"/oauth/steady/callback?state="+url.QueryEscape(fake.steadyState)+"&iss=https%3A%2F%2Fauth.example.test"+answer)
		returned.Body.Close()
		if returned.StatusCode != http.StatusSeeOther || returned.Header.Get("Location") != want || returned.Header.Get("Comail-Sign-In") != test.header {
			t.Fatal(test, returned.StatusCode, returned.Header.Get("Location"))
		}
	}
}
