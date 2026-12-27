package onboardingbroker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/oauthclient"
)

type fileUploadDriver struct {
	*fakeOAuthDriver
	granted bool
	asked   []bool
}

func (d *fileUploadDriver) StartLogin(ctx context.Context, account Account) (oauthclient.StartResult, error) {
	d.asked = append(d.asked, false)
	return d.fakeOAuthDriver.StartLogin(ctx, account)
}

func (d *fileUploadDriver) StartLoginWithFileUploads(ctx context.Context, account Account) (oauthclient.StartResult, error) {
	d.asked = append(d.asked, true)
	return d.fakeOAuthDriver.StartLogin(ctx, account)
}

func (d *fileUploadDriver) FileUploadsGranted(context.Context, Account, string) bool {
	return d.granted
}

func TestLoginAsksForFileUploadsOnlyWhenRequestedOrAlreadyGranted(t *testing.T) {
	account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "member.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
	server, fake, _ := newTestBrokerForAccountsAndTargetResolver(t, []Account{account}, nil)
	driver := &fileUploadDriver{fakeOAuthDriver: fake}
	handler := server.Config.Handler.(*Handler)
	handler.driver = driver
	client := noRedirectClient(server.Client())
	login := func(n byte, uploads bool) bool {
		t.Helper()
		body := map[string]any{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginChallenge": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32))}
		if uploads {
			body["fileUploads"] = true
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
	if login(1, false) || !login(2, true) {
		t.Fatal("login ignored the file upload choice")
	}
	ready, _ := json.Marshal(readyRecord{Version: 1, AccountFingerprint: accountFingerprint(account), SessionID: "ready-session"})
	if err := handler.store.SetRecord(t.Context(), readyRecordName(accountRecordSubject(account)), ready, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if login(3, false) {
		t.Fatal("a sign-in without the permission was asked for it")
	}
	driver.granted = true
	if !login(4, false) {
		t.Fatal("a new sign-in dropped the permission the member gave")
	}
	for _, body := range []map[string]any{
		{"version": 1, "did": account.DID, "fileUploads": true},
		{"version": 2, "did": account.DID, "pdsOrigin": account.PDSOrigin, "loginNonce": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32)), "fileUploads": true},
	} {
		response := postLogin(t, client, server.URL, body)
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatal("accepted file uploads outside a login start", response.StatusCode)
		}
	}
}
