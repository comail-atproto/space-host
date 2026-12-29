package calendaroauth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

func TestDropbatConsentReturnsToFiles(t *testing.T) {
	const files = "https://inbox.comail.at/en/files"
	const folder = files + "?shared=dropbat%3Aroot"
	for name, test := range map[string]struct {
		prepare error
		query   string
		signIn  string
		want    string
	}{
		"connected":            {query: "&code=synthetic", want: folder},
		"separate sign-in":     {query: "&code=synthetic", signIn: "https://sign-in.example", want: folder},
		"files cannot be read": {query: "&code=synthetic", prepare: errors.New("no access"), want: files + "?dropbat=failed"},
	} {
		t.Run(name, func(t *testing.T) {
			vault := testVault(t)
			manager := &managerStub{store: vault, signIn: test.signIn}
			config := Config{Kind: KindDropbat, BrokerOrigin: "https://spaces.example", ReturnURL: files, OwnerDID: testOwner, Store: vault, Secure: true,
				OwnerData:    Profile{ID: "dropbat-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
				PrepareOwner: func(context.Context, string) error { return test.prepare },
			}
			browser, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			ticket, err := browser.Issue(t.Context(), "owner-data", "request-dropbat-0001", "", "", "")
			if err != nil {
				t.Fatal(err)
			}
			if owner, err := TicketOwner(t.Context(), vault, KindDropbat, ticket, time.Now()); err != nil || owner != testOwner {
				t.Fatal("ticket owner", owner, err)
			}
			if _, err := TicketOwner(t.Context(), vault, "files", ticket, time.Now()); err == nil {
				t.Fatal("a dropb.at ticket worked for Files")
			}
			start := httptest.NewRecorder()
			browser.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/dropbat/tickets/"+ticket, nil))
			if start.Code != http.StatusSeeOther {
				t.Fatal("consent did not start", start.Code)
			}
			issuer := "https%3A%2F%2Fowner.example"
			if test.signIn != "" {
				issuer = "https%3A%2F%2Fsign-in.example"
			}
			callback := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/dropbat/callback/dropbat-profile?state="+manager.state+"&iss="+issuer+test.query, nil)
			callback.AddCookie(start.Result().Cookies()[0])
			result := httptest.NewRecorder()
			browser.ServeHTTP(result, callback)
			if result.Code != http.StatusSeeOther || result.Header().Get("Location") != test.want {
				t.Fatal("wrong return", result.Code, result.Header().Get("Location"))
			}
			ref, err := calendarprofile.Read(t.Context(), vault, "dropbat-profile")
			if saved := err == nil && ref.Current == manager.state; saved != (test.want == folder) {
				t.Fatal("wrong saved state", saved, err)
			}
			// A member who refuses comes back without a usable code or cookie.
			refused := httptest.NewRecorder()
			browser.ServeHTTP(refused, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/dropbat/callback/dropbat-profile?error=access_denied&state="+manager.state+"&iss="+issuer, nil))
			if refused.Code != http.StatusSeeOther || refused.Header().Get("Location") != files+"?dropbat=failed" || refused.Body.Len() != 0 {
				t.Fatal("a refused permission did not go back to Files", refused.Code)
			}
		})
	}
	config := Config{Kind: KindDropbat, BrokerOrigin: "https://spaces.example", ReturnURL: "https://inbox.comail.at/en/dropbat", OwnerDID: testOwner, Store: testVault(t), Secure: true,
		OwnerData:    Profile{ID: "dropbat-profile", DID: testOwner, Origin: "https://owner.example", Manager: &managerStub{}},
		PrepareOwner: func(context.Context, string) error { return nil }}
	if _, err := New(config); err == nil {
		t.Fatal("accepted a page that does not exist")
	}
}

type changeManagerStub struct {
	*managerStub
	changes int
}

func (m *changeManagerStub) StartWithDropbatChanges(ctx context.Context) (oauthclient.StartResult, error) {
	m.changes++
	return m.StartDetailed(ctx)
}

func TestDropbatTicketNamesThePermission(t *testing.T) {
	vault := testVault(t)
	manager := &changeManagerStub{managerStub: &managerStub{store: vault}}
	config := Config{Kind: KindDropbat, BrokerOrigin: "https://spaces.example", ReturnURL: "https://inbox.comail.at/en/files", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData: Profile{ID: "dropbat-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager}, PrepareOwner: func(context.Context, string) error { return nil }}
	for index, test := range []struct {
		mode    string
		manager Manager
		target  string
		changes int
	}{{"", manager, "https://owner.example/authorize", 0}, {ModeChanges, manager, "https://owner.example/authorize", 1}, {ModeChanges, manager.managerStub, config.ReturnURL + "?dropbat=failed", 1}} {
		config.OwnerData.Manager, config.Store = test.manager, testVault(t)
		browser, err := New(config)
		if err != nil {
			t.Fatal(err)
		}
		ticket, err := browser.Issue(t.Context(), "owner-data", "request-dropbat-0001", "", "", test.mode)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		browser.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/dropbat/tickets/"+ticket, nil))
		if location := response.Header().Get("Location"); response.Code != http.StatusSeeOther || !strings.HasPrefix(location, test.target) || manager.changes != test.changes {
			t.Fatal(index, response.Code, location, manager.changes)
		}
		if _, err := browser.Issue(t.Context(), "owner-data", "request-dropbat-0001", "", "", "other"); err == nil {
			t.Fatal("accepted an unknown mode")
		}
	}
}

func TestDropbatSignInThatCannotStartReturnsToFiles(t *testing.T) {
	const files = "https://inbox.comail.at/en/files"
	var output strings.Builder
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	vault := testVault(t)
	secret := strings.Repeat("s", 43)
	manager := &managerStub{store: vault, startErr: errors.New("PAR request failed (HTTP 400): invalid_scope " + testOwner + " https://owner.example/x " + secret)}
	browser, err := New(Config{Kind: KindDropbat, BrokerOrigin: "https://spaces.example", ReturnURL: files, OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:    Profile{ID: "dropbat-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		PrepareOwner: func(context.Context, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := browser.Issue(t.Context(), "owner-data", "request-dropbat-0001", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	// The second time, the ticket is used up.
	for range 2 {
		response := httptest.NewRecorder()
		browser.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/dropbat/tickets/"+ticket, nil))
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != files+"?dropbat=failed" {
			t.Fatal("wrong return", response.Code, response.Header().Get("Location"))
		}
	}
	logged := output.String()
	if !strings.Contains(logged, "step=start") || !strings.Contains(logged, "PAR request failed (HTTP 400): invalid_scope") {
		t.Fatal("no reason in the log", logged)
	}
	for _, private := range []string{ticket, secret, testOwner, "owner.example"} {
		if strings.Contains(logged, private) {
			t.Fatal("private data in the log", logged)
		}
	}
}
