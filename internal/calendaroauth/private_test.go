package calendaroauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendarprofile"
)

func TestPersonalConsentUsesSeparateRoutesCookiesAndDurableReferences(t *testing.T) {
	for _, kind := range []string{"contacts", "files"} {
		t.Run(kind, func(t *testing.T) {
			vault := testVault(t)
			manager := &managerStub{store: vault}
			prepared := 0
			config := Config{Kind: kind, BrokerOrigin: "https://spaces.example", ReturnURL: "https://inbox.comail.at/en/" + kind, OwnerDID: testOwner, Store: vault, Secure: true,
				OwnerData:    Profile{ID: "private-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
				PrepareOwner: func(context.Context, string) error { prepared++; return nil },
			}
			browser, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			ticket, err := browser.Issue(t.Context(), "owner-data", "request-private-0001", "", "", "")
			if err != nil {
				t.Fatal(err)
			}
			wrong := httptest.NewRecorder()
			browser.ServeHTTP(wrong, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil))
			if wrong.Code != http.StatusNotFound {
				t.Fatal("personal flow accepted calendar route", wrong.Code)
			}
			start := httptest.NewRecorder()
			browser.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/"+kind+"/tickets/"+ticket, nil))
			if start.Code != http.StatusSeeOther || manager.starts != 1 {
				t.Fatal("consent did not start", start.Code)
			}
			callback := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/"+kind+"/callback/private-profile?state="+manager.state+"&iss=https%3A%2F%2Fowner.example&code=synthetic", nil)
			missingCookie := httptest.NewRecorder()
			browser.ServeHTTP(missingCookie, callback)
			if missingCookie.Code != http.StatusForbidden || prepared != 0 {
				t.Fatal("callback accepted without nonce cookie", missingCookie.Code)
			}
			cookies := start.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name == cookieName("owner-data", true) {
				t.Fatal("personal consent reused calendar cookie")
			}
			callback.AddCookie(cookies[0])
			result := httptest.NewRecorder()
			browser.ServeHTTP(result, callback)
			if result.Code != http.StatusSeeOther || prepared != 1 || result.Header().Get("Location") != config.ReturnURL {
				t.Fatal("consent did not prepare and return", result.Code, prepared)
			}
			ref, err := calendarprofile.Read(t.Context(), vault, "private-profile")
			if err != nil || ref.Current != manager.state {
				t.Fatal("consent reference not durable", err)
			}
		})
	}
}
