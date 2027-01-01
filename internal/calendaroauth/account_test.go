package calendaroauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
)

func TestAccountCalendarOAuthNeedsNoInvitedMember(t *testing.T) {
	vault := testVault(t)
	manager := &managerStub{store: vault}
	browser, err := New(Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData: Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
	})
	if err != nil {
		t.Fatal("private calendar requires an invited member:", err)
	}
	ticket, err := browser.Issue(t.Context(), "owner-data", "request-private-0001", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	browser.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil))
	if rec.Code != http.StatusSeeOther || manager.starts != 1 {
		t.Fatal(rec.Code, manager.starts)
	}
	if _, err := browser.Issue(t.Context(), "member-calendar", "request-private-0002", "", "", ""); err == nil {
		t.Fatal("private calendar issued member authorization")
	}
}

func TestPublicCalendarConsentUsesASeparateEncryptedProfile(t *testing.T) {
	vault := testVault(t)
	private := &managerStub{store: vault}
	public := &managerStub{store: vault}
	prepared := 0
	browser, err := New(Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:   Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: private},
		OwnerPublic: Profile{ID: "public-profile", DID: testOwner, Origin: "https://owner.example", Manager: public},
		PrepareOwner: func(context.Context, string) error {
			prepared++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := calendarprofile.Promote(t.Context(), vault, "owner-profile", "AQEBAQEBAQEBAQEBAQEBAQ"); err != nil {
		t.Fatal(err)
	}
	ticket, err := browser.Issue(t.Context(), "owner-public", "request-public-0001", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	start := httptest.NewRecorder()
	browser.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil))
	if start.Code != http.StatusSeeOther || public.starts != 1 || private.starts != 0 {
		t.Fatalf("public flow reused private manager: status=%d public=%d private=%d", start.Code, public.starts, private.starts)
	}
	callback := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/owner/callback/public-profile?state="+public.state+"&iss=https%3A%2F%2Fowner.example&code=synthetic", nil)
	for _, cookie := range start.Result().Cookies() {
		callback.AddCookie(cookie)
	}
	result := httptest.NewRecorder()
	browser.ServeHTTP(result, callback)
	if result.Code != http.StatusSeeOther || prepared != 0 {
		t.Fatalf("public consent prepared private Space: status=%d prepared=%d", result.Code, prepared)
	}
	publicRef, err := calendarprofile.Read(t.Context(), vault, "public-profile")
	if err != nil || publicRef.Current != public.state {
		t.Fatal("public profile was not promoted separately", err)
	}
	privateRef, err := calendarprofile.Read(t.Context(), vault, "owner-profile")
	if err != nil || privateRef.Current != "AQEBAQEBAQEBAQEBAQEBAQ" {
		t.Fatal("public consent overwrote private profile", err)
	}
	if _, err := New(Config{BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData: Profile{ID: "shared-profile", DID: testOwner, Origin: "https://owner.example", Manager: private}, OwnerPublic: Profile{ID: "shared-profile", DID: testOwner, Origin: "https://owner.example", Manager: public}}); err == nil {
		t.Fatal("public consent accepted the private profile ID")
	}
}

func TestPublicOnlyCalendarBrowserRejectsPrivateConsent(t *testing.T) {
	vault := testVault(t)
	public := &managerStub{store: vault}
	browser, err := New(Config{BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerPublic: Profile{ID: "public-profile", DID: testOwner, Origin: "https://owner.example", Manager: public}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := browser.Issue(t.Context(), "owner-data", "request-private-0001", "", "", ""); err == nil {
		t.Fatal("public-only browser issued private calendar consent")
	}
	if _, err := browser.Issue(t.Context(), "owner-public", "request-public-0001", "", "", ""); err != nil {
		t.Fatal("public-only browser rejected its exact profile", err)
	}
	if _, err := vault.GetRecord(t.Context(), "calendar-profile/public-profile"); !errors.Is(err, authvault.ErrNotFound) {
		t.Fatal("issuing public consent promoted a session before callback", err)
	}
}

func TestAccountCalendarAllowsFixtureReturnOnlyWhenOptedIn(t *testing.T) {
	vault := testVault(t)
	manager := &managerStub{store: vault}
	prepare := func(context.Context, string) error { return nil }
	for _, kind := range []string{"calendar", "contacts"} {
		fixtureReturn := "https://webmail.fixture.example/en/" + kind
		if _, err := New(Config{
			Kind: kind, BrokerOrigin: "https://spaces.example", ReturnURL: fixtureReturn, OwnerDID: testOwner, Store: vault, Secure: true,
			OwnerData: Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager}, PrepareOwner: prepare,
		}); err == nil {
			t.Fatalf("%s accepted fixture return URL without AllowFixtureReturn", kind)
		}
		if _, err := New(Config{
			Kind: kind, BrokerOrigin: "https://spaces.example", ReturnURL: fixtureReturn, OwnerDID: testOwner, Store: vault, Secure: true, AllowFixtureReturn: true,
			OwnerData: Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager}, PrepareOwner: prepare,
		}); err != nil {
			t.Fatalf("%s rejected fixture return URL with AllowFixtureReturn: %v", kind, err)
		}
	}
	for _, unsafe := range []string{
		"https://localhost/en/calendar",
		"https://webmail.localhost/en/calendar",
		"https://127.0.0.1/en/calendar",
		"https://webmail.fixture.example:8443/en/calendar",
		"https://webmail.fixture.example/en/calendar?next=x",
	} {
		if _, err := New(Config{
			Kind: "calendar", BrokerOrigin: "https://spaces.example", ReturnURL: unsafe, OwnerDID: testOwner, Store: vault, Secure: true, AllowFixtureReturn: true,
			OwnerData: Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		}); err == nil {
			t.Fatalf("AllowFixtureReturn accepted unsafe URL %q", unsafe)
		}
	}
}
