package calendaroauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
)

func TestCallbackFinishingAfterExpiryCannotActivateGrant(t *testing.T) {
	for _, name := range []string{"owner-data", "owner-membership", "member-calendar"} {
		for _, protection := range []string{"unconfirmed", "confirmed", "missing", "current", "retained"} {
			t.Run(name+"/"+protection, func(t *testing.T) {
				vault := testVault(t)
				manager := &managerStub{store: vault, did: testOwner, origin: "https://owner.example"}
				member := name == "member-calendar"
				if member {
					manager.did, manager.origin = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "https://member.example"
				}
				browser, err := New(Config{
					BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
					OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
					Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
					Member:     Profile{ID: "member-profile", DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Origin: "https://member.example", Manager: manager}, Consent: consentStub{},
					InstallMember:     func(_ context.Context, _ string) error { t.Fatal("late callback installed member"); return nil },
					ReauthorizeMember: func(_ context.Context, _, _ string) error { t.Fatal("late callback promoted renewal"); return nil },
				})
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now().UTC()
				browser.now = func() time.Time { return now }
				invite, policy, mode := "", "", ""
				if member {
					invite, policy, mode = strings.Repeat("A", 43), "policy-one", "reauthorize"
				}
				ticket, err := browser.Issue(t.Context(), name, "request-expiry-000001", invite, policy, mode)
				if err != nil {
					t.Fatal(err)
				}
				start := httptest.NewRecorder()
				browser.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil))
				if start.Code != http.StatusSeeOther {
					t.Fatalf("start status=%d", start.Code)
				}
				profile, _ := browser.profile(name)
				previous := strings.Repeat("B", 21) + "A"
				if protection == "current" || protection == "retained" {
					if err := calendarprofile.Promote(t.Context(), vault, profile.ID, manager.state); err != nil {
						t.Fatal(err)
					}
					if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(manager.did), SessionID: manager.state, HostURL: manager.origin, AccessToken: "synthetic-active", RefreshToken: "synthetic-active-refresh"}); err != nil {
						t.Fatal(err)
					}
					if protection == "current" {
						previous = manager.state
					}
				}
				if protection != "missing" {
					if err := calendarprofile.Promote(t.Context(), vault, profile.ID, previous); err != nil {
						t.Fatal(err)
					}
				}
				before, err := calendarprofile.Read(t.Context(), vault, profile.ID)
				if protection != "missing" && err != nil {
					t.Fatal(err)
				}
				if protection == "unconfirmed" {
					manager.retirementErr = errors.New("synthetic private revocation failure")
				}
				manager.beforeReturn = func() { now = now.Add(callbackLifetime) }
				path := "/oauth/calendar/owner/callback/"
				if member {
					path = "/oauth/calendar/callback/"
				}
				callback := httptest.NewRequest(http.MethodGet, "https://spaces.example"+path+profile.ID+"?state="+manager.state+"&iss="+manager.origin+"&code=synthetic-code", nil)
				callback.AddCookie(start.Result().Cookies()[0])
				response := httptest.NewRecorder()
				browser.ServeHTTP(response, callback)
				if response.Code != http.StatusForbidden {
					t.Fatalf("late callback status=%d", response.Code)
				}
				after, err := calendarprofile.Read(t.Context(), vault, profile.ID)
				if protection == "missing" && !errors.Is(err, authvault.ErrNotFound) {
					t.Fatal("late callback created a profile reference")
				}
				if protection != "missing" && (err != nil || after.Current != before.Current || strings.Join(after.Retained, ",") != strings.Join(before.Retained, ",")) {
					t.Fatalf("late callback changed active references: before=%+v after=%+v err=%v", before, after, err)
				}
				attempts := 1
				if protection == "current" || protection == "retained" {
					attempts = 0
				}
				if manager.retirements != attempts {
					t.Fatalf("retirement attempts=%d want=%d", manager.retirements, attempts)
				}
				_, err = vault.GetSession(t.Context(), syntax.DID(manager.did), manager.state)
				retired := protection == "confirmed" || protection == "missing"
				if retired && !errors.Is(err, authvault.ErrNotFound) {
					t.Fatal("late grant survived confirmed revocation")
				}
				if !retired && err != nil {
					t.Fatal("active or unconfirmed grant lost its encrypted handle")
				}
				encoded, err := vault.GetRecord(t.Context(), "calendar-oauth-flow/"+hash(manager.state))
				var flow flowRecord
				if err != nil || decodeCanonical(encoded, &flow) != nil || flow.Status != "finishing" {
					t.Fatal("late callback lost its durable cleanup record")
				}
				if strings.Contains(response.Body.String(), "synthetic private") {
					t.Fatal("private revocation error reached browser")
				}
			})
		}
	}
}
