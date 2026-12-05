package calendaroauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

func personalBrowserConfig(t *testing.T) Config {
	t.Helper()
	vault := testVault(t)
	owner := &managerStub{store: vault, did: testOwner, origin: "https://owner.example"}
	member := &managerStub{store: vault, did: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", origin: "https://member.example"}
	return Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:      Profile{ID: "owner-profile", DID: testOwner, Origin: owner.origin, Manager: &managerStub{store: vault}},
		Membership:     Profile{ID: "membership-profile", DID: testOwner, Origin: owner.origin, Manager: &managerStub{store: vault}},
		Member:         Profile{ID: "member-profile", DID: member.did, Origin: member.origin, Manager: &managerStub{store: vault, did: member.did, origin: member.origin}},
		OwnerPersonal:  Profile{ID: "owner-personal-profile", DID: testOwner, Origin: owner.origin, Manager: owner},
		MemberPersonal: Profile{ID: "member-personal-profile", DID: member.did, Origin: member.origin, Manager: member},
		Consent:        protectedConsent{states: map[string]bool{}}, InstallMember: func(context.Context, string) error { t.Fatal("private consent repeated shared admission"); return nil },
		ReauthorizeMember: func(context.Context, string, string) error {
			t.Fatal("private consent replaced shared consent")
			return nil
		},
		ValidatePersonal:     func(context.Context, string, string) error { return nil },
		CheckPersonalSession: func(context.Context, string, string) error { return nil },
	}
}

func TestPersonalBrowserPromotesOnlySeparateEncryptedActorProfiles(t *testing.T) {
	for _, name := range []string{"owner-personal", "member-personal"} {
		for _, mode := range []string{"accepted", "unsafe-acl", "revocation-failed", "expired-during-exchange"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				config := personalBrowserConfig(t)
				checks := 0
				config.ValidatePersonal = func(_ context.Context, profile, state string) error {
					checks++
					if profile != name || state != "AAAAAAAAAAAAAAAAAAAAAA" {
						t.Fatal("private validation escaped its fixed actor profile")
					}
					if mode == "unsafe-acl" || mode == "revocation-failed" {
						return errors.New("synthetic private provider detail")
					}
					return nil
				}
				browser, err := New(config)
				if err != nil {
					t.Fatal(err)
				}
				profile, _ := browser.profile(name)
				manager := profile.Manager.(*managerStub)
				if mode == "revocation-failed" {
					manager.retirementErr = errors.New("synthetic private revocation detail")
				}
				if mode == "expired-during-exchange" {
					manager.beforeReturn = func() { browser.now = func() time.Time { return time.Now().Add(time.Hour) } }
				}
				vault := config.Store.(*authvault.Store)
				previous := "AQEBAQEBAQEBAQEBAQEBAQ"
				for _, id := range []string{config.OwnerData.ID, config.Membership.ID, config.Member.ID, profile.ID} {
					if err := calendarprofile.Promote(t.Context(), vault, id, previous); err != nil {
						t.Fatal(err)
					}
				}
				ticket, err := browser.Issue(t.Context(), name, "request-private-000001", "", "", "")
				if err != nil {
					t.Fatal(err)
				}
				start := httptest.NewRecorder()
				browser.ServeHTTP(start, httptest.NewRequest("GET", "https://spaces.example/oauth/calendar/tickets/"+ticket, nil))
				if start.Code != http.StatusSeeOther || manager.starts != 1 {
					t.Fatal("private flow did not use its own manager", start.Code)
				}
				prefix := "/oauth/calendar/owner/callback/"
				if name == "member-personal" {
					prefix = "/oauth/calendar/callback/"
				}
				callback := httptest.NewRequest("GET", "https://spaces.example"+prefix+profile.ID+"?state="+manager.state+"&iss="+profile.Origin+"&code=synthetic-code", nil)
				for _, cookie := range start.Result().Cookies() {
					if cookie.Name != cookieName(name, true) || !cookie.Secure || !cookie.HttpOnly {
						t.Fatal("private flow reused a shared cookie")
					}
					callback.AddCookie(cookie)
				}
				result := httptest.NewRecorder()
				browser.ServeHTTP(result, callback)
				ref, err := calendarprofile.Read(t.Context(), vault, profile.ID)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "accepted" {
					if result.Code != http.StatusSeeOther || checks != 1 || ref.Current != manager.state || len(ref.Retained) != 1 || ref.Retained[0] != previous {
						t.Fatal("private profile promotion lost separate encrypted history", result.Code, checks, ref)
					}
				} else {
					if result.Code != http.StatusForbidden || ref.Current != previous || manager.retirements != 1 || strings.Contains(result.Body.String(), "synthetic private") {
						t.Fatal("rejected private authorization promoted or leaked details", result.Code, ref)
					}
					_, err := vault.GetSession(t.Context(), syntax.DID(profile.DID), manager.state)
					if mode == "revocation-failed" && err != nil || mode != "revocation-failed" && !errors.Is(err, authvault.ErrNotFound) {
						t.Fatal("private cleanup lost an unconfirmed grant or retained a retired grant", err)
					}
				}
				for _, id := range []string{config.OwnerData.ID, config.Membership.ID, config.Member.ID} {
					ref, err := calendarprofile.Read(t.Context(), vault, id)
					if err != nil || ref.Current != previous || len(ref.Retained) != 0 {
						t.Fatal("private callback changed a shared profile", err)
					}
				}
			})
		}
	}
}

func TestBrowserAcceptsSeparateSourcePreferenceOAuthProfiles(t *testing.T) {
	config := personalBrowserConfig(t)
	config.OwnerSource = Profile{ID: "owner-source-profile", DID: testOwner, Origin: "https://owner.example", Manager: &managerStub{}}
	config.MemberSource = Profile{ID: "member-source-profile", DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Origin: "https://member.example", Manager: &managerStub{}}
	config.ValidateSource = func(context.Context, string, string) error { return nil }
	config.CheckSourceSession = func(context.Context, string, string) error { return nil }
	browser, err := New(config)
	if err != nil {
		t.Fatal("distinct source profiles rejected", err)
	}
	for _, name := range []string{"owner-source", "member-source"} {
		profile, manager := browser.profile(name)
		if profile.name != name || manager == nil {
			t.Fatal("source OAuth profile is not routable", name)
		}
		ticket, err := browser.Issue(context.Background(), name, "source-profile-request-1", "", "", "")
		if err != nil || !ValidTicket(ticket) {
			t.Fatal("source OAuth ticket could not be issued", name, err)
		}
	}
}

func TestPersonalBrowserRejectsSwappedProfilesAndUnconfiguredTickets(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.OwnerPersonal.ID = c.OwnerData.ID },
		func(c *Config) { c.MemberPersonal.ID = c.OwnerPersonal.ID },
		func(c *Config) { c.OwnerPersonal.DID = c.Member.DID },
		func(c *Config) { c.MemberPersonal.DID = c.OwnerDID },
		func(c *Config) { c.OwnerPersonal.Origin = c.Member.Origin },
		func(c *Config) { c.MemberPersonal.Manager = nil },
		func(c *Config) { c.OwnerPersonal.FallbackSessionIDFile = "/synthetic/shared-reference" },
		func(c *Config) { c.ValidatePersonal = nil },
		func(c *Config) { c.CheckPersonalSession = nil },
	} {
		config := personalBrowserConfig(t)
		mutate(&config)
		if _, err := New(config); err == nil {
			t.Fatal("unsafe personal profile configuration accepted")
		}
	}
	config := personalBrowserConfig(t)
	config.OwnerPersonal, config.MemberPersonal, config.ValidatePersonal, config.CheckPersonalSession = Profile{}, Profile{}, nil, nil
	shared, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"owner-personal", "member-personal"} {
		if _, err := shared.Issue(t.Context(), name, "request-private-000001", "", "", ""); err == nil {
			t.Fatal("unconfigured private profile issued authorization")
		}
	}
}

func TestPersonalResumeRejectsSwappedEncryptedSessionBeforeManagerCleanup(t *testing.T) {
	config := personalBrowserConfig(t)
	config.CheckPersonalSession = func(context.Context, string, string) error { return ErrUnavailable }
	browser, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	profile, manager := browser.profile("owner-personal")
	stub := manager.(*managerStub)
	stub.state = "AAAAAAAAAAAAAAAAAAAAAA"
	session, err := stub.Finish(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	oauthclient.ClearSessionSecrets(session)
	resumed := false
	stub.beforeReturn = func() { resumed = true }
	if _, err := browser.resumeOrFinish(t.Context(), profile.Profile, manager, stub.state, nil); err == nil || resumed || stub.retirements != 0 {
		t.Fatal("swapped personal session reached manager or cleanup", err)
	}
	if _, err := config.Store.GetSession(t.Context(), syntax.DID(profile.DID), stub.state); err != nil {
		t.Fatal("swapped shared session was deleted", err)
	}
}

func TestPersonalCleanupPreservesSharedProfileReferencesAndAcceptedConsent(t *testing.T) {
	for _, mode := range []string{"current", "retained", "accepted"} {
		for _, name := range []string{"owner-personal", "member-personal"} {
			if mode == "accepted" && name == "owner-personal" {
				continue
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				config := personalBrowserConfig(t)
				browser, err := New(config)
				if err != nil {
					t.Fatal(err)
				}
				profile, manager := browser.profile(name)
				state := "AAAAAAAAAAAAAAAAAAAAAA"
				sharedID := config.OwnerData.ID
				if name == "member-personal" {
					sharedID = config.Member.ID
				}
				if mode == "accepted" {
					config.Consent.(protectedConsent).states[state] = true
				} else {
					if err := calendarprofile.Promote(t.Context(), config.Store, sharedID, state); err != nil {
						t.Fatal(err)
					}
					if mode == "retained" {
						if err := calendarprofile.Promote(t.Context(), config.Store, sharedID, "AQEBAQEBAQEBAQEBAQEBAQ"); err != nil {
							t.Fatal(err)
						}
					}
				}
				if err := browser.retireUnpromoted(t.Context(), profile.Profile, manager, state); err != nil || manager.(*managerStub).retirements != 0 {
					t.Fatal("personal cleanup revoked a protected shared grant", err)
				}
			})
		}
	}
}

func TestExpiredPersonalFlowsUseExistingRequestDrivenRetirement(t *testing.T) {
	config := personalBrowserConfig(t)
	browser, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"owner-personal", "member-personal"} {
		profile, manager := browser.profile(name)
		stub := manager.(*managerStub)
		stub.state = "AAAAAAAAAAAAAAAAAAAAAA"
		if name == "member-personal" {
			stub.state = "AQEBAQEBAQEBAQEBAQEBAQ"
		}
		session, err := stub.Finish(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		oauthclient.ClearSessionSecrets(session)
		flow := flowRecord{Version: 1, Profile: name, State: stub.state, NonceHash: hash("synthetic-nonce"), Status: "started", Expires: time.Now().Add(-time.Minute)}
		encoded, _ := json.Marshal(flow)
		flowName := "calendar-oauth-flow/" + hash(stub.state)
		if err := config.Store.CreateRecord(t.Context(), flowName, encoded, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if err := config.Store.CreateRecord(t.Context(), cleanupPrefix(profile.Profile)+hash(stub.state), []byte(stub.state), time.Time{}); err != nil {
			t.Fatal(err)
		}
		if err := browser.RetireExpiredFlows(t.Context()); err != nil || stub.retirements != 1 {
			t.Fatal("expired personal flow was not retired through existing request cleanup", err)
		}
		if _, err := config.Store.GetSession(t.Context(), syntax.DID(profile.DID), stub.state); !errors.Is(err, authvault.ErrNotFound) {
			t.Fatal("expired personal grant remained after confirmed retirement", err)
		}
	}
}
