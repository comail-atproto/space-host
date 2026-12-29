package calendaroauth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const testOwner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

type managerStub struct {
	starts        int
	startErr      error
	retirementErr error
	retirements   int
	store         *authvault.Store
	state         string
	did           string
	origin        string
	signIn        string // a sign-in address other than the PDS
	beforeReturn  func()
	metadata      oauth.ClientMetadata
}

func (m *managerStub) ClientMetadata() oauth.ClientMetadata {
	if m.metadata.ClientID != "" {
		return m.metadata
	}
	return oauth.ClientMetadata{ClientID: "https://spaces.example/client.json", Scope: "synthetic-exact-calendar"}
}

func (m *managerStub) StartDetailed(context.Context) (oauthclient.StartResult, error) {
	m.starts++
	if m.startErr != nil {
		return oauthclient.StartResult{}, m.startErr
	}
	m.state = "AAAAAAAAAAAAAAAAAAAAAA"
	origin := m.origin
	if origin == "" {
		origin = "https://owner.example"
	}
	if m.signIn != "" {
		origin = m.signIn
	}
	return oauthclient.StartResult{AuthorizationURL: origin + "/authorize?state=stub", State: m.state, Issuer: m.signIn}, nil
}
func (m *managerStub) Finish(ctx context.Context, _ url.Values) (*oauth.ClientSession, error) {
	did, origin := m.did, m.origin
	if did == "" {
		did = testOwner
	}
	if origin == "" {
		origin = "https://owner.example"
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(did), SessionID: m.state, HostURL: origin, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh"}
	if m.store != nil {
		if err := m.store.SaveSession(ctx, data); err != nil {
			return nil, err
		}
	}
	if m.beforeReturn != nil {
		m.beforeReturn()
	}
	return &oauth.ClientSession{Data: &data}, nil
}
func (m *managerStub) Resume(ctx context.Context, state string) (*oauth.ClientSession, error) {
	did := m.did
	if did == "" {
		did = testOwner
	}
	data, err := m.store.GetSession(ctx, syntax.DID(did), state)
	if err != nil {
		return nil, err
	}
	if m.beforeReturn != nil {
		m.beforeReturn()
	}
	return &oauth.ClientSession{Data: data}, nil
}

func (m *managerStub) RevokeAndDelete(ctx context.Context, id string) error {
	m.retirements++
	if m.retirementErr != nil {
		return m.retirementErr
	}
	did := m.did
	if did == "" {
		did = testOwner
	}
	return m.store.DeleteSession(ctx, syntax.DID(did), id)
}

func TestRejectedMemberRenewalRetiresTokensOrPreservesItsCleanupHandle(t *testing.T) {
	for _, mode := range []string{"confirmed", "unconfirmed", "committed"} {
		t.Run(mode, func(t *testing.T) {
			fail := mode == "unconfirmed"
			accepted := map[string]bool{}
			vault := testVault(t)
			memberManager := &managerStub{store: vault, did: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", origin: "https://member.example"}
			if fail {
				memberManager.retirementErr = errors.New("synthetic private revocation failure")
			}
			ownerManager := &managerStub{store: vault}
			browser, err := New(Config{
				BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
				OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: ownerManager},
				Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: ownerManager},
				Member:     Profile{ID: "member-profile", DID: memberManager.did, Origin: memberManager.origin, Manager: memberManager}, Consent: protectedConsent{states: accepted},
				InstallMember: func(context.Context, string) error { t.Fatal("renewal tried admission"); return nil },
				ReauthorizeMember: func(_ context.Context, _, state string) error {
					if mode == "committed" {
						accepted[state] = true
					}
					return ErrUnavailable
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			previous := "AQEBAQEBAQEBAQEBAQEBAQ"
			if err := calendarprofile.Promote(t.Context(), vault, "member-profile", previous); err != nil {
				t.Fatal(err)
			}
			ticket, err := browser.Issue(t.Context(), "member-calendar", "request-000000000003", strings.Repeat("A", 43), "policy-one", "reauthorize")
			if err != nil {
				t.Fatal(err)
			}
			start := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil)
			start.Host = "spaces.example"
			response := httptest.NewRecorder()
			browser.ServeHTTP(response, start)
			callback := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/callback/member-profile?state="+memberManager.state+"&iss=https%3A%2F%2Fmember.example&code=synthetic-code", nil)
			callback.Host = "spaces.example"
			for _, cookie := range response.Result().Cookies() {
				callback.AddCookie(cookie)
			}
			response = httptest.NewRecorder()
			browser.ServeHTTP(response, callback)
			attempts := 1
			if mode == "committed" {
				attempts = 0
			}
			if response.Code != http.StatusForbidden || memberManager.retirements != attempts {
				t.Fatalf("unexpected renewal cleanup: status=%d attempts=%d want=%d", response.Code, memberManager.retirements, attempts)
			}
			_, err = vault.GetSession(t.Context(), syntax.DID(memberManager.did), memberManager.state)
			if (fail || mode == "committed") && err != nil {
				t.Fatal("unconfirmed revocation lost encrypted grant")
			}
			if mode == "confirmed" && !errors.Is(err, authvault.ErrNotFound) {
				t.Fatal("retired grant was retained")
			}
			ref, err := calendarprofile.Read(t.Context(), vault, "member-profile")
			if err != nil || ref.Current != previous || len(ref.Retained) != 0 {
				t.Fatal("rejected renewal replaced the previous profile grant")
			}
			encoded, err := vault.GetRecord(t.Context(), "calendar-oauth-flow/"+hash(memberManager.state))
			var flow flowRecord
			if err != nil || decodeCanonical(encoded, &flow) != nil || flow.State != memberManager.state {
				t.Fatal("rejected renewal lost its durable cleanup handle")
			}
			if strings.Contains(response.Body.String(), "synthetic private") {
				t.Fatal("private revocation error reached browser")
			}
		})
	}
}

func TestAcceptedMemberReauthorizationUsesFixedProfileAndDoesNotRepeatAdmission(t *testing.T) {
	vault := testVault(t)
	memberDID := "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	memberManager := &managerStub{store: vault, did: memberDID, origin: "https://member.example"}
	ownerManager := &managerStub{store: vault}
	installed, promoted := 0, 0
	browser, err := New(Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://inbox.comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: ownerManager},
		Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: ownerManager},
		Member:     Profile{ID: "member-profile", DID: memberDID, Origin: "https://member.example", Manager: memberManager}, Consent: consentStub{},
		InstallMember: func(context.Context, string) error { installed++; return nil },
		ReauthorizeMember: func(_ context.Context, token, state string) error {
			if token != strings.Repeat("A", 43) || state != memberManager.state {
				t.Fatal("reauthorization callback changed its fixed invitation or OAuth state")
			}
			promoted++
			return calendarprofile.Promote(t.Context(), vault, "member-profile", state)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := browser.Issue(context.Background(), "member-calendar", "request-000000000003", strings.Repeat("A", 43), "policy-one", "reauthorize")
	if err != nil {
		t.Fatal(err)
	}
	start := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil)
	start.Host = "spaces.example"
	startResponse := httptest.NewRecorder()
	browser.ServeHTTP(startResponse, start)
	if startResponse.Code != http.StatusSeeOther || startResponse.Header().Get("Location") != "https://member.example/authorize?state=stub" {
		t.Fatalf("member reauthorization start status=%d location=%q", startResponse.Code, startResponse.Header().Get("Location"))
	}
	callback := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/callback/member-profile?state="+memberManager.state+"&iss=https%3A%2F%2Fmember.example&code=synthetic-code", nil)
	callback.Host = "spaces.example"
	for _, cookie := range startResponse.Result().Cookies() {
		if cookie.Name == cookieName("member-calendar", true) {
			callback.AddCookie(cookie)
		}
	}
	callbackResponse := httptest.NewRecorder()
	browser.ServeHTTP(callbackResponse, callback)
	if callbackResponse.Code != http.StatusSeeOther || callbackResponse.Header().Get("Location") != "https://inbox.comail.at/en/calendar" || promoted != 1 || installed != 0 {
		t.Fatalf("member reauthorization callback status=%d promoted=%d installed=%d", callbackResponse.Code, promoted, installed)
	}
	ref, err := calendarprofile.Read(context.Background(), vault, "member-profile")
	if err != nil || ref.Current != memberManager.state {
		t.Fatalf("member profile session reference not promoted: %+v err=%v", ref, err)
	}
}

type consentStub struct{}

func (consentStub) ProtectedSessionStates(context.Context) (map[string]bool, error) {
	return map[string]bool{}, nil
}

func (consentStub) StartForPolicy(context.Context, string, string, string) (oauthclient.StartResult, error) {
	return oauthclient.StartResult{}, ErrUnavailable
}
func (consentStub) Accept(context.Context, string, string, url.Values) (calendarinvite.Acceptance, error) {
	return calendarinvite.Acceptance{}, ErrUnavailable
}

func TestTicketRedemptionIsSingleUseAndRedirectsToPinnedPDS(t *testing.T) {
	vault := testVault(t)
	manager := &managerStub{store: vault}
	browser, err := New(Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		Member:     Profile{ID: "member-profile", DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Origin: "https://member.example", Manager: manager}, Consent: consentStub{}, InstallMember: func(context.Context, string) error { return nil }, ReauthorizeMember: func(context.Context, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := browser.Issue(context.Background(), "owner-data", "request-000000000001", "", "", "")
	if err != nil || len(ticket) != 43 {
		t.Fatalf("ticket=%q err=%v", ticket, err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil)
	request.Host = "spaces.example"
	response := httptest.NewRecorder()
	browser.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "https://owner.example/authorize?state=stub" || len(response.Result().Cookies()) != 1 || manager.starts != 1 {
		t.Fatalf("redemption status=%d location=%q cookies=%d starts=%d", response.Code, response.Header().Get("Location"), len(response.Result().Cookies()), manager.starts)
	}
	response = httptest.NewRecorder()
	browser.ServeHTTP(response, request)
	if response.Code != http.StatusGone || manager.starts != 1 {
		t.Fatalf("ticket replay status=%d starts=%d", response.Code, manager.starts)
	}
}

func TestOAuthCallbackRequiresProfileBoundFlowCookie(t *testing.T) {
	vault := testVault(t)
	manager := &managerStub{store: vault}
	browser, err := New(Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		Member:     Profile{ID: "member-profile", DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Origin: "https://member.example", Manager: manager}, Consent: consentStub{}, InstallMember: func(context.Context, string) error { return nil }, ReauthorizeMember: func(context.Context, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/owner/callback/owner-profile?state=AAAAAAAAAAAAAAAAAAAAAA&iss=https%3A%2F%2Fowner.example&code=synthetic", nil)
	request.Host = "spaces.example"
	response := httptest.NewRecorder()
	browser.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("callback without start/cookie returned %d", response.Code)
	}
}

func TestOwnerCallbackPromotesEncryptedProfileRefAndUsesFixedReturn(t *testing.T) {
	vault := testVault(t)
	manager := &managerStub{store: vault}
	browser, err := New(Config{
		BrokerOrigin: "https://spaces.example", ReturnURL: "https://comail.at/en/calendar", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:  Profile{ID: "owner-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		Membership: Profile{ID: "membership-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		Member:     Profile{ID: "member-profile", DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Origin: "https://member.example", Manager: manager}, Consent: consentStub{}, InstallMember: func(context.Context, string) error { return nil }, ReauthorizeMember: func(context.Context, string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := browser.Issue(context.Background(), "owner-data", "request-000000000002", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	start := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/tickets/"+ticket, nil)
	start.Host = "spaces.example"
	startResponse := httptest.NewRecorder()
	browser.ServeHTTP(startResponse, start)
	if startResponse.Code != http.StatusSeeOther {
		t.Fatalf("ticket redemption status=%d", startResponse.Code)
	}
	state := manager.state
	callback := httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/calendar/owner/callback/owner-profile?state="+state+"&iss=https%3A%2F%2Fowner.example&code=synthetic-code", nil)
	callback.Host = "spaces.example"
	callback.AddCookie(startResponse.Result().Cookies()[0])
	callbackResponse := httptest.NewRecorder()
	browser.ServeHTTP(callbackResponse, callback)
	if callbackResponse.Code != http.StatusSeeOther || callbackResponse.Header().Get("Location") != "https://comail.at/en/calendar" {
		t.Fatalf("callback status=%d location=%q", callbackResponse.Code, callbackResponse.Header().Get("Location"))
	}
	ref, err := calendarprofile.Read(context.Background(), vault, "owner-profile")
	if err != nil || ref.Current != state || len(ref.Retained) != 0 {
		t.Fatalf("promoted reference=%+v err=%v", ref, err)
	}
	flowBytes, err := vault.GetRecord(context.Background(), "calendar-oauth-flow/"+hash(state))
	var flow flowRecord
	if err != nil || decodeCanonical(flowBytes, &flow) != nil || flow.Status != "complete" {
		t.Fatalf("completed callback recovery record missing: status=%q err=%v", flow.Status, err)
	}
	retry := httptest.NewRecorder()
	browser.ServeHTTP(retry, callback)
	if retry.Code != http.StatusSeeOther || retry.Header().Get("Location") != "https://comail.at/en/calendar" {
		t.Fatalf("callback retry status=%d location=%q", retry.Code, retry.Header().Get("Location"))
	}
}

func TestOAuthReturnURLIsFixedToExistingCalendarRoute(t *testing.T) {
	for _, value := range []string{"https://comail.at/en/calendar", "https://comail.at/calendar", "https://inbox.comail.at/en/calendar", "https://inbox.comail.at/calendar"} {
		if !validReturnURLFor(value, "calendar") {
			t.Fatalf("configured calendar route rejected: %q", value)
		}
	}
	for _, value := range []string{
		"https://attacker.example/en/calendar", "https://comail.at/en/calendar?next=x", "https://comail.at/calendar/other", "https://comail.at/other", "http://comail.at/en/calendar",
		"http://inbox.comail.at/en/calendar", "https://inbox.comail.at:443/en/calendar", "https://inbox.comail.at.attacker.example/en/calendar", "https://inbox.comail.at@attacker.example/en/calendar",
		"https://user@inbox.comail.at/en/calendar", "https://inbox.comail.at/en/calendar?", "https://inbox.comail.at/en/calendar#other", "https://inbox.comail.at/en/%63alendar", "https://inbox.comail.at//calendar",
	} {
		if validReturnURLFor(value, "calendar") {
			t.Fatalf("unsafe return URL accepted: %q", value)
		}
	}
}

func testVault(t *testing.T) *authvault.Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "calendar.enc"), filepath.Join(dir, "calendar.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	return vault
}

// Bluesky's hosts, for example, sign members in at bsky.social and not at their PDS.
func TestAppPermissionAllowsTheSignInAddressThatThePDSNames(t *testing.T) {
	for _, kind := range []string{"calendar", "contacts", "files"} {
		for name, signIn := range map[string]string{"own address": "", "separate address": "https://sign-in.example"} {
			t.Run(kind+" "+name, func(t *testing.T) {
				vault := testVault(t)
				manager := &managerStub{store: vault, signIn: signIn}
				browser, err := New(Config{Kind: kind, BrokerOrigin: "https://spaces.example", ReturnURL: "https://inbox.comail.at/en/" + kind, OwnerDID: testOwner, Store: vault, Secure: true,
					OwnerData:    Profile{ID: "app-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
					PrepareOwner: func(context.Context, string) error { return nil }})
				if err != nil {
					t.Fatal(err)
				}
				ticket, err := browser.Issue(t.Context(), "owner-data", "request-app-00000001", "", "", "")
				if err != nil {
					t.Fatal(err)
				}
				response := httptest.NewRecorder()
				browser.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example"+browser.pathPrefix()+"/tickets/"+ticket, nil))
				want := cmp.Or(signIn, "https://owner.example") + "/authorize"
				if location := response.Header().Get("Location"); response.Code != http.StatusSeeOther || !strings.HasPrefix(location, want) {
					t.Fatal("permission did not start", response.Code, location)
				}
			})
		}
	}
}

func TestAppPermissionRefusesAnotherAddress(t *testing.T) {
	vault := testVault(t)
	// The sign-in page is not at the address that was checked.
	manager := &managerStub{store: vault, origin: "https://other.example"}
	browser, err := New(Config{Kind: "files", BrokerOrigin: "https://spaces.example", ReturnURL: "https://inbox.comail.at/en/files", OwnerDID: testOwner, Store: vault, Secure: true,
		OwnerData:    Profile{ID: "app-profile", DID: testOwner, Origin: "https://owner.example", Manager: manager},
		PrepareOwner: func(context.Context, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := browser.Issue(t.Context(), "owner-data", "request-app-00000001", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	browser.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example/oauth/files/tickets/"+ticket, nil))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Location") != "" {
		t.Fatal("sent the member to another address", response.Code)
	}
}
