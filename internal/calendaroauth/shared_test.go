package calendaroauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const otherOwner = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"

// sharedManagerStub starts with the shared client unless own is set.
type sharedManagerStub struct {
	managerStub
	state    string
	own      bool
	finishes int
}

func (m *sharedManagerStub) StartDetailed(context.Context) (oauthclient.StartResult, error) {
	return oauthclient.StartResult{AuthorizationURL: m.origin + "/authorize", State: m.state, SharedApp: !m.own}, nil
}

func (m *sharedManagerStub) Finish(ctx context.Context, values url.Values) (*oauth.ClientSession, error) {
	m.finishes++
	id := values.Get("state")
	if !m.own {
		id = oauthclient.SharedAppSessionID(id)
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(m.did), SessionID: id, HostURL: m.origin, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh"}
	return &oauth.ClientSession{Data: &data}, m.store.SaveSession(ctx, data)
}

type sharedAccount struct {
	browser *Browser
	manager *sharedManagerStub
	profile string
	cookie  *http.Cookie
}

func newSharedAccount(t *testing.T, vault *authvault.Store, kind, did, letter string) *sharedAccount {
	t.Helper()
	a := &sharedAccount{profile: "profile-" + letter, manager: &sharedManagerStub{state: strings.Repeat(letter, 21) + "A"}}
	a.manager.store, a.manager.did, a.manager.origin = vault, did, "https://"+strings.ToLower(letter)+".example"
	returnKind := kind
	if _, found := filesReturns[kind]; found {
		returnKind = "files"
	}
	browser, err := New(Config{Kind: kind, BrokerOrigin: "https://spaces.example", ReturnURL: "https://inbox.comail.at/en/" + returnKind, OwnerDID: did, Store: vault, Secure: true,
		OwnerData: Profile{ID: a.profile, DID: did, Origin: a.manager.origin, Manager: a.manager}, PrepareOwner: func(context.Context, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	a.browser = browser
	return a
}

func (a *sharedAccount) start(t *testing.T) {
	t.Helper()
	ticket, err := a.browser.Issue(t.Context(), "owner-data", "request-shared-00001", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	a.browser.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example"+a.browser.pathPrefix()+"/tickets/"+ticket, nil))
	cookies := response.Result().Cookies()
	if response.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatal("start", response.Code)
	}
	a.cookie = cookies[0]
}

func (a *sharedAccount) callback(path, state, code string, cookies ...*http.Cookie) int {
	request := httptest.NewRequest(http.MethodGet, "https://spaces.example"+a.browser.ownerCallbackPrefix()+path+"?state="+state+"&iss=https%3A%2F%2Fpds.example&code="+code, nil)
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	a.browser.ServeHTTP(response, request)
	if strings.HasSuffix(response.Header().Get("Location"), "=failed") {
		return http.StatusForbidden
	}
	return response.Code
}

func TestSharedCallbackStaysWithTheAccountThatStartedIt(t *testing.T) {
	for _, kind := range []string{"calendar", "contacts", "files", KindDropbat, KindAtdrive} {
		t.Run(kind, func(t *testing.T) {
			vault := testVault(t)
			a, b := newSharedAccount(t, vault, kind, testOwner, "A"), newSharedAccount(t, vault, kind, otherOwner, "B")
			a.start(t)
			b.start(t)
			// One browser holds both flows.
			if a.cookie.Name == b.cookie.Name || !strings.HasPrefix(a.cookie.Name, "__Host-comail-"+kind+"-oauth-") {
				t.Fatal("the second account replaced the cookie of the first", a.cookie.Name)
			}
			for state, want := range map[string]string{a.manager.state: testOwner, b.manager.state: otherOwner} {
				if did, err := FlowOwner(t.Context(), vault, kind, state); err != nil || did != want {
					t.Fatal("flow went to another account", did, err)
				}
			}
			otherKind := "files"
			if kind == "files" {
				otherKind = "contacts"
			}
			if _, err := FlowOwner(t.Context(), vault, otherKind, a.manager.state); err == nil {
				t.Fatal("a flow opened in another app")
			}
			if _, err := FlowOwner(t.Context(), vault, kind, strings.Repeat("C", 21)+"A"); err == nil {
				t.Fatal("an unknown state got an account")
			}

			const shared = oauthclient.SharedCallbackID
			swapped := *b.cookie
			swapped.Name = a.cookie.Name
			for name, code := range map[string]int{
				"flow of A in the runtime of B": b.callback(shared, a.manager.state, "code", a.cookie, b.cookie),
				"flow of B in the runtime of A": a.callback(shared, b.manager.state, "code", a.cookie, b.cookie),
				"no cookie":                     a.callback(shared, a.manager.state, "code"),
				"cookie of B only":              a.callback(shared, a.manager.state, "code", b.cookie),
				"nonce of B":                    a.callback(shared, a.manager.state, "code", &swapped),
				"member callback address":       a.callback(a.profile, a.manager.state, "code", a.cookie),
			} {
				if code != http.StatusForbidden {
					t.Fatal(name, code)
				}
			}
			if a.manager.finishes != 0 || b.manager.finishes != 0 {
				t.Fatal("a refused callback reached the PDS")
			}

			if code := a.callback(shared, a.manager.state, "code", a.cookie, b.cookie); code != http.StatusSeeOther {
				t.Fatal("A", code)
			}
			refused := http.StatusConflict
			if _, found := filesReturns[kind]; found {
				refused = http.StatusForbidden
			}
			if code := a.callback(shared, a.manager.state, "another-code", a.cookie, b.cookie); code != refused || a.manager.finishes != 1 {
				t.Fatal("the state of A worked twice", code)
			}
			if code := b.callback(shared, b.manager.state, "code", a.cookie, b.cookie); code != http.StatusSeeOther {
				t.Fatal("B", code)
			}
			for _, account := range []*sharedAccount{a, b} {
				ref, err := calendarprofile.Read(t.Context(), vault, account.profile)
				if err != nil || ref.Current != oauthclient.SharedAppSessionID(account.manager.state) {
					t.Fatal("wrong session for", account.profile, err)
				}
			}
		})
	}
}

func TestSharedCallbackRefusesTheFlowOfAMembersOwnClient(t *testing.T) {
	vault := testVault(t)
	a := newSharedAccount(t, vault, "contacts", testOwner, "A")
	a.manager.own = true
	a.start(t)
	if _, err := FlowOwner(t.Context(), vault, "contacts", a.manager.state); err == nil {
		t.Fatal("a flow without an owner was routed")
	}
	if code := a.callback(oauthclient.SharedCallbackID, a.manager.state, "code", a.cookie); code != http.StatusForbidden || a.manager.finishes != 0 {
		t.Fatal("callback", code)
	}
	encoded, err := vault.GetRecord(t.Context(), "contacts-oauth-flow/"+hash(a.manager.state))
	if err != nil || strings.Contains(string(encoded), "ownerDid") || strings.Contains(string(encoded), "profileId") {
		t.Fatal("an older release cannot read this flow", err)
	}
	if code := a.callback(a.profile, a.manager.state, "code", a.cookie); code != http.StatusSeeOther {
		t.Fatal("own callback", code)
	}
}

func TestSharedFlowOfAReplacedProfileIsRefused(t *testing.T) {
	vault := testVault(t)
	a := newSharedAccount(t, vault, "contacts", testOwner, "A")
	a.start(t)
	a.browser.config.OwnerData.ID = "profile-after-move"
	if code := a.callback(oauthclient.SharedCallbackID, a.manager.state, "code", a.cookie); code != http.StatusForbidden || a.manager.finishes != 0 {
		t.Fatal("callback", code)
	}
}

func TestExpiredSharedFlowsAreRetiredWithTheirOwnSession(t *testing.T) {
	vault := testVault(t)
	a := newSharedAccount(t, vault, "files", testOwner, "A")
	a.start(t)
	id := oauthclient.SharedAppSessionID(a.manager.state)
	if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: testOwner, SessionID: id, HostURL: a.manager.origin, AccessToken: "synthetic-access"}); err != nil {
		t.Fatal(err)
	}
	// An older release looks only here, and cannot read a shared flow.
	if records, err := vault.ListRecords(t.Context(), a.browser.cleanupPrefix(a.browser.config.OwnerData, false)); err != nil || len(records) != 0 {
		t.Fatal("shared flow is in the list of the older release", err)
	}
	if err := a.browser.RetireExpiredFlows(t.Context()); err != nil || a.manager.retirements != 0 {
		t.Fatal("an open flow was retired", err)
	}
	a.browser.now = func() time.Time { return time.Now().Add(callbackLifetime) }
	if err := a.browser.RetireExpiredFlows(t.Context()); err != nil || a.manager.retirements != 1 {
		t.Fatal("retire", err, a.manager.retirements)
	}
	if _, err := vault.GetSession(t.Context(), testOwner, id); !errors.Is(err, authvault.ErrNotFound) {
		t.Fatal("the late session stayed", err)
	}
	if code := a.callback(oauthclient.SharedCallbackID, a.manager.state, "code", a.cookie); code != http.StatusForbidden {
		t.Fatal("expired flow", code)
	}
}

func TestSharedFlowRecordNamesItsMemberCompletely(t *testing.T) {
	record := flowRecord{Version: 1, Profile: "owner-data", State: strings.Repeat("A", 22), NonceHash: hash("nonce"), Status: "started", OwnerDID: testOwner, ProfileID: "profile", Expires: time.Now().UTC()}
	encoded, _ := json.Marshal(record)
	var decoded flowRecord
	if decodeCanonical(encoded, &decoded) != nil || !validFlowRecord(decoded) {
		t.Fatal("complete record")
	}
	for name, change := range map[string]func(*flowRecord){
		"no owner":       func(r *flowRecord) { r.OwnerDID = "" },
		"no profile":     func(r *flowRecord) { r.ProfileID = "" },
		"invited member": func(r *flowRecord) { r.Profile = "owner-personal" },
	} {
		changed := record
		change(&changed)
		if validFlowRecord(changed) {
			t.Fatal(name)
		}
	}
}
