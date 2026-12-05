package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestCalendarMembershipScopesRemainSeparateAndExact(t *testing.T) {
	scopes, err := CalendarMembershipScopes(calendarAuthorityDID, "shared")
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 || !strings.Contains(scopes[1], "&action=read_self&manage=update") || ValidateCalendarMembershipGrant(scopes, calendarAuthorityDID, "shared") != nil {
		t.Fatal("unexpected owner membership grant")
	}
	if ValidateCalendarGrant(scopes, calendarAuthorityDID, "shared", true) == nil || ValidateSteadyGrant(scopes, calendarAuthorityDID, "shared") == nil {
		t.Fatal("membership grant authorizes normal calendar or mail")
	}
	for _, suffix := range []string{"&action=read", "&action=create", "&manage=create", "&manage=delete", "&manage=update", "&collection=email.atmos.message"} {
		widened := append([]string(nil), scopes...)
		widened[1] += suffix
		if ValidateCalendarMembershipGrant(widened, calendarAuthorityDID, "shared") == nil {
			t.Fatal("widened membership grant accepted")
		}
	}
	for _, target := range []struct{ did, key string }{{testMemberDID, "shared"}, {calendarAuthorityDID, "other"}} {
		if ValidateCalendarMembershipGrant(scopes, target.did, target.key) == nil {
			t.Fatal("substituted target accepted")
		}
	}
	data, _ := CalendarScopes(calendarAuthorityDID, "shared", true)
	if ValidateCalendarMembershipGrant(data, calendarAuthorityDID, "shared") == nil {
		t.Fatal("data grant elevated to membership")
	}
	if _, err := CalendarMembershipScopes(calendarAuthorityDID, "*"); err == nil {
		t.Fatal("wildcard accepted")
	}
}
func TestCalendarMembershipSessionPersistsRefreshesAndRejectsOtherOperations(t *testing.T) {
	scopes, err := CalendarMembershipScopes(calendarAuthorityDID, "shared")
	if err != nil {
		t.Fatal(err)
	}
	calls, resources, revocations := 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("DPoP") == "" {
			t.Error("missing DPoP")
		}
		w.Header().Set("DPoP-Nonce", "synthetic-membership-nonce")
		switch r.URL.Path {
		case "/oauth/token":
			calls++
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				return
			}
			if calls == 2 && (r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "synthetic-management-refresh") {
				t.Error("refresh lost original session")
			}
			json.NewEncoder(w).Encode(map[string]string{"sub": calendarAuthorityDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-management-access", "refresh_token": "synthetic-management-refresh"})
		case "/xrpc/com.atproto.memberspace.listMembers":
			resources++
			if resources == 1 {
				w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"members":[]}`))
		case "/oauth/revoke":
			revocations++
		default:
			t.Error("membership OAuth reached unsupported endpoint")
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	store, vault, key := calendarSessionVault(t)
	cfg := calendarSessionConfig(calendarAuthorityDID, server.URL)
	manager, err := NewCalendarMembership(cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	saveCalendarAuthRequest(t, store, calendarAuthorityDID, server.URL)
	session, err := manager.Finish(t.Context(), calendarCallback(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	id := session.Data.SessionID
	ClearSessionSecrets(session)
	if _, err := manager.Finish(t.Context(), calendarCallback(server.URL)); !errors.Is(err, ErrInvalidCallback) || calls != 1 {
		t.Fatal("callback replay exchanged code")
	}
	store.Close()
	reopened, err := authvault.Open(vault, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	manager, err = NewCalendarMembership(cfg, reopened)
	if err != nil {
		t.Fatal(err)
	}
	doer, err := manager.AcquireDoer(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	space := "at:space/" + calendarAuthorityDID + "/email.atmos.calendarPrototype/shared"
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.memberspace.listMembers?"+(url.Values{"space": {space}, "limit": {"100"}}).Encode(), nil)
	response, err := doer.Do(t.Context(), req, "com.atproto.memberspace.listMembers")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if calls != 2 || resources != 2 {
		t.Fatal("membership session did not refresh exactly once")
	}
	for _, endpoint := range []string{"com.atproto.space.updateSpace", "com.atproto.space.applyWrites", "com.atproto.repo.applyWrites", "com.atproto.space.createSpace", "com.atproto.space.deleteSpace"} {
		request, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/"+endpoint, strings.NewReader(`{"space":"`+space+`"}`))
		if _, err := doer.Do(t.Context(), request, endpoint); !errors.Is(err, repository.ErrTarget) {
			t.Fatal("unsupported operation not rejected locally")
		}
	}
	foreign := req.Clone(context.Background())
	foreign.URL, _ = url.Parse(server.URL + "/xrpc/com.atproto.memberspace.listMembers?space=" + url.QueryEscape(strings.Replace(space, "shared", "other", 1)))
	if _, err := doer.Do(t.Context(), foreign, "com.atproto.memberspace.listMembers"); !errors.Is(err, repository.ErrTarget) {
		t.Fatal("foreign Space reached provider")
	}
	if _, err := doer.MintDelegation(t.Context()); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatal("membership grant minted data delegation")
	}
	doer.Close()
	regular, err := NewCalendar(cfg, reopened)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := regular.Resume(t.Context(), id); err == nil {
		t.Fatal("management session resumed as regular calendar")
	}
	// Recreate the exact persisted session for explicit retirement after the
	// incompatible regular profile rejected and retired its copy.
	saveCalendarAuthRequest(t, reopened, calendarAuthorityDID, server.URL)
	session, err = manager.Finish(t.Context(), calendarCallback(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	ClearSessionSecrets(session)
	before := revocations
	if err := manager.RevokeAndDelete(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.GetSession(t.Context(), syntax.DID(calendarAuthorityDID), id); !errors.Is(err, authvault.ErrNotFound) || revocations != before+2 {
		t.Fatal("management session not fully retired")
	}
	cfg.DID = testMemberDID
	if _, err := NewCalendarMembership(cfg, reopened); err == nil {
		t.Fatal("non-owner constructed membership profile")
	}
}

func TestCalendarMembershipRequestLimits(t *testing.T) {
	space := "at:space/" + calendarAuthorityDID + "/email.atmos.calendarPrototype/shared"
	good := `{"space":"` + space + `","members":[{"did":"` + testMemberDID + `","read":true,"write":true}]}`
	for _, test := range []struct {
		endpoint, method, body string
		allowed                bool
	}{
		{"putMembers", "POST", good, true},
		{"removeMembers", "POST", `{"space":"` + space + `","dids":["` + testMemberDID + `"]}`, true},
		{"putMembers", "GET", good, false},
		{"putMembers", "POST", strings.Replace(good, `"read":true`, `"read":null`, 1), false},
		{"putMembers", "POST", strings.Replace(good, `"read":true`, `"read":true,"read":false`, 1), false},
		{"putMembers", "POST", strings.Replace(good, `"read":true`, `"Read":true`, 1), false},
		{"putMembers", "POST", strings.Replace(good, "shared", "other", 1), false},
		{"putMembers", "POST", strings.Replace(good, testMemberDID, calendarAuthorityDID, 1), false},
		{"removeMembers", "POST", good, false},
		{"putMembers", "POST", good + `{}`, false},
		{"putMembers", "POST", strings.Repeat(" ", 4097) + good, false},
	} {
		endpoint := "com.atproto.memberspace." + test.endpoint
		req, _ := http.NewRequest(test.method, "https://pds.example/xrpc/"+endpoint, strings.NewReader(test.body))
		if validCalendarMembershipRequest(req, endpoint, calendarAuthorityDID, "shared") != test.allowed {
			t.Fatalf("unexpected permission for %s %s", test.method, test.endpoint)
		}
	}
}

func TestCalendarMembershipValidatesTheTransmittedBody(t *testing.T) {
	space := "at:space/" + calendarAuthorityDID + "/email.atmos.calendarPrototype/shared"
	good := `{"space":"` + space + `","members":[{"did":"` + testMemberDID + `","read":true,"write":true}]}`
	endpoint := "com.atproto.memberspace.putMembers"
	req, _ := http.NewRequest("POST", "https://pds.example/xrpc/"+endpoint, strings.NewReader(strings.Replace(good, "shared", "other", 1)))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(good)), nil }
	if validCalendarMembershipRequest(req, endpoint, calendarAuthorityDID, "shared") {
		t.Fatal("allowed transmitted body that differs from replay body")
	}
}

func TestCalendarMembershipRefreshRejectsChangedGrantBeforePersistingTokens(t *testing.T) {
	for _, scenario := range []string{"record writes", "other authority", "wrong subject", "mailbox"} {
		t.Run(scenario, func(t *testing.T) {
			original, _ := CalendarMembershipScopes(calendarAuthorityDID, "shared")
			granted := original
			subject := calendarAuthorityDID
			switch scenario {
			case "record writes":
				granted, _ = CalendarScopes(calendarAuthorityDID, "shared", true)
			case "other authority":
				granted, _ = CalendarMembershipScopes(testMemberDID, "shared")
			case "wrong subject":
				subject = testMemberDID
			case "mailbox":
				granted, _ = MailboxScopes(calendarAuthorityDID, "shared")
			}
			tokenCalls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tokenCalls++
				if r.URL.Path != "/oauth/token" || r.Header.Get("DPoP") == "" {
					t.Error("unexpected refresh request")
				}
				w.Header().Set("DPoP-Nonce", "rotated-auth-nonce")
				json.NewEncoder(w).Encode(map[string]string{"sub": subject, "scope": strings.Join(granted, " "), "token_type": "DPoP", "access_token": "synthetic-widened-access", "refresh_token": "synthetic-widened-refresh"})
			}))
			defer server.Close()
			store, _, _ := calendarSessionVault(t)
			key, err := atcrypto.GeneratePrivateKeyP256()
			if err != nil {
				t.Fatal(err)
			}
			data := oauth.ClientSessionData{AccountDID: syntax.DID(calendarAuthorityDID), SessionID: "calendar-session", HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", Scopes: original, AccessToken: "synthetic-original-access", RefreshToken: "synthetic-original-refresh", DPoPPrivateKeyMultibase: key.Multibase()}
			if err := store.SaveSession(t.Context(), data); err != nil {
				t.Fatal(err)
			}
			manager, err := NewCalendarMembership(calendarSessionConfig(calendarAuthorityDID, server.URL), store)
			if err != nil {
				t.Fatal(err)
			}
			doer, err := manager.AcquireDoer(t.Context(), data.SessionID)
			if err != nil {
				t.Fatal(err)
			}
			defer doer.Close()
			if err := doer.refreshSteadySession(t.Context()); !errors.Is(err, repository.ErrUnauthorized) {
				t.Fatal("changed refresh grant accepted")
			}
			saved, err := store.GetSession(t.Context(), data.AccountDID, data.SessionID)
			if err != nil || saved.AccessToken != data.AccessToken || saved.RefreshToken != data.RefreshToken || !reflect.DeepEqual(saved.Scopes, data.Scopes) || tokenCalls != 1 {
				t.Fatal("rejected token rotation changed durable session")
			}
		})
	}
}
