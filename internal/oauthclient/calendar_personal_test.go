package oauthclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestPersonalCalendarGrantIsSeparateAndAppendOnly(t *testing.T) {
	scopes, err := CalendarPersonalScopes(testMemberDID, "private")
	if err != nil || ValidateCalendarPersonalGrant(scopes, testMemberDID, "private") != nil {
		t.Fatal("exact personal grant rejected", err)
	}
	for _, suffix := range []string{"&manage=update", "&action=delete", "&collection=" + calendar.ProposalCollection, "&collection=" + calendar.PersonalPropertiesCollection, "&action=read_self"} {
		widened := append([]string(nil), scopes...)
		widened[1] += suffix
		if ValidateCalendarPersonalGrant(widened, testMemberDID, "private") == nil {
			t.Fatal("personal grant accepted widening", suffix)
		}
	}
	shared, _ := CalendarScopes(testMemberDID, "private", true)
	mail, _ := MailboxScopes(testMemberDID, "private")
	membership, _ := CalendarMembershipScopes(testMemberDID, "private")
	for _, other := range [][]string{shared, mail, membership} {
		if ValidateCalendarPersonalGrant(other, testMemberDID, "private") == nil {
			t.Fatal("another profile authorized private properties")
		}
	}
	if ValidateCalendarGrant(scopes, testMemberDID, "private", true) == nil || ValidateSteadyGrant(scopes, testMemberDID, "private") == nil || ValidateCalendarPersonalGrant(scopes, calendarAuthorityDID, "private") == nil || ValidateCalendarPersonalGrant(scopes, testMemberDID, "other") == nil {
		t.Fatal("personal grant authorized another audience")
	}
	if _, err := CalendarPersonalScopes(testMemberDID, "*"); err == nil {
		t.Fatal("wildcard personal grant accepted")
	}
}

func TestPersonalSourcesGrantIsDistinctAndAppendOnly(t *testing.T) {
	properties, err := CalendarPersonalScopes(testMemberDID, "private")
	if err != nil {
		t.Fatal(err)
	}
	sources, err := CalendarPersonalSourcesScopes(testMemberDID, "private")
	if err != nil || ValidateCalendarPersonalSourcesGrant(sources, testMemberDID, "private") != nil {
		t.Fatal("exact source-preference grant rejected", err)
	}
	if ValidateCalendarPersonalGrant(sources, testMemberDID, "private") == nil || ValidateCalendarPersonalSourcesGrant(properties, testMemberDID, "private") == nil {
		t.Fatal("source-preference and reminder grants were interchangeable")
	}
	for _, suffix := range []string{"&manage=update", "&action=delete", "&collection=" + calendar.PersonalPropertiesCollection, "&collection=" + calendar.ProposalCollection} {
		widened := append([]string(nil), sources...)
		widened[1] += suffix
		if ValidateCalendarPersonalSourcesGrant(widened, testMemberDID, "private") == nil {
			t.Fatal("source-preference grant accepted widening", suffix)
		}
	}
	if _, err := CalendarPersonalSourcesScopes(testMemberDID, "*"); err == nil {
		t.Fatal("wildcard source-preference grant accepted")
	}
}

func TestPersonalCalendarInspectionAllowsOnlyExactActorSpaceReads(t *testing.T) {
	space := "at:space/" + testMemberDID + "/" + calendar.PersonalSpaceType + "/private"
	for _, tc := range []struct {
		method, endpoint, query, body string
		allowed                       bool
	}{
		{"GET", "getSpace", "space=" + url.QueryEscape(space), "", true},
		{"GET", "listMembers", "space=" + url.QueryEscape(space) + "&limit=100", "", true},
		{"GET", "listMembers", "space=" + url.QueryEscape(space) + "&limit=100&cursor=" + testMemberDID, "", true},
		{"GET", "getSpace", "space=" + url.QueryEscape(strings.Replace(space, calendar.PersonalSpaceType, calendar.SpaceType, 1)), "", false},
		{"GET", "getSpace", "space=" + url.QueryEscape(strings.Replace(space, testMemberDID, calendarAuthorityDID, 1)), "", false},
		{"GET", "getSpace", "space=" + url.QueryEscape(space) + "&space=" + url.QueryEscape(space), "", false},
		{"GET", "getSpace", "space=" + url.QueryEscape(space) + "&limit=100", "", false},
		{"GET", "listMembers", "space=" + url.QueryEscape(space), "", false},
		{"GET", "listMembers", "space=" + url.QueryEscape(space) + "&limit=1000", "", false},
		{"GET", "listMembers", "space=" + url.QueryEscape(space) + "&limit=100&cursor=not-a-did", "", false},
		{"GET", "listMembers", "space=" + url.QueryEscape(space) + "&limit=100&cursor=" + testMemberDID + "&cursor=" + testMemberDID, "", false},
		{"GET", "getSpace", "space=" + url.QueryEscape(space), "{}", false},
		{"POST", "getSpace", "space=" + url.QueryEscape(space), "", false},
		{"POST", "putMember", "", `{"space":"` + space + `","did":"` + calendarAuthorityDID + `","read":true,"write":true}`, false},
		{"POST", "removeMember", "", `{"space":"` + space + `","did":"` + calendarAuthorityDID + `"}`, false},
		{"POST", "updateSpace", "", `{"space":"` + space + `"}`, false},
	} {
		t.Run(tc.method+tc.endpoint+tc.query+tc.body, func(t *testing.T) {
			endpoint := "com.atproto.space." + tc.endpoint
			if tc.endpoint == "listMembers" {
				endpoint = "com.atproto.memberspace.listMembers"
			}
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, "https://pds.example/xrpc/"+endpoint+"?"+tc.query, body)
			if err != nil {
				t.Fatal(err)
			}
			if got := validCalendarPersonalRequest(req, endpoint, testMemberDID, "private"); got != tc.allowed {
				t.Fatalf("personal inspection allowed=%v want=%v", got, tc.allowed)
			}
		})
	}
}

func TestPersonalCalendarSessionResumesOnlyItsOwnGrantAndBindsDelegation(t *testing.T) {
	scopes, _ := CalendarPersonalScopes(testMemberDID, "private")
	var delegationCalls, revocations, writeCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("DPoP-Nonce", "personal-provider-nonce")
		switch r.URL.Path {
		case "/oauth/token":
			json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-personal-access", "refresh_token": "synthetic-personal-refresh"})
		case "/xrpc/com.atproto.space.getDelegationToken":
			delegationCalls++
			if r.Method != http.MethodGet || len(r.URL.Query()) != 1 || r.URL.Query().Get("space") != "at:space/"+testMemberDID+"/"+calendar.PersonalSpaceType+"/private" {
				t.Error("delegation escaped actor-private Space")
			}
			json.NewEncoder(w).Encode(map[string]string{"token": calendarDelegation})
		case "/oauth/revoke":
			revocations++
		case "/xrpc/com.atproto.space.applyWrites":
			writeCalls++
			var body struct{ Space, Repo string }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Space != "at:space/"+testMemberDID+"/"+calendar.PersonalSpaceType+"/private" || body.Repo != testMemberDID {
				t.Error("write retry substituted another audience")
			}
			if writeCalls == 1 {
				w.Header().Set("DPoP-Nonce", "personal-write-nonce")
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Write([]byte(`{"results":[]}`))
		default:
			t.Error("personal session reached another endpoint", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	store, _, _ := calendarSessionVault(t)
	cfg := Config{DID: testMemberDID, Origin: server.URL, SpaceKey: "private", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}
	manager, err := NewCalendarPersonal(cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	saveCalendarAuthRequest(t, store, testMemberDID, server.URL)
	session, err := manager.Finish(t.Context(), calendarCallback(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	id := session.Data.SessionID
	ClearSessionSecrets(session)
	shared, err := NewCalendar(CalendarConfig{Config: cfg, AuthorityDID: testMemberDID}, store)
	if err != nil {
		t.Fatal(err)
	}
	doer, err := manager.AcquireDoer(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer doer.Close()
	if err := doer.WithDelegation(t.Context(), func(token string) error { return nil }); err != nil || delegationCalls != 1 {
		t.Fatal("personal delegation failed", err)
	}
	wrong, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.getDelegationToken?space=at:space/"+testMemberDID+"/"+calendar.SpaceType+"/private", nil)
	if _, err := doer.Do(t.Context(), wrong, delegationEndpoint); !errors.Is(err, repository.ErrTarget) || delegationCalls != 1 {
		t.Fatal("shared audience reached personal OAuth transport", err)
	}
	body := `{"space":"at:space/` + testMemberDID + `/` + calendar.PersonalSpaceType + `/private","repo":"` + testMemberDID + `","validate":false,"writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"` + calendar.PersonalPropertiesCollection + `","rkey":"one","value":{"$type":"` + calendar.PersonalPropertiesCollection + `"}}]}`
	write, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/com.atproto.space.applyWrites", strings.NewReader(body))
	write.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(strings.ReplaceAll(body, calendar.PersonalSpaceType, calendar.SpaceType))), nil
	}
	response, err := doer.Do(t.Context(), write, "com.atproto.space.applyWrites")
	if err != nil || response.StatusCode != http.StatusOK || writeCalls != 2 {
		t.Fatal("private write could not retry checked bytes", err)
	}
	response.Body.Close()
	for _, invalid := range []string{
		strings.ReplaceAll(body, calendar.PersonalSpaceType, calendar.SpaceType),
		strings.Replace(body, `"repo":"`+testMemberDID+`"`, `"repo":"`+calendarAuthorityDID+`"`, 1),
		strings.Replace(body, "#create", "#update", 1),
		strings.Replace(body, `"validate":false`, `"validate":false,"validate":true`, 1),
		strings.Replace(body, `"repo":"`, `"unknown":true,"repo":"`, 1),
		strings.Replace(body, `"rkey":"one"`, `"rkey":"*"`, 1),
		body + `{}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/com.atproto.space.applyWrites", bytes.NewBufferString(invalid))
		if _, err := doer.Do(t.Context(), req, "com.atproto.space.applyWrites"); !errors.Is(err, repository.ErrTarget) || writeCalls != 2 {
			t.Fatal("invalid private write reached provider", err)
		}
	}
	data, err := store.GetSession(t.Context(), syntax.DID(testMemberDID), id)
	if err != nil || ValidateCalendarPersonalGrant(data.Scopes, testMemberDID, "private") != nil {
		t.Fatal("personal grant lost persistence", err)
	}
	doer.Close()
	if _, err := shared.AcquireDoer(t.Context(), id); !errors.Is(err, repository.ErrUnauthorized) || revocations != 2 {
		t.Fatal("shared session reused personal grant or omitted rejected-grant retirement", err)
	}
	if _, err := store.GetSession(t.Context(), syntax.DID(testMemberDID), id); !errors.Is(err, authvault.ErrNotFound) {
		t.Fatal("rejected grant retained after successful revocation", err)
	}
}
