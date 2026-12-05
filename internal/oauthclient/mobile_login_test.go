package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestMobileGrantCombinesOnlyExactMailboxAndCalendar(t *testing.T) {
	for _, ns := range []string{calendar.SpaceType, calendar.CanonicalSpaceType} {
		scopes, err := MobileLoginScopes(testMemberDID, "mail", "primary", ns)
		if err != nil {
			t.Fatal(err)
		}
		if len(scopes) != 4 || ValidateMobileLoginGrant(scopes, testMemberDID, "mail", "primary", ns) != nil {
			t.Fatal("invalid combined grant")
		}
		if ValidateMailboxLoginGrant(scopes, testMemberDID, "mail") == nil || ValidateCalendarAccountGrant(scopes, testMemberDID, "primary", ns) == nil {
			t.Fatal("standalone validators accepted a combined grant")
		}
		for _, change := range [][2]string{
			{"skey=primary", "skey=*"}, {"skey=primary", "skey=other"},
			{"authority=" + testMemberDID, "authority=did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"},
			{"manage=create", "manage=update"}, {"action=create", "action=delete"},
			{"collection=" + ns + ".policy", "collection=app.example.private"},
		} {
			changed := append([]string(nil), scopes...)
			changed[3] = strings.ReplaceAll(changed[3], change[0], change[1])
			if ValidateMobileLoginGrant(changed, testMemberDID, "mail", "primary", ns) == nil {
				t.Fatalf("accepted changed grant: %v", change)
			}
		}
		for _, extra := range []string{"atproto", scopes[3], communityCalendarRSVPScope, "repo:*", "blob:*/*"} {
			if ValidateMobileLoginGrant(append(append([]string{}, scopes...), extra), testMemberDID, "mail", "primary", ns) == nil {
				t.Fatal("accepted extra scope")
			}
		}
		for i := range scopes {
			missing := append(append([]string{}, scopes[:i]...), scopes[i+1:]...)
			if ValidateMobileLoginGrant(missing, testMemberDID, "mail", "primary", ns) == nil {
				t.Fatal("accepted missing scope")
			}
		}
		reordered := []string{scopes[3], scopes[2], scopes[1], scopes[0]}
		if ValidateMobileLoginGrant(reordered, testMemberDID, "mail", "primary", ns) != nil {
			t.Fatal("reordered grant rejected")
		}
	}
}

func TestPrivateCalendarGrantCannotReachPublicRepository(t *testing.T) {
	publicRequests := []struct {
		endpoint, method, target, body string
	}{
		{"com.atproto.repo.getRecord", http.MethodGet, "?repo=" + testMemberDID + "&collection=community.lexicon.calendar.rsvp&rkey=3m3z2a2b3c4d5", ""},
		{"com.atproto.repo.createRecord", http.MethodPost, "", `{"repo":"` + testMemberDID + `","collection":"community.lexicon.calendar.event","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.event","name":"Public meeting","startsAt":"2030-03-04T15:00:00Z","createdAt":"2030-03-01T10:00:00Z"},"validate":true}`},
		{"com.atproto.repo.putRecord", http.MethodPost, "", `{"repo":"` + testMemberDID + `","collection":"community.lexicon.calendar.rsvp","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.rsvp","subject":{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"status":"community.lexicon.calendar.rsvp#going"},"validate":true,"swapRecord":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`},
	}
	for _, tc := range publicRequests {
		req, _ := http.NewRequest(tc.method, "https://pds.example/xrpc/"+tc.endpoint+tc.target, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if validMobileCalendarRequest(req, tc.endpoint, testMemberDID, "primary", calendar.SpaceType) {
			t.Fatalf("private calendar view accepted public request: %s", tc.endpoint)
		}
	}
}

func TestCommunityCalendarPublicGrantRequestBoundary(t *testing.T) {
	valid := []struct {
		endpoint, method, target, body string
	}{
		{"com.atproto.repo.getRecord", http.MethodGet, "?repo=" + testMemberDID + "&collection=community.lexicon.calendar.rsvp&rkey=3m3z2a2b3c4d5", ""},
		{"com.atproto.repo.createRecord", http.MethodPost, "", `{"repo":"` + testMemberDID + `","collection":"community.lexicon.calendar.event","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.event","name":"Public meeting","startsAt":"2030-03-04T15:00:00Z","createdAt":"2030-03-01T10:00:00Z"},"validate":true}`},
		{"com.atproto.repo.putRecord", http.MethodPost, "", `{"repo":"` + testMemberDID + `","collection":"community.lexicon.calendar.rsvp","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.rsvp","subject":{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"status":"community.lexicon.calendar.rsvp#going"},"validate":true,"swapRecord":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`},
	}
	for _, tc := range valid {
		req, _ := http.NewRequest(tc.method, "https://pds.example/xrpc/"+tc.endpoint+tc.target, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if !validCommunityCalendarRequest(req, tc.endpoint, testMemberDID) {
			t.Fatalf("public-action grant rejected exact request: %s", tc.endpoint)
		}
	}
	for _, body := range []string{
		`{"repo":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","collection":"community.lexicon.calendar.event","rkey":"3m3z2a2b3c4d5","record":{"$type":"community.lexicon.calendar.event","name":"Wrong actor","startsAt":"2030-03-04T15:00:00Z","createdAt":"2030-03-01T10:00:00Z"},"validate":true}`,
		`{"repo":"` + testMemberDID + `","collection":"app.bsky.feed.post","rkey":"3m3z2a2b3c4d5","record":{"$type":"app.bsky.feed.post"},"validate":true}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.repo.createRecord", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if validCommunityCalendarRequest(req, "com.atproto.repo.createRecord", testMemberDID) {
			t.Fatal("public-action grant accepted an escaped write")
		}
	}
}

func mobileTestManager(t *testing.T, scopes []string, origin string) (*Manager, *testAuthStore) {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	data := oauth.ClientSessionData{AccountDID: syntax.DID(testMemberDID), SessionID: "shared", HostURL: origin, Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", DPoPPrivateKeyMultibase: key.Multibase()}
	store := &testAuthStore{session: data}
	manager, err := NewMobileLogin(Config{DID: testMemberDID, Origin: origin, SpaceKey: "mail", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, "primary", store)
	if err != nil {
		t.Fatal(err)
	}
	return manager, store
}

func TestMobileCalendarBorrowsSameSessionLeaseAndExactTarget(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	scopes, _ := MobileLoginScopes(testMemberDID, "mail", "primary", "")
	manager, _ := mobileTestManager(t, scopes, server.URL)
	mail, err := manager.AcquireDoer(t.Context(), "shared")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := manager.AcquireCalendarDoer(ctx, "shared"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("calendar bypassed mail lease: %v", err)
	}
	mail.Close()
	cal, err := manager.AcquireCalendarDoer(t.Context(), "shared")
	if err != nil {
		t.Fatal(err)
	}
	defer cal.Close()
	if cal.session.Data.SessionID != "shared" || cal.spaceKey != "primary" {
		t.Fatal("calendar did not use shared grant with calendar target")
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/"+delegationEndpoint+"?space=at:space/"+testMemberDID+"/email.atmos.mailbox/mail", nil)
	if _, err := cal.Do(t.Context(), req, delegationEndpoint); !errors.Is(err, repository.ErrTarget) || calls != 0 {
		t.Fatalf("calendar view escaped target: %v", err)
	}
	req, _ = http.NewRequest(http.MethodGet, server.URL+"/xrpc/"+delegationEndpoint+"?space=at:space/"+testMemberDID+"/"+calendar.SpaceType+"/primary", nil)
	resp, err := cal.Do(t.Context(), req, delegationEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if calls != 1 {
		t.Fatal("exact calendar request was not sent")
	}
}

func TestMobileResumeKeepsOldMailGrantWithoutPromotingItToCalendar(t *testing.T) {
	for _, makeScopes := range []func(string, string) ([]string, error){MailboxScopes, MailboxLoginScopes} {
		scopes, _ := makeScopes(testMemberDID, "mail")
		manager, store := mobileTestManager(t, scopes, "http://127.0.0.1:49999")
		if manager.validateGrant(scopes) == nil {
			t.Fatal("fresh mobile callback accepted a mail-only grant")
		}
		mail, err := manager.AcquireDoer(t.Context(), "shared")
		if err != nil {
			t.Fatal(err)
		}
		mail.Close()
		if _, err := manager.AcquireCalendarDoer(t.Context(), "shared"); !errors.Is(err, ErrReauthorizationRequired) {
			t.Fatalf("old mail grant got calendar authority: %v", err)
		}
		if store.deleted {
			t.Fatal("old mail session revoked")
		}
	}
}

func TestMobileGrantInitializesBothPrivateSpacesWithoutAnotherGrant(t *testing.T) {
	var targets []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "DPoP synthetic-access" || r.Header.Get("DPoP") == "" {
			t.Error("setup did not use shared authentication")
		}
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		space := r.URL.Query().Get("space")
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.createSpace":
			var input struct {
				SpaceType string `json:"spaceType"`
				Key       string `json:"skey"`
			}
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				t.Error(err)
			}
			space = "at:space/" + testMemberDID + "/" + input.SpaceType + "/" + input.Key
			targets = append(targets, space)
			json.NewEncoder(w).Encode(map[string]string{"uri": space})
		case "/xrpc/com.atproto.space.getSpace":
			json.NewEncoder(w).Encode(map[string]any{"uri": space, "policy": map[string]string{"$type": "com.atproto.memberspace.policy"}})
		case "/xrpc/com.atproto.memberspace.listMembers":
			io.WriteString(w, `{"members":[]}`)
		default:
			t.Error("unexpected endpoint", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	scopes, _ := MobileLoginScopes(testMemberDID, "mail", "primary", "")
	manager, store := mobileTestManager(t, scopes, server.URL)
	if err := manager.EnsureMailbox(t.Context(), "shared"); err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureMobileCalendar(t.Context(), "shared"); err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0] != "at:space/"+testMemberDID+"/email.atmos.mailbox/mail" || targets[1] != "at:space/"+testMemberDID+"/"+calendar.SpaceType+"/primary" {
		t.Fatalf("unexpected targets: %v", targets)
	}
	if store.deleted || store.session.RefreshToken != "synthetic-refresh" {
		t.Fatal("setup replaced or revoked shared grant")
	}
}

func TestMobileCalendarRefreshPersistsForMailAndRejectsChangedPermissions(t *testing.T) {
	for _, scenario := range []string{"same grant", "missing calendar", "widened calendar"} {
		t.Run(scenario, func(t *testing.T) {
			scopes, _ := MobileLoginScopes(testMemberDID, "mail", "primary", "")
			granted := append([]string(nil), scopes...)
			if scenario == "missing calendar" {
				granted = granted[:3]
			}
			if scenario == "widened calendar" {
				granted[3] += "&manage=update"
			}
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if err := r.ParseForm(); err != nil {
					t.Error(err)
				}
				if r.Form.Get("refresh_token") != "synthetic-refresh" || r.Form.Get("scope") != "" {
					t.Error("refresh did not reuse shared grant")
				}
				w.Header().Set("DPoP-Nonce", "synthetic-nonce")
				json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "token_type": "DPoP", "scope": strings.Join(granted, " "), "access_token": "synthetic-next-access", "refresh_token": "synthetic-next-refresh"})
			}))
			defer server.Close()
			manager, store := mobileTestManager(t, scopes, server.URL)
			store.session.AuthServerURL = server.URL
			store.session.AuthServerTokenEndpoint = server.URL + "/oauth/token"
			cal, err := manager.AcquireCalendarDoer(t.Context(), "shared")
			if err != nil {
				t.Fatal(err)
			}
			err = cal.refreshSteadySession(t.Context())
			cal.Close()
			if scenario != "same grant" {
				if err == nil || store.session.RefreshToken != "synthetic-refresh" {
					t.Fatal("changed permissions persisted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			mail, err := manager.AcquireDoer(t.Context(), "shared")
			if err != nil {
				t.Fatal(err)
			}
			defer mail.Close()
			if mail.session.Data.RefreshToken != "synthetic-next-refresh" || mail.session.Data.AccessToken != "synthetic-next-access" || calls != 1 {
				t.Fatal("mail did not resume calendar's refreshed session")
			}
		})
	}
}

func TestMobileCalendarWriteViewCannotReachMailOrManageMembers(t *testing.T) {
	const endpoint = "com.atproto.space.applyWrites"
	space := "at:space/" + testMemberDID + "/" + calendar.SpaceType + "/primary"
	body := `{"space":"` + space + `","repo":"` + testMemberDID + `","validate":false,"writes":[{"$type":"` + endpoint + `#create","collection":"` + calendar.SpaceType + `.revision","rkey":"synthetic","value":{"$type":"` + calendar.SpaceType + `.revision"}}]}`
	for _, change := range [][2]string{
		{"", ""}, {space, "at:space/" + testMemberDID + "/email.atmos.mailbox/mail"},
		{`"repo":"` + testMemberDID + `"`, `"repo":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"`},
		{calendar.SpaceType + ".revision", "email.atmos.message"}, {endpoint + "#create", endpoint + "#delete"},
	} {
		input := body
		if change[0] != "" {
			input = strings.ReplaceAll(body, change[0], change[1])
		}
		req, _ := http.NewRequest(http.MethodPost, "https://pds.example/xrpc/"+endpoint, strings.NewReader(input))
		accepted := validMobileCalendarRequest(req, endpoint, testMemberDID, "primary", calendar.SpaceType)
		if accepted != (change[0] == "") {
			t.Fatalf("write boundary accepted=%t change=%v", accepted, change)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.simplespace.addMember", strings.NewReader(`{}`))
	if validMobileCalendarRequest(req, "com.atproto.simplespace.addMember", testMemberDID, "primary", calendar.SpaceType) {
		t.Fatal("calendar view granted membership management")
	}
}

func TestMobileCallbackRequiresExactCombinedGrantAndVerifiedIdentity(t *testing.T) {
	scopes, _ := MobileLoginScopes(loginMemberDID, "mail", "primary", "")
	missingSetup, _ := MailboxLoginScopes(loginMemberDID, "mail")
	testLoginCallback(t, scopes, missingSetup, "mail", func(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
		return NewMobileLogin(cfg, "primary", store)
	})
}
