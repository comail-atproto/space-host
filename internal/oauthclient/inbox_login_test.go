package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func TestInboxLoginRequestsEveryOwnedResourceInOneGrant(t *testing.T) {
	scopes, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 3 {
		t.Fatalf("Inbox login requested %d scopes; want identity, mail blobs and mailbox Space only", len(scopes))
	}
	want := map[string]string{
		"email.atmos.mailbox": "mail",
	}
	for _, scope := range scopes {
		if scope == "atproto" || scope == "blob:message/rfc822" {
			continue
		}
		if strings.HasPrefix(scope, "repo:") {
			t.Fatalf("ordinary Inbox login requested public repository access: %q", scope)
		}
		grant, err := parseSpaceGrant(scope)
		if err != nil || grant.authority != testMemberDID || want[grant.spaceType] != grant.skey || grant.skey == "" {
			t.Fatalf("unexpected resource authority: %q", scope)
		}
		delete(want, grant.spaceType)
		if !sameStringSet(grant.action, []string{"read", "create"}) || !sameStringSet(grant.manage, []string{"create"}) {
			t.Fatalf("resource has extra or missing capabilities: %q", scope)
		}
	}
	if len(want) != 0 || ValidateInboxLoginGrant(scopes, testMemberDID, "mail") != nil {
		t.Fatalf("incomplete Inbox grant: %v", want)
	}
	for i, j := 0, len(scopes)-1; i < j; i, j = i+1, j-1 {
		scopes[i], scopes[j] = scopes[j], scopes[i]
	}
	if ValidateInboxLoginGrant(scopes, testMemberDID, "mail") != nil {
		t.Fatal("scope order changed the grant's authority")
	}
}

func inboxTestManager(t *testing.T, scopes []string, origin string) (*Manager, *testAuthStore) {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	store := &testAuthStore{session: oauth.ClientSessionData{
		AccountDID: syntax.DID(testMemberDID), SessionID: "inbox-shared", HostURL: origin,
		Scopes: scopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", DPoPPrivateKeyMultibase: key.Multibase(),
	}}
	manager, err := NewInboxLogin(Config{DID: testMemberDID, Origin: origin, SpaceKey: "mail", CallbackURL: "http://127.0.0.1:49153/oauth/callback", AllowHTTP: true}, store)
	if err != nil {
		t.Fatal(err)
	}
	return manager, store
}

func TestInboxResourceViewsCannotUseAnotherResourcesPermissions(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	scopes, err := allAppsInboxScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	manager, _ := inboxTestManager(t, scopes, server.URL)
	targets := map[InboxResource]string{
		InboxMail:               "email.atmos.mailbox/mail",
		InboxCalendar:           "email.atmos.calendar/primary",
		InboxCalendarProperties: "email.atmos.calendarPersonal/personal",
		InboxCalendarSources:    "email.atmos.calendarPersonal/personal",
		InboxContacts:           "email.atmos.contacts/personal",
		InboxFiles:              "email.atmos.filePersonal/private",
	}
	for resource, own := range targets {
		t.Run(string(resource), func(t *testing.T) {
			view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", resource)
			if err != nil {
				t.Fatal(err)
			}
			defer view.Close()
			for _, target := range targets {
				space := "at:space/" + testMemberDID + "/" + target
				request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/"+delegationEndpoint+"?space="+url.QueryEscape(space), nil)
				before := calls
				response, err := view.Do(t.Context(), request, delegationEndpoint)
				if target == own {
					if err != nil || response == nil || calls != before+1 {
						t.Fatalf("own resource denied: %v", err)
					}
					response.Body.Close()
				} else if !errors.Is(err, repository.ErrTarget) || calls != before {
					t.Fatalf("resource view reached %s: %v", target, err)
				}
			}
			for _, endpoint := range []string{"com.atproto.simplespace.addMember", "com.atproto.repo.deleteRecord", "com.atproto.repo.uploadBlob"} {
				request, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/"+endpoint, strings.NewReader("private synthetic bytes"))
				request.Header.Set("Content-Type", "application/octet-stream")
				before := calls
				if _, err := view.Do(t.Context(), request, endpoint); !errors.Is(err, repository.ErrTarget) || calls != before {
					t.Fatalf("resource view reached %s: %v", endpoint, err)
				}
			}
			if resource != InboxMail {
				request, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/com.atproto.repo.uploadBlob", strings.NewReader("synthetic mail"))
				request.Header.Set("Content-Type", "message/rfc822")
				before := calls
				if _, err := view.Do(t.Context(), request, "com.atproto.repo.uploadBlob"); !errors.Is(err, repository.ErrTarget) || calls != before {
					t.Fatal("groupware view used mail's public blob permission")
				}
			}
			if resource == InboxCalendar {
				request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.repo.getRecord?repo="+testMemberDID+"&collection=community.lexicon.calendar.rsvp&rkey=3m3z2a2b3c4d5", nil)
				before := calls
				if _, err := view.Do(t.Context(), request, "com.atproto.repo.getRecord"); !errors.Is(err, repository.ErrTarget) || calls != before {
					t.Fatal("private Inbox calendar grant reached the public repository")
				}
			}
		})
	}
}

func TestInboxRefreshKeepsTheWholeGrantForEveryResource(t *testing.T) {
	for _, resource := range []InboxResource{InboxMail, InboxCalendar, InboxCalendarProperties, InboxCalendarSources, InboxContacts, InboxFiles} {
		for _, scenario := range []string{"same grant", "split grant", "missing contacts", "widened files", "wrong subject"} {
			t.Run(string(resource)+"/"+scenario, func(t *testing.T) {
				scopes, _ := allAppsInboxScopes(testMemberDID, "mail")
				granted := append([]string(nil), scopes...)
				subject := testMemberDID
				switch scenario {
				case "split grant":
					granted = splitManagement(granted)
				case "missing contacts":
					granted = append(granted[:5], granted[6:]...)
				case "widened files":
					granted[6] += "&manage=update"
				case "wrong subject":
					subject = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
				}
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					if r.URL.Path != "/oauth/token" || r.Method != http.MethodPost || r.Header.Get("DPoP") == "" {
						t.Error("refresh used the wrong endpoint or omitted DPoP")
					}
					if err := r.ParseForm(); err != nil || r.Form.Get("refresh_token") != "synthetic-refresh" || r.Form.Get("scope") != "" {
						t.Error("refresh did not reuse the existing grant")
					}
					w.Header().Set("DPoP-Nonce", "synthetic-nonce")
					_ = json.NewEncoder(w).Encode(map[string]string{"sub": subject, "token_type": "DPoP", "scope": strings.Join(granted, " "), "access_token": "synthetic-next-access", "refresh_token": "synthetic-next-refresh"})
				}))
				defer server.Close()
				manager, store := inboxTestManager(t, scopes, server.URL)
				store.session.AuthServerURL, store.session.AuthServerTokenEndpoint = server.URL, server.URL+"/oauth/token"
				view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", resource)
				if err != nil {
					t.Fatal(err)
				}
				err = view.refreshSteadySession(t.Context())
				view.Close()
				if calls != 1 {
					t.Fatalf("refresh calls = %d", calls)
				}
				if scenario != "same grant" && scenario != "split grant" {
					if err == nil || store.session.RefreshToken != "synthetic-refresh" {
						t.Fatal("changed grant was persisted")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				mail, err := manager.AcquireDoer(t.Context(), "inbox-shared")
				if err != nil {
					t.Fatal(err)
				}
				defer mail.Close()
				if mail.session.Data.RefreshToken != "synthetic-next-refresh" || validateAllAppsInboxGrant(mail.session.Data.Scopes, testMemberDID, "mail") != nil {
					t.Fatal("mail did not resume the whole refreshed grant")
				}
			})
		}
	}
}

func TestInboxCalendarPropertiesAndSourcesHaveSeparateWriteViews(t *testing.T) {
	const endpoint = "com.atproto.space.applyWrites"
	for _, resource := range []InboxResource{InboxCalendarProperties, InboxCalendarSources} {
		for _, collection := range []string{"properties", "sources"} {
			scopes, _ := allAppsInboxScopes(testMemberDID, "mail")
			manager, _ := inboxTestManager(t, scopes, "http://127.0.0.1:49999")
			view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", resource)
			if err != nil {
				t.Fatal(err)
			}
			body := `{"space":"at:space/` + testMemberDID + `/email.atmos.calendarPersonal/personal","repo":"` + testMemberDID + `","validate":false,"writes":[{"$type":"` + endpoint + `#create","collection":"email.atmos.calendarPersonal.` + collection + `","rkey":"synthetic","value":{"$type":"email.atmos.calendarPersonal.` + collection + `"}}]}`
			req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:49999/xrpc/"+endpoint, strings.NewReader(body))
			want := resource == InboxCalendarProperties && collection == "properties" || resource == InboxCalendarSources && collection == "sources"
			if view.validInboxRequest(req, endpoint) != want {
				t.Fatalf("%s write view crossed into %s", resource, collection)
			}
			view.Close()
		}
	}
}

func TestInboxResourcesShareOneRefreshLease(t *testing.T) {
	scopes, _ := allAppsInboxScopes(testMemberDID, "mail")
	manager, _ := inboxTestManager(t, scopes, "http://127.0.0.1:49999")
	mail, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxMail)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := manager.AcquireInboxDoer(ctx, "inbox-shared", InboxFiles); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("file access bypassed mail's refresh lease: %v", err)
	}
	mail.Close()
	files, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxFiles)
	if err != nil {
		t.Fatal(err)
	}
	files.Close()
}

func TestInboxResourcesNeverUseAnOldMailGrant(t *testing.T) {
	scopes, _ := MailboxLoginScopes(testMemberDID, "mail")
	manager, store := inboxTestManager(t, scopes, "http://127.0.0.1:49999")
	for _, resource := range []InboxResource{InboxCalendar, InboxCalendarProperties, InboxCalendarSources, InboxContacts, InboxFiles} {
		if _, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", resource); !errors.Is(err, ErrReauthorizationRequired) {
			t.Fatalf("old mail grant supplied %s: %v", resource, err)
		}
	}
	if store.deleted {
		t.Fatal("checking groupware consent destroyed the old mail grant")
	}
}

func TestInboxLoginCannotPromotePartialConsent(t *testing.T) {
	mail, err := MailboxScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	cal, err := CalendarAccountScopes(testMemberDID, "primary", "email.atmos.calendar")
	if err != nil {
		t.Fatal(err)
	}
	fullMail, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	mailAndCalendar := append(append([]string(nil), fullMail...), cal[1])
	if ValidateInboxLoginGrant(mail, testMemberDID, "mail") == nil {
		t.Fatal("partial consent missing manage=create was accepted")
	}
	if validateAllAppsInboxGrant(mailAndCalendar, testMemberDID, "mail") == nil {
		t.Fatal("partial consent granted all legacy bundled Inbox resources")
	}
}

func TestInboxLoginRejectsMissingDuplicateAndWidenedPermissions(t *testing.T) {
	scopes, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	for i := range scopes {
		missing := append(append([]string{}, scopes[:i]...), scopes[i+1:]...)
		if ValidateInboxLoginGrant(missing, testMemberDID, "mail") == nil {
			t.Fatalf("accepted missing permission %d", i)
		}
		duplicate := append(append([]string{}, scopes...), scopes[i])
		if ValidateInboxLoginGrant(duplicate, testMemberDID, "mail") == nil {
			t.Fatalf("accepted duplicate permission %d", i)
		}
		if !strings.HasPrefix(scopes[i], "space:") {
			continue
		}
		for _, change := range [][2]string{
			{"authority=" + testMemberDID, "authority=did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"},
			{"action=create", "action=delete"},
			{"manage=create", "manage=update"},
			{"collection=email.atmos.", "collection=app.foreign."},
		} {
			changed := append([]string{}, scopes...)
			changed[i] = strings.ReplaceAll(changed[i], change[0], change[1])
			if ValidateInboxLoginGrant(changed, testMemberDID, "mail") == nil {
				t.Fatalf("accepted changed resource permission: %q", changed[i])
			}
		}
	}
	for _, extra := range []string{"repo:*", "blob:*/*", "transition:generic"} {
		if ValidateInboxLoginGrant(append(append([]string{}, scopes...), extra), testMemberDID, "mail") == nil {
			t.Fatalf("accepted extra permission %q", extra)
		}
	}
}

func TestInboxLoginProvisionsOnlyMailboxAndRetries(t *testing.T) {
	var targets []string
	existing := map[string]bool{}
	createAttempts := map[string]int{}
	failNextCreate := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "DPoP synthetic-access" || r.Header.Get("DPoP") == "" {
			t.Error("setup did not use the shared grant")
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
			createAttempts[space]++
			if failNextCreate {
				failNextCreate = false
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if existing[space] {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"SpaceAlreadyExists"}`)
				return
			}
			existing[space] = true
			targets = append(targets, space)
			_ = json.NewEncoder(w).Encode(map[string]string{"uri": space})
		case "/xrpc/com.atproto.space.getSpace":
			if !existing[space] {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"SpaceNotFound"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": space, "policy": map[string]string{"$type": "com.atproto.memberspace.policy"}})
		case "/xrpc/com.atproto.memberspace.listMembers":
			_, _ = io.WriteString(w, `{"members":[]}`)
		default:
			t.Error("unexpected endpoint", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	scopes, _ := InboxLoginScopes(testMemberDID, "mail")
	manager, store := inboxTestManager(t, scopes, server.URL)
	failNextCreate = true
	if err := manager.EnsureInboxMailbox(t.Context(), "inbox-shared"); err == nil {
		t.Fatal("mail provisioning failure was ignored")
	}
	if err := manager.EnsureInboxMailbox(t.Context(), "inbox-shared"); err != nil {
		t.Fatal(err)
	}
	mailSpace := "at:space/" + testMemberDID + "/email.atmos.mailbox/mail"
	if createAttempts[mailSpace] != 2 {
		t.Fatalf("mailbox create attempts = %d, want failed attempt plus one creation", createAttempts[mailSpace])
	}
	if err := manager.EnsureInboxMailbox(t.Context(), "inbox-shared"); err != nil {
		t.Fatal(err)
	}
	want := []string{"email.atmos.mailbox/mail"}
	if len(targets) != len(want) {
		t.Fatalf("mail login provisioned %v; want only its mailbox", targets)
	}
	for i, suffix := range want {
		if targets[i] != "at:space/"+testMemberDID+"/"+suffix {
			t.Fatalf("created unexpected target %q", targets[i])
		}
	}
	mailOnly, _ := MailboxScopes(testMemberDID, "mail")
	denied, _ := inboxTestManager(t, mailOnly, server.URL)
	if err := denied.EnsureInboxMailbox(t.Context(), "inbox-shared"); !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatalf("mail provisioning bypassed exact resource consent: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("mail login provisioned %v; want only its mailbox", targets)
	}
	if store.deleted || store.session.RefreshToken != "synthetic-refresh" {
		t.Fatal("setup replaced or revoked the shared grant")
	}
}

func TestInboxCallbackRequiresAllResourcesAndVerifiedIdentity(t *testing.T) {
	scopes, _ := InboxLoginScopes(loginMemberDID, "mail")
	missingSetup, _ := MailboxScopes(loginMemberDID, "mail")
	testLoginCallback(t, scopes, missingSetup, "mail", NewInboxLogin)
}

func TestSpacesSupportProbeDoesNotSendCredentialsOrMislabelFailures(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		status               int
		body                 string
		unsupported, allowed bool
	}{
		{"unsupported", 400, `{"error":"UnknownXRPCMethod"}`, true, false},
		{"Tranquil", 400, `{"error":"InvalidRequest","message":"Missing required atproto-proxy header"}`, true, false},
		{"before Spaces, no app view", 400, `{"error":"InvalidRequest","message":"No service configured for com.atproto.space.getSpace"}`, true, false},
		{"other bad request", 400, `{"error":"InvalidRequest","message":"Invalid params"}`, false, false},
		{"auth required", 401, `{"error":"AuthRequired"}`, false, true},
		{"Blacksky space credential required", 401, `{"error":"AuthenticationRequired","message":"space credential required"}`, true, false},
		{"generic authentication required", 401, `{"error":"AuthenticationRequired","message":"authentication required"}`, false, true},
		{"forbidden", 403, `{"error":"Forbidden"}`, false, true},
		{"outage", 503, `{"error":"UnknownXRPCMethod"}`, false, false},
		{"proxy error", 404, `not found`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/xrpc/com.atproto.space.getSpace" || r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" || r.Header.Get("Cookie") != "" {
					t.Errorf("unsafe probe: %s %s %v", r.Method, r.URL.Path, r.Header)
				}
				if r.URL.Query().Get("space") != "at:space/"+testMemberDID+"/email.atmos.mailbox/mail" {
					t.Errorf("wrong Space: %s", r.URL.RawQuery)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			defer server.Close()
			scopes, err := InboxLoginScopes(testMemberDID, "mail")
			if err != nil {
				t.Fatal(err)
			}
			manager, _ := inboxTestManager(t, scopes, server.URL)
			err = manager.CheckSpacesSupport(t.Context())
			if errors.Is(err, spaceprovision.ErrUnsupported) != tc.unsupported || (err == nil) != tc.allowed {
				t.Fatalf("result=%v unsupported=%v allowed=%v", err, tc.unsupported, tc.allowed)
			}
		})
	}
}

func TestSpacesSupportSeesAPDSFromBeforeSpaces(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   error
	}{
		"with Spaces":   {400, `{"error":"InvalidRequest","message":"Missing required key \"space\" at $"}`, nil},
		"before Spaces": {401, `{"error":"AuthMissing","message":"Authentication Required"}`, spaceprovision.ErrUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, r.Method+" "+r.URL.Path)
				if r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" || r.Header.Get("Cookie") != "" {
					t.Errorf("probe sent credentials: %v", r.Header)
				}
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"AuthMissing","message":"Authentication Required"}`))
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			manager, _ := inboxTestManager(t, nil, server.URL)
			if err := manager.CheckSpacesSupport(t.Context()); !errors.Is(err, tc.want) {
				t.Fatalf("result = %v, want %v", err, tc.want)
			}
			if want := []string{"GET /xrpc/com.atproto.space.getSpace", "POST /xrpc/com.atproto.space.authorizeSpaceSync"}; !slices.Equal(calls, want) {
				t.Fatalf("calls = %v", calls)
			}
		})
	}
}

func TestSpacesSupportCachesOnlySuccessfulProbes(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var bodies []*cacheTestBody
			manager, _ := inboxTestManager(t, nil, "http://127.0.0.1:49154")
			now := time.Now()
			manager.now = func() time.Time { return now }
			manager.client.Transport = cacheTestTransport(func(r *http.Request) (*http.Response, error) {
				body := &cacheTestBody{Reader: strings.NewReader(`{"error":"UnknownXRPCMethod"}`)}
				bodies = append(bodies, body)
				return &http.Response{StatusCode: status, Body: body, Request: r}, nil
			})
			success := status == http.StatusOK || status == http.StatusUnauthorized || status == http.StatusForbidden
			for i, elapsed := range []time.Duration{0, 2*time.Minute - time.Nanosecond, time.Nanosecond} {
				now = now.Add(elapsed)
				if err := manager.CheckSpacesSupport(t.Context()); (err == nil) != success {
					t.Fatalf("probe error = %v, want success = %v", err, success)
				}
				want := i + 1
				if success && i > 0 {
					want = i
				}
				if len(bodies) != want {
					t.Fatalf("probes = %d, want %d", len(bodies), want)
				}
			}
			for _, body := range bodies {
				if !body.closed || body.Len() != 0 {
					t.Fatalf("probe body closed = %v, unread bytes = %d", body.closed, body.Len())
				}
			}
		})
	}
}

func TestSpacesSupportBoundsBodyDrain(t *testing.T) {
	manager, _ := inboxTestManager(t, nil, "http://127.0.0.1:49154")
	body := &cacheTestBody{Reader: strings.NewReader(strings.Repeat("x", 128<<10))}
	manager.client.Transport = cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: body, Request: r}, nil
	})
	if err := manager.CheckSpacesSupport(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !body.closed || body.Len() != 64<<10 {
		t.Fatalf("probe body closed = %v, unread bytes = %d", body.closed, body.Len())
	}
}

func TestInboxMailboxSetupWorksWhenBlackskyFailsTheFirstLookup(t *testing.T) {
	const space = "at:space/" + testMemberDID + "/email.atmos.mailbox/mail"
	exists, calls := false, []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		endpoint := strings.TrimPrefix(r.URL.Path, "/xrpc/")
		calls = append(calls, endpoint)
		switch {
		case endpoint == "com.atproto.space.createSpace":
			exists = true
			_ = json.NewEncoder(w).Encode(map[string]string{"space": space})
		case !exists:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"InternalServerError","message":"synthetic"}`)
		case endpoint == "com.atproto.space.getSpace":
			_ = json.NewEncoder(w).Encode(map[string]any{"space": space, "policy": map[string]string{"$type": "com.atproto.memberspace.policy"}})
		default:
			_, _ = io.WriteString(w, `{"members":[]}`)
		}
	}))
	defer server.Close()
	scopes, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	manager, _ := inboxTestManager(t, scopes, server.URL)
	if err := manager.EnsureInboxMailbox(t.Context(), "inbox-shared"); err != nil {
		t.Fatal(err, calls)
	}
	want := []string{"com.atproto.space.getSpace", "com.atproto.space.createSpace", "com.atproto.space.getSpace", "com.atproto.memberspace.listMembers"}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}

func TestInboxMailboxSetupKeepsStatusOfReplyWithoutNonce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	scopes, err := allAppsInboxScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	manager, _ := inboxTestManager(t, scopes, server.URL)
	err = manager.EnsureInboxMailbox(t.Context(), "inbox-shared")
	var status interface{ HTTPStatus() int }
	if !errors.As(err, &status) || status.HTTPStatus() != http.StatusBadGateway {
		t.Fatalf("gateway failure lost its HTTP status: %v", err)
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
		if validInboxCalendarRequest(req, tc.endpoint, testMemberDID, "primary", calendar.SpaceType) {
			t.Fatalf("private calendar view accepted public request: %s", tc.endpoint)
		}
	}
}

func TestInboxCalendarWriteViewCannotReachMailOrManageMembers(t *testing.T) {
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
		accepted := validInboxCalendarRequest(req, endpoint, testMemberDID, "primary", calendar.SpaceType)
		if accepted != (change[0] == "") {
			t.Fatalf("write boundary accepted=%t change=%v", accepted, change)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.simplespace.addMember", strings.NewReader(`{}`))
	if validInboxCalendarRequest(req, "com.atproto.simplespace.addMember", testMemberDID, "primary", calendar.SpaceType) {
		t.Fatal("calendar view granted membership management")
	}
}
