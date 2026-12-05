package oauthclient

import (
	"context"
	"encoding/json"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCalendarAuthorizationChecksLiveMemberBeforeAction(t *testing.T) {
	for _, body := range []string{
		`{"did":"` + testMemberDID + `","handle":"member.example","active":true}`,
		`{"did":"` + calendarAuthorityDID + `","handle":"member.example","active":true}`,
		`{"did":"` + testMemberDID + `","handle":"member.example","active":false}`,
		`{"did":"` + testMemberDID + `","handle":"member.example"}`,
		`{"did":"` + testMemberDID + `","handle":"member.example","active":true,"status":"deactivated"}`,
		`{"did":"` + testMemberDID + `","handle":"member.example","active":true,"did":"` + calendarAuthorityDID + `"}`,
		`{"DID":"` + testMemberDID + `","handle":"member.example","active":true}`,
		"denied", "delegation denied", "substituted session",
	} {
		t.Run(body, func(t *testing.T) {
			scopes, _ := CalendarScopes(calendarAuthorityDID, "shared", false)
			reads, delegations := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("DPoP-Nonce", "synthetic-live-nonce")
				switch r.URL.Path {
				case "/oauth/token":
					json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-access", "refresh_token": "synthetic-refresh"})
				case "/xrpc/com.atproto.server.getSession":
					reads++
					if r.Header.Get("DPoP") == "" {
						t.Error("missing live DPoP")
					}
					if body == "denied" {
						w.WriteHeader(403)
					}
					liveBody := body
					if body == "delegation denied" || body == "substituted session" {
						liveBody = `{"did":"` + testMemberDID + `","handle":"member.example","active":true}`
					}
					w.Write([]byte(liveBody))
				case "/xrpc/com.atproto.space.getDelegationToken":
					delegations++
					if r.URL.Query().Get("space") != "at:space/"+calendarAuthorityDID+"/email.atmos.calendarPrototype/shared" {
						t.Error("foreign delegation target")
					}
					if body == "delegation denied" {
						w.WriteHeader(403)
						return
					}
					json.NewEncoder(w).Encode(map[string]string{"token": calendarDelegation})
				default:
					t.Error("unexpected live authorization request")
				}
			}))
			defer server.Close()
			store, _, _ := calendarSessionVault(t)
			manager, err := NewCalendar(calendarSessionConfig(testMemberDID, server.URL), store)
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
			if body == "substituted session" {
				manager.app.Store = substitutedSessionStore{store}
			}
			target := CalendarAuthorization{SpaceURI: "at://" + calendarAuthorityDID + "/space/email.atmos.calendarPrototype/shared", MemberDID: testMemberDID, MemberOrigin: server.URL}
			actions := 0
			err = manager.WithCalendarAuthorization(t.Context(), id, target, func() error { actions++; return nil })
			if body == `{"did":"`+testMemberDID+`","handle":"member.example","active":true}` {
				if err != nil || actions != 1 || delegations != 1 {
					t.Fatalf("live member did not reach action: %v", err)
				}
			} else if err == nil || actions != 0 {
				t.Fatal("invalid live authorization reached action")
			}
			expectedReads := 1
			if body == "substituted session" {
				expectedReads = 0
			}
			if reads != expectedReads {
				t.Fatal("unexpected live identity checks")
			}
			target.SpaceURI = strings.Replace(target.SpaceURI, "shared", "other", 1)
			if manager.WithCalendarAuthorization(t.Context(), id, target, func() error { t.Fatal("foreign target reached action"); return nil }) == nil || reads != expectedReads {
				t.Fatal("foreign target reached provider")
			}
		})
	}
}

func TestWithCalendarSessionHoldsTheValidatedLeaseThroughAction(t *testing.T) {
	scopes, _ := CalendarScopes(calendarAuthorityDID, "shared", false)
	reads, delegations := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("DPoP-Nonce", "synthetic-live-nonce")
		switch r.URL.Path {
		case "/oauth/token":
			json.NewEncoder(w).Encode(map[string]string{"sub": testMemberDID, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-access", "refresh_token": "synthetic-refresh"})
		case "/xrpc/com.atproto.server.getSession":
			reads++
			json.NewEncoder(w).Encode(map[string]any{"did": testMemberDID, "handle": "member.example", "active": true})
		case "/xrpc/com.atproto.space.getDelegationToken":
			delegations++
			json.NewEncoder(w).Encode(map[string]string{"token": calendarDelegation})
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer server.Close()
	store, _, _ := calendarSessionVault(t)
	manager, err := NewCalendar(calendarSessionConfig(testMemberDID, server.URL), store)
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
	target := CalendarAuthorization{SpaceURI: "at://" + calendarAuthorityDID + "/space/email.atmos.calendarPrototype/shared", MemberDID: testMemberDID, MemberOrigin: server.URL}
	actions := 0
	err = manager.WithCalendarSession(t.Context(), id, target, func(doer *SessionDoer) error {
		if doer == nil {
			t.Fatal("validated session lease not passed to action")
		}
		actions++
		return nil
	})
	if err != nil || actions != 1 || reads != 1 || delegations != 1 {
		t.Fatalf("action=%d live reads=%d delegations=%d err=%v", actions, reads, delegations, err)
	}
}

type substitutedSessionStore struct{ oauth.ClientAuthStore }

func (s substitutedSessionStore) GetSession(ctx context.Context, did syntax.DID, id string) (*oauth.ClientSessionData, error) {
	data, err := s.ClientAuthStore.GetSession(ctx, did, id)
	if err != nil {
		return nil, err
	}
	copy := *data
	copy.SessionID = "substituted-session"
	return &copy, nil
}
