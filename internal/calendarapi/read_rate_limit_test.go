package calendarapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
)

type calendarReadRefusal struct{}

func (calendarReadRefusal) Error() string {
	return "private upstream refusal https://secret.example/path"
}
func (calendarReadRefusal) HTTPStatus() int        { return 429 }
func (calendarReadRefusal) RetryAfterSeconds() int { return 120 }

type readConsent struct {
	*calendarinvite.Coordinator
	mode, space, member string
}

func (c readConsent) ExistingAcceptedInvitation(context.Context) (calendarinvite.Invitation, error) {
	return calendarinvite.Invitation{Token: "accepted"}, nil
}
func (c readConsent) WithOngoingMemberAuthorization(_ context.Context, _ string, _ string, action func(calendarinvite.Acceptance, *oauthclient.SessionDoer) error) error {
	if c.mode == "authorization" {
		return calendarReadRefusal{}
	}
	return action(calendarinvite.Acceptance{SpaceURI: c.space, MemberDID: c.member, Role: "viewer"}, &oauthclient.SessionDoer{})
}
func (readConsent) RetireExpiredInvitations(context.Context) error                  { return nil }
func (readConsent) RetireExpiredInvitationsWithoutMembership(context.Context) error { return nil }

type readACL struct {
	provider *sourceAPITestProvider
	mode     string
}

func (d readACL) Do(_ context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	if endpoint == "com.atproto.space.getSpace" {
		return sourceAPIACLDoer{provider: d.provider}.Do(r.Context(), r, endpoint)
	}
	if d.mode == "acl" {
		response := sourceAPIResponse(r, 429, "application/json", []byte(`{"message":"private upstream refusal"}`))
		response.Header.Set("Retry-After", "120")
		return response, nil
	}
	return sourceAPIResponse(r, 200, "application/json", []byte(`{"members":[]}`)), nil
}

func TestSharedCalendarHandlerKeepsRateLimitsAndDenials(t *testing.T) {
	const member = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	for _, mode := range []string{"acl", "authorization", "denied"} {
		for _, owner := range []bool{true, false} {
			if mode == "denied" && owner {
				continue
			}
			name := mode + "/member"
			if owner {
				name = mode + "/owner"
			}
			t.Run(name, func(t *testing.T) {
				provider := newSourceAPITestProvider(t, sourceAPITestActor)
				provider.target.SpaceURI = "at://" + sourceAPITestActor + "/space/" + calendar.SpaceType + "/shared"
				provider.target.Epoch = officialspaces.CalendarPinnedEpoch
				provider.records[calendar.PolicyCollection+"/policy-one"] = json.RawMessage(`{"$type":"` + calendar.PolicyCollection + `","payload":{"id":"policy-one","members":[{"did":"` + sourceAPITestActor + `","role":"owner"},{"did":"` + member + `","role":"viewer"}]}}`)
				provider.records[calendar.RevisionCollection+"/revision-one"] = json.RawMessage(`{"$type":"` + calendar.RevisionCollection + `","payload":{"id":"revision-one","policy":"policy-one","accepted":[],"event":{"id":"event-one","uid":"event-one@example.test","title":"Synthetic event","description":"Synthetic description","start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT1H","showWithoutTime":false,"status":"confirmed"}}}`)
				source := sourceAPIProviderSource{provider: provider}
				client, err := officialspaces.NewCalendar(officialspaces.Config{Origin: provider.target.Origin, SpaceAuthorityDID: sourceAPITestActor, RepoDID: sourceAPITestActor, SpaceKey: "shared", Epoch: provider.target.Epoch, RepoSigningKeys: sourceAPIKeyResolver{provider: provider}, ApplicationRecordValidator: calendarstate.ValidateCreate}, source, source)
				if err != nil {
					t.Fatal(err)
				}
				snapshot, err := client.ReadSourceAuthenticatedRepository(t.Context())
				if err != nil {
					t.Fatalf("fixture read: %v", err)
				}
				if _, err := calendarstate.Recover(snapshot); err != nil {
					t.Fatalf("fixture state: %v", err)
				}
				membership, err := calendarmembership.New(calendarmembership.Config{Origin: provider.target.Origin, SpaceURI: provider.target.SpaceURI, Epoch: provider.target.Epoch}, readACL{provider: provider, mode: mode})
				if err != nil {
					t.Fatal(err)
				}
				backend := &CanonicalBackend{ownerDID: sourceAPITestActor, memberDID: member, spaceURI: provider.target.SpaceURI, calendarID: CalendarID(provider.target.SpaceURI), owner: client, membership: membership, ownerLock: new(sync.Mutex), consent: readConsent{mode: mode, space: provider.target.SpaceURI, member: member}}
				public, key, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				cfg := AssertionConfig{Issuer: "https://inbox.example", Audience: CalendarAudience, CalendarID: backend.calendarID, SpaceURI: backend.spaceURI, OwnerDID: sourceAPITestActor, OwnerProfileID: "owner-profile", MemberDID: member, MemberProfileID: "member-profile", Epoch: provider.target.Epoch}
				handler, err := NewHandler(cfg, public, backend, nil)
				if err != nil {
					t.Fatal(err)
				}
				actor, profile := member, cfg.MemberProfileID
				if owner {
					actor, profile = sourceAPITestActor, cfg.OwnerProfileID
				}
				path := "/calendar/api/v1/calendars"
				digest := sha256.Sum256(nil)
				now := time.Now()
				claims := ActorClaims{CalendarID: cfg.CalendarID, SpaceURI: cfg.SpaceURI, OwnerDID: cfg.OwnerDID, Epoch: cfg.Epoch, ProfileID: profile, Method: http.MethodGet, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: cfg.Issuer, Subject: actor, Audience: jwt.ClaimStrings{cfg.Audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: "synthetic-calendar-read-001"}}
				token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(key)
				if err != nil {
					t.Fatal(err)
				}
				for attempt := 0; attempt < 2; attempt++ {
					r := httptest.NewRequest(http.MethodGet, path, nil)
					r.Header.Set("Authorization", "Bearer "+token)
					w := httptest.NewRecorder()
					handler.ServeHTTP(w, r)
					want := 429
					if mode == "denied" {
						want = 403
					}
					if w.Code != want || want == 429 && w.Header().Get("Retry-After") != "120" {
						t.Errorf("status=%d Retry-After=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
					}
					if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "secret.example") {
						t.Error("private provider error escaped")
					}
				}
			})
		}
	}
}
