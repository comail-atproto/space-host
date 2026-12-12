package calendarapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/communitycalendar"
	"github.com/golang-jwt/jwt/v5"
)

type backendStub struct {
	reads, rebuilds, creates, shares, revokes, cleanups int
	cleanupErr                                          error
	eventsJSON                                          string
	rsvpRequest                                         map[string]any
	rsvps                                               int
	privateUpdates                                      int
	privateRequest                                      PersonalUpdateRequest
	sourceReads, sourceWrites                           int
	sourceRequest                                       SourcePreferenceRequest
	subscriptions                                       int
	subscriptionRequest                                 PublicSubscriptionRequest
	publicRSVPs, publicPublishes                        int
	publicRSVPRequest                                   PublicRSVPRequest
	publicPublishRequest                                PublicPublishRequest
	publicWriteErr                                      error
	createRequest                                       CreateRequest
}

func (b *backendStub) RetireExpiredConsent(ctx context.Context) error {
	b.cleanups++
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 5*time.Second {
		return errors.New("cleanup lacks its request budget")
	}
	return b.cleanupErr
}

type authorizationStub struct {
	profile, requestID string
	starts             int
}

func TestKnownPathRejectsNestedEventOperations(t *testing.T) {
	for _, path := range []string{"/calendar/api/v1/events/event-one/personal/rsvp", "/calendar/api/v1/events/event-one/rsvp/personal", "/calendar/api/v1/events/event-one/personal/personal"} {
		if KnownPath(path) {
			t.Fatal("nested event operation accepted", path)
		}
	}
	for _, path := range []string{"/calendar/api/v1/events/event-one/personal", "/calendar/api/v1/events/event-one/rsvp", "/calendar/api/v1/personal/start", "/calendar/api/v1/sources", "/calendar/api/v1/sources/atmo", "/calendar/api/v1/sources/start", "/calendar/api/v1/subscriptions", "/calendar/api/v1/public/start"} {
		if !KnownPath(path) {
			t.Fatal("configured event operation rejected", path)
		}
	}
}

func (s *authorizationStub) StartAuthorization(_ context.Context, _ Actor, profile, requestID string) (AuthorizationResult, error) {
	s.profile, s.requestID = profile, requestID
	s.starts++
	return AuthorizationResult{Status: "authorization_required", Ticket: "opaque-ticket"}, nil
}

func (b *backendStub) Calendars(_ context.Context, actor Actor) (CalendarList, error) {
	b.reads++
	return CalendarList{Calendars: []Calendar{{ID: "cal_test", Name: "Shared calendar", Source: "atproto-space", MyRole: "viewer"}}}, nil
}
func (b *backendStub) Events(context.Context, Actor, time.Time, time.Time) (EventList, error) {
	if b.eventsJSON != "" {
		var result EventList
		err := json.Unmarshal([]byte(b.eventsJSON), &result)
		return result, err
	}
	return EventList{Events: []Event{}}, nil
}
func (b *backendStub) CreateEvent(_ context.Context, _ Actor, request CreateRequest) (Event, error) {
	b.creates++
	b.createRequest = request
	return Event{ID: "event_1", Title: request.Event["title"].(string)}, nil
}
func (b *backendStub) Subscribe(_ context.Context, _ Actor, request PublicSubscriptionRequest) (Event, error) {
	b.subscriptions++
	b.subscriptionRequest = request
	return Event{ID: "linked-event", UID: request.Source.URI}, nil
}
func (b *backendStub) PublicRSVP(_ context.Context, _ Actor, request PublicRSVPRequest) (communitycalendar.WriteResult, error) {
	b.publicRSVPs++
	b.publicRSVPRequest = request
	if b.publicWriteErr != nil {
		return communitycalendar.WriteResult{}, b.publicWriteErr
	}
	return communitycalendar.WriteResult{URI: "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.rsvp/3m3z2a2b3c4d5", CID: request.EventCID}, nil
}
func (b *backendStub) PublishPublic(_ context.Context, _ Actor, request PublicPublishRequest) (communitycalendar.WriteResult, error) {
	b.publicPublishes++
	b.publicPublishRequest = request
	return communitycalendar.WriteResult{URI: "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5", CID: "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil
}
func (b *backendStub) Share(context.Context, Actor, ShareRequest) (ShareResult, error) {
	b.shares++
	return ShareResult{Status: "consent_required"}, nil
}
func (b *backendStub) Revoke(context.Context, Actor, RevokeRequest) (ShareResult, error) {
	b.revokes++
	return ShareResult{Status: "revoked"}, nil
}
func (*backendStub) Update(context.Context, Actor, string, UpdateRequest) (Event, error) {
	return Event{}, nil
}
func (b *backendStub) UpdatePrivate(_ context.Context, _ Actor, _ string, request PersonalUpdateRequest) (Event, error) {
	b.privateUpdates++
	b.privateRequest = request
	return Event{}, nil
}
func (b *backendStub) RSVP(_ context.Context, _ Actor, _ string, request RSVPRequest) (Event, error) {
	b.rsvps++
	encoded, _ := json.Marshal(request)
	_ = json.Unmarshal(encoded, &b.rsvpRequest)
	return Event{}, nil
}
func (*backendStub) Cancel(context.Context, Actor, string, CancelRequest) (Event, error) {
	return Event{}, nil
}
func (b *backendStub) Rebuild(context.Context, Actor) (RebuildResult, error) {
	b.rebuilds++
	return RebuildResult{}, nil
}

func (b *backendStub) Sources(_ context.Context, actor Actor) (SourcePreferencesResult, error) {
	b.sourceReads++
	return SourcePreferencesResult{ActorDID: actor.DID, State: "source-state-" + strings.Repeat("a", 64), Sources: []SourcePreference{{ID: "atmo", Type: "atproto-community-calendar", ActorDID: actor.DID, IncludeHosted: true, Statuses: []string{"going", "interested"}, Enabled: true}}}, nil
}

func (b *backendStub) UpdateSources(_ context.Context, _ Actor, request SourcePreferenceRequest) (SourcePreferencesResult, error) {
	b.sourceWrites++
	b.sourceRequest = request
	enabled := request.Enabled != nil && *request.Enabled
	return SourcePreferencesResult{ActorDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", State: "source-state-" + strings.Repeat("b", 64), Sources: []SourcePreference{{ID: "atmo", Type: "atproto-community-calendar", ActorDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", IncludeHosted: true, Statuses: []string{"going", "interested"}, Enabled: enabled}}}, nil
}

func TestHandlerVerifiesBoundAssertionBeforeBackend(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	cfg := AssertionConfig{
		Issuer: "https://inbox.example", Audience: CalendarAudience, CalendarID: "cal_test",
		SpaceURI: "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.calendarPrototype/shared",
		OwnerDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", OwnerProfileID: "owner-profile",
		MemberDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", MemberProfileID: "member-profile",
		Epoch: "spaces-alpha-20261001-calendar-prototype-v1",
	}
	backend := &backendStub{}
	starter := &authorizationStub{}
	handler, err := NewHandler(cfg, public, backend, starter)
	if err != nil {
		t.Fatal(err)
	}
	handler.now = func() time.Time { return now }
	path := "/calendar/api/v1/calendars"
	newToken := func(actor Actor, method, target string, body []byte) string {
		digest := sha256.Sum256(body)
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, ActorClaims{
			CalendarID: cfg.CalendarID, SpaceURI: cfg.SpaceURI, OwnerDID: cfg.OwnerDID, Epoch: cfg.Epoch,
			ProfileID: actor.ProfileID, Method: method, RequestTarget: target, BodySHA256: hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: cfg.Issuer, Subject: actor.DID, Audience: jwt.ClaimStrings{cfg.Audience},
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), IssuedAt: jwt.NewNumericDate(now), ID: "0123456789abcdef0123456789abcdef",
			},
		}).SignedString(private)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	member := Actor{DID: cfg.MemberDID, ProfileID: cfg.MemberProfileID}
	owner := Actor{DID: cfg.OwnerDID, ProfileID: cfg.OwnerProfileID, Owner: true}
	requestFor := func(actor Actor, method, target string, body []byte, signedTarget string, signedBody []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, bytesReader(body))
		token := newToken(actor, method, signedTarget, signedBody)
		if _, verifyErr := VerifyActorAssertion(token, public, cfg, method, signedTarget, signedBody, now); verifyErr != nil {
			t.Fatalf("test assertion invalid: %v", verifyErr)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if method != http.MethodGet {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	request := func(method, target string, body []byte, signedTarget string, signedBody []byte) *httptest.ResponseRecorder {
		return requestFor(member, method, target, body, signedTarget, signedBody)
	}
	t.Run("serves current calendar list", func(t *testing.T) {
		w := request(http.MethodGet, path, nil, path, nil)
		if w.Code != http.StatusOK || backend.reads != 1 || backend.cleanups != 1 {
			t.Fatalf("status=%d reads=%d body=%s", w.Code, backend.reads, w.Body.String())
		}
		var got CalendarList
		if json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Calendars) != 1 || got.Calendars[0].MyRole != "viewer" {
			t.Fatal("calendar DTO did not preserve the role")
		}
	})
	t.Run("serves and updates one actor-bound native source", func(t *testing.T) {
		path := "/calendar/api/v1/sources"
		got := request(http.MethodGet, path, nil, path, nil)
		if got.Code != http.StatusOK || backend.sourceReads != 1 {
			t.Fatalf("source list failed: %d %s", got.Code, got.Body.String())
		}
		var list SourcePreferencesResult
		if json.Unmarshal(got.Body.Bytes(), &list) != nil || list.ActorDID != cfg.MemberDID || len(list.Sources) != 1 || list.Sources[0].ID != "atmo" || list.Sources[0].Type != "atproto-community-calendar" || !list.Sources[0].IncludeHosted || len(list.Sources[0].Statuses) != 2 || list.Sources[0].Statuses[0] != "going" || !list.Sources[0].Enabled {
			t.Fatalf("source list contract changed: %s", got.Body.String())
		}
		path = "/calendar/api/v1/sources/atmo"
		body := []byte(`{"requestId":"source-update-request-1","baseState":"source-state-` + strings.Repeat("a", 64) + `","enabled":false}`)
		got = request(http.MethodPut, path, body, path, body)
		if got.Code != http.StatusOK || backend.sourceWrites != 1 || backend.sourceRequest.RequestID != "source-update-request-1" || backend.sourceRequest.Enabled == nil || *backend.sourceRequest.Enabled {
			t.Fatalf("source update failed: %d calls=%d body=%s", got.Code, backend.sourceWrites, got.Body.String())
		}
		for _, invalid := range []string{`{"requestId":"source-update-request-2","baseState":"source-state-` + strings.Repeat("a", 64) + `","enabled":false,"actorDid":"did:plc:cccccccccccccccccccccccc"}`, `{"requestId":"source-update-request-2","baseState":"source-state-` + strings.Repeat("a", 64) + `"}`} {
			before := backend.sourceWrites
			got = request(http.MethodPut, path, []byte(invalid), path, []byte(invalid))
			if got.Code != http.StatusBadRequest || backend.sourceWrites != before {
				t.Fatalf("invalid source request reached backend: %d calls=%d", got.Code, backend.sourceWrites)
			}
		}
	})
	t.Run("source start selects only the signed member profile", func(t *testing.T) {
		body := []byte(`{"requestId":"source-start-request-1"}`)
		path := "/calendar/api/v1/sources/start"
		got := request(http.MethodPost, path, body, path, body)
		if got.Code != http.StatusAccepted || starter.profile != "member-source" || starter.requestID != "source-start-request-1" {
			t.Fatalf("source authorization start did not bind actor profile: %d %+v", got.Code, starter)
		}
	})
	t.Run("metadata requires an exact signed opt-in", func(t *testing.T) {
		backend.eventsJSON = `{"events":[{"id":"event_1"}],"metadata":{"event_1":{"created":"2026-10-09T03:00:00Z","updated":"2026-10-09T03:02:00Z","sequence":1,"publicSource":{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}`
		defer func() { backend.eventsJSON = "" }()
		base := "/calendar/api/v1/events"
		ordinary := request(http.MethodGet, base, nil, base, nil)
		if ordinary.Code != http.StatusOK || bytes.Contains(ordinary.Body.Bytes(), []byte(`"metadata"`)) {
			t.Fatalf("ordinary UI response changed: %d %s", ordinary.Code, ordinary.Body.String())
		}
		target := base + "?includeMetadata=true"
		included := request(http.MethodGet, target, nil, target, nil)
		if included.Code != http.StatusOK || !bytes.Contains(included.Body.Bytes(), []byte(`"sequence":1`)) || !bytes.Contains(included.Body.Bytes(), []byte(`"cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`)) {
			t.Fatalf("canonical metadata not returned: %d %s", included.Code, included.Body.String())
		}
		if got := request(http.MethodGet, target, nil, base, nil); got.Code != http.StatusUnauthorized {
			t.Fatal("metadata query escaped the signed request target")
		}
		for _, query := range []string{"&", "includeMetadata=false", "includeMetadata=true&includeMetadata=true", "includeMetadata=true&unknown=1", "includeMetadata=true&after=2026-10-01T00:00:00Z"} {
			target := base + "?" + query
			if got := request(http.MethodGet, target, nil, target, nil); got.Code != http.StatusBadRequest {
				t.Fatalf("invalid metadata query accepted: %s", query)
			}
		}
	})
	t.Run("unconfirmed cleanup does not deny an active calendar read", func(t *testing.T) {
		before := backend.cleanups
		backend.cleanupErr = errors.New("synthetic private grant failure")
		defer func() { backend.cleanupErr = nil }()
		w := request(http.MethodGet, path, nil, path, nil)
		if w.Code != http.StatusOK || backend.cleanups != before+1 || bytes.Contains(w.Body.Bytes(), []byte("private grant")) {
			t.Fatal("cleanup failure denied the calendar or leaked private errors")
		}
	})
	t.Run("rebuild requires an empty JSON object", func(t *testing.T) {
		for _, body := range []string{`null`, `{"unexpected":true}`} {
			before := backend.rebuilds
			w := request(http.MethodPost, "/calendar/api/v1/rebuild", []byte(body), "/calendar/api/v1/rebuild", []byte(body))
			if w.Code != http.StatusBadRequest || backend.rebuilds != before {
				t.Fatalf("invalid rebuild body reached backend: status=%d rebuilds=%d", w.Code, backend.rebuilds)
			}
		}
	})
	t.Run("member consent start returns only an opaque ticket", func(t *testing.T) {
		starts := starter.starts
		body := []byte(`{"requestId":"request-0000000001"}`)
		path := "/calendar/api/v1/member/consent/start"
		w := request(http.MethodPost, path, body, path, body)
		if w.Code != http.StatusAccepted || starter.starts != starts+1 || starter.profile != "member-calendar" || starter.requestID != "request-0000000001" {
			t.Fatalf("status=%d starter=%+v body=%s", w.Code, starter, w.Body.String())
		}
		var result AuthorizationResult
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Status != "authorization_required" || result.Ticket != "opaque-ticket" {
			t.Fatalf("authorization result = %s", w.Body.String())
		}
	})
	t.Run("supports canonical first-event create route", func(t *testing.T) {
		body := []byte(`{"requestId":"request-create-event","event":{"title":"Synthetic","description":"","start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT1H","showWithoutTime":false}}`)
		w := request(http.MethodPost, "/calendar/api/v1/events", body, "/calendar/api/v1/events", body)
		if w.Code != http.StatusOK || backend.creates != 1 || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("create route failed: status=%d creates=%d body=%s", w.Code, backend.creates, w.Body.String())
		}
		body = []byte(`{"requestId":"request-create-event-location","event":{"title":"Synthetic","description":"","start":"2030-03-04T10:00:00","timeZone":"America/New_York","duration":"PT1H","showWithoutTime":false,"location":{"name":"Synthetic Hall","latitude":"47.6","longitude":"-122.3"}}}`)
		w = request(http.MethodPost, "/calendar/api/v1/events", body, "/calendar/api/v1/events", body)
		location, _ := backend.createRequest.Event["location"].(map[string]any)
		if w.Code != http.StatusOK || backend.creates != 2 || location["name"] != "Synthetic Hall" || location["latitude"] != "47.6" {
			t.Fatalf("create route lost the location: status=%d request=%v", w.Code, backend.createRequest.Event)
		}
	})
	t.Run("subscribes only an exact public source reference", func(t *testing.T) {
		body := []byte(`{"requestId":"subscribe-public-event-1","source":{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`)
		path := "/calendar/api/v1/subscriptions"
		w := requestFor(owner, http.MethodPost, path, body, path, body)
		if w.Code != http.StatusOK || backend.subscriptions != 1 || backend.subscriptionRequest.Source.URI == "" {
			t.Fatalf("subscription route failed: status=%d calls=%d body=%s", w.Code, backend.subscriptions, w.Body.String())
		}
		invalid := []byte(`{"requestId":"subscribe-public-event-2","source":{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/app.bsky.feed.post/3m3z2a2b3c4d5","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`)
		w = requestFor(owner, http.MethodPost, path, invalid, path, invalid)
		if w.Code != http.StatusBadRequest || backend.subscriptions != 1 {
			t.Fatal("invalid public source reached backend", w.Code, backend.subscriptions)
		}
		if w = request(http.MethodPost, path, body, path, body); w.Code != http.StatusForbidden || backend.subscriptions != 1 {
			t.Fatal("member subscription reached backend", w.Code, backend.subscriptions)
		}
		readable := []byte(`{"requestId":"subscribe-public-event-3","source":{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/ats26-commons","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`)
		w = requestFor(owner, http.MethodPost, path, readable, path, readable)
		if w.Code != http.StatusOK || backend.subscriptions != 2 || backend.subscriptionRequest.Source.URI != "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/ats26-commons" {
			t.Fatalf("readable record key subscription failed: status=%d calls=%d body=%s", w.Code, backend.subscriptions, w.Body.String())
		}
		for _, uri := range []string{
			"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/..",
			"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/",
			"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.rsvp/ats26-commons",
		} {
			invalidKey := []byte(`{"requestId":"subscribe-public-event-4","source":{"uri":"` + uri + `","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`)
			w = requestFor(owner, http.MethodPost, path, invalidKey, path, invalidKey)
			if w.Code != http.StatusBadRequest || backend.subscriptions != 2 {
				t.Fatalf("invalid record key %q subscription reached backend: status=%d calls=%d", uri, w.Code, backend.subscriptions)
			}
		}
	})
	t.Run("publishes only explicit public calendar actions", func(t *testing.T) {
		rsvpPath := "/calendar/api/v1/public/rsvps"
		rsvp := []byte(`{"requestId":"public-rsvp-request-1","eventUri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","eventCid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expectedRsvpCid":null,"status":"interested"}`)
		got := requestFor(owner, http.MethodPost, rsvpPath, rsvp, rsvpPath, rsvp)
		if got.Code != http.StatusOK || backend.publicRSVPs != 1 || backend.publicRSVPRequest.Status != "interested" || !backend.publicRSVPRequest.ExpectedRSVPCID.Set || backend.publicRSVPRequest.ExpectedRSVPCID.CID != "" {
			t.Fatalf("public RSVP failed: %d calls=%d body=%s", got.Code, backend.publicRSVPs, got.Body.String())
		}
		publishPath := "/calendar/api/v1/public/events"
		publish := []byte(`{"requestId":"public-publish-request-1","name":"Public meeting","description":"Explicitly public","startsAt":"2030-03-04T15:00:00Z","endsAt":"2030-03-04T16:00:00Z"}`)
		got = requestFor(owner, http.MethodPost, publishPath, publish, publishPath, publish)
		if got.Code != http.StatusOK || backend.publicPublishes != 1 || backend.publicPublishRequest.Name != "Public meeting" {
			t.Fatalf("public event publish failed: %d calls=%d body=%s", got.Code, backend.publicPublishes, got.Body.String())
		}
		if backend.publicPublishRequest.Location != nil {
			t.Fatal("a publish request without a location gained one")
		}
		located := []byte(`{"requestId":"public-publish-request-2","name":"Public meeting","startsAt":"2030-03-04T15:00:00Z","location":{"name":"Synthetic Hall","latitude":"47.6","longitude":"-122.3","source":"urn:atgeo:synthetic:node:42"}}`)
		got = requestFor(owner, http.MethodPost, publishPath, located, publishPath, located)
		want := Location{Name: "Synthetic Hall", Latitude: "47.6", Longitude: "-122.3", Source: "urn:atgeo:synthetic:node:42"}
		if got.Code != http.StatusOK || backend.publicPublishes != 2 || backend.publicPublishRequest.Location == nil || *backend.publicPublishRequest.Location != want {
			t.Fatalf("public event location was not passed on: %d calls=%d request=%+v", got.Code, backend.publicPublishes, backend.publicPublishRequest)
		}
		for _, location := range []string{
			`{"name":"Synthetic Hall","address":"Somewhere"}`,
			`{"name":"Synthetic Hall","latitude":"47.6"}`,
			`{"name":"Synthetic Hall","latitude":47.6,"longitude":-122.3}`,
			`{"name":"Synthetic Hall","latitude":"147.6","longitude":"-122.3"}`,
			`{"name":"Synthetic\nHall"}`,
			`{"name":"Synthetic Hall","source":"urn:atgeo:synthetic:node:42"}`,
			`{"name":""}`,
			`"Synthetic Hall"`,
			`null`,
		} {
			invalid := []byte(`{"requestId":"public-publish-request-3","name":"Public meeting","startsAt":"2030-03-04T15:00:00Z","location":` + location + `}`)
			got = requestFor(owner, http.MethodPost, publishPath, invalid, publishPath, invalid)
			if got.Code != http.StatusBadRequest || backend.publicPublishes != 2 {
				t.Fatalf("invalid public location %s reached writer: %d", location, got.Code)
			}
		}
		for _, invalid := range [][]byte{
			[]byte(`{"requestId":"public-rsvp-request-2","eventUri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","eventCid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expectedRsvpCid":null,"status":"declined"}`),
			[]byte(`{"requestId":"public-rsvp-request-2","eventUri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","eventCid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"going"}`),
			[]byte(`{"requestId":"public-rsvp-request-2","eventUri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","eventCid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expectedRsvpCid":"not-a-cid","status":"going"}`),
		} {
			got = requestFor(owner, http.MethodPost, rsvpPath, invalid, rsvpPath, invalid)
			if got.Code != http.StatusBadRequest || backend.publicRSVPs != 1 {
				t.Fatal("invalid public RSVP reached writer", got.Code, backend.publicRSVPs)
			}
		}
		readableRSVP := []byte(`{"requestId":"public-rsvp-request-9","eventUri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/ats26-commons","eventCid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expectedRsvpCid":null,"status":"going"}`)
		got = requestFor(owner, http.MethodPost, rsvpPath, readableRSVP, rsvpPath, readableRSVP)
		if got.Code != http.StatusOK || backend.publicRSVPs != 2 || backend.publicRSVPRequest.EventURI != "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/ats26-commons" {
			t.Fatalf("readable record key RSVP failed: %d calls=%d body=%s", got.Code, backend.publicRSVPs, got.Body.String())
		}
		for _, uri := range []string{
			"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/..",
			"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.rsvp/ats26-commons",
		} {
			invalidKey := []byte(`{"requestId":"public-rsvp-request-8","eventUri":"` + uri + `","eventCid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expectedRsvpCid":null,"status":"going"}`)
			got = requestFor(owner, http.MethodPost, rsvpPath, invalidKey, rsvpPath, invalidKey)
			if got.Code != http.StatusBadRequest || backend.publicRSVPs != 2 {
				t.Fatalf("invalid record key %q RSVP reached writer: %d calls=%d", uri, got.Code, backend.publicRSVPs)
			}
		}
		beforeRSVP, beforePublish := backend.publicRSVPs, backend.publicPublishes
		if denied := request(http.MethodPost, rsvpPath, rsvp, rsvpPath, rsvp); denied.Code != http.StatusForbidden || backend.publicRSVPs != beforeRSVP {
			t.Fatalf("member public RSVP reached writer: status=%d calls=%d", denied.Code, backend.publicRSVPs)
		}
		if denied := request(http.MethodPost, publishPath, publish, publishPath, publish); denied.Code != http.StatusForbidden || backend.publicPublishes != beforePublish {
			t.Fatalf("member public publish reached writer: status=%d calls=%d", denied.Code, backend.publicPublishes)
		}
		if denied := requestFor(owner, http.MethodPost, rsvpPath+"?unexpected=1", rsvp, rsvpPath+"?unexpected=1", rsvp); denied.Code != http.StatusBadRequest || backend.publicRSVPs != beforeRSVP {
			t.Fatalf("public RSVP query failure reached writer: status=%d calls=%d", denied.Code, backend.publicRSVPs)
		}
	})
	t.Run("public actions start only the owner public profile", func(t *testing.T) {
		path := "/calendar/api/v1/public/start"
		body := []byte(`{"requestId":"public-consent-request-1"}`)
		before := starter.starts
		got := requestFor(owner, http.MethodPost, path, body, path, body)
		if got.Code != http.StatusAccepted || starter.starts != before+1 || starter.profile != "owner-public" || starter.requestID != "public-consent-request-1" {
			t.Fatalf("public consent start = %d %+v %s", got.Code, starter, got.Body.String())
		}
		got = request(http.MethodPost, path, body, path, body)
		if got.Code != http.StatusForbidden || starter.starts != before+1 {
			t.Fatal("member started owner public consent", got.Code, starter.starts)
		}
	})
	t.Run("missing public grant returns a typed consent requirement", func(t *testing.T) {
		path := "/calendar/api/v1/public/rsvps"
		body := []byte(`{"requestId":"public-rsvp-consent-1","eventUri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5","eventCid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expectedRsvpCid":null,"status":"going"}`)
		backend.publicWriteErr = RequireAuthorization("owner-public")
		defer func() { backend.publicWriteErr = nil }()
		got := requestFor(owner, http.MethodPost, path, body, path, body)
		if got.Code != http.StatusConflict || got.Body.String() != "{\"error\":\"authorization_required\",\"authorizationProfile\":\"owner-public\"}\n" {
			t.Fatalf("missing public consent = %d %s", got.Code, got.Body.String())
		}
	})
	t.Run("returns pending consent without claiming installed sharing", func(t *testing.T) {
		body := []byte(`{"requestId":"request-share-member","role":"viewer"}`)
		w := request(http.MethodPost, "/calendar/api/v1/share", body, "/calendar/api/v1/share", body)
		if w.Code != http.StatusAccepted || backend.shares != 1 {
			t.Fatalf("pending share status=%d calls=%d body=%s", w.Code, backend.shares, w.Body.String())
		}
		var got ShareResult
		if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Status != "consent_required" {
			t.Fatal("pending share incorrectly reported active membership")
		}
	})
	t.Run("rejects every browser fetch metadata header", func(t *testing.T) {
		before := backend.reads
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+newToken(member, http.MethodGet, path, nil))
		r.Header.Set("Sec-Fetch-User", "?1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || backend.reads != before {
			t.Fatalf("browser request reached backend: status=%d reads=%d", w.Code, backend.reads)
		}
	})
	tests := []struct {
		name, method, target, signedTarget string
		body, signedBody                   []byte
	}{
		{name: "wrong path", method: http.MethodGet, target: path + "/other", signedTarget: path, body: nil, signedBody: nil},
		{name: "wrong query", method: http.MethodGet, target: path + "?x=1", signedTarget: path, body: nil, signedBody: nil},
		{name: "wrong method", method: http.MethodPost, target: path, signedTarget: path, body: nil, signedBody: nil},
		{name: "wrong body hash", method: http.MethodPost, target: path, signedTarget: path, body: []byte(`{"x":1}`), signedBody: []byte(`{"x":2}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := backend.reads
			cleanups := backend.cleanups
			w := request(tt.method, tt.target, tt.body, tt.signedTarget, tt.signedBody)
			if w.Code < 400 || backend.reads != before || backend.cleanups != cleanups {
				t.Fatalf("invalid request reached backend: status=%d reads=%d", w.Code, backend.reads)
			}
		})
	}
	t.Run("occurrence RSVP preserves its signed original recurrence identity", func(t *testing.T) {
		target := "/calendar/api/v1/events/event_1/rsvp"
		body := []byte(`{"requestId":"synthetic-response-one","baseRevision":"revision-one","status":"declined","recurrenceId":"2030-03-11T10:00:00"}`)
		w := request(http.MethodPost, target, body, target, body)
		if w.Code != http.StatusOK || backend.rsvps != 1 || backend.rsvpRequest["recurrenceId"] != "2030-03-11T10:00:00" {
			t.Fatalf("occurrence identity not passed to backend: %d %#v", w.Code, backend.rsvpRequest)
		}
		substituted := bytes.ReplaceAll(body, []byte("2030-03-11"), []byte("2030-03-18"))
		w = request(http.MethodPost, target, substituted, target, body)
		if w.Code != http.StatusUnauthorized || backend.rsvps != 1 {
			t.Fatal("unsigned occurrence substitution reached backend", w.Code, backend.rsvps)
		}
	})
	t.Run("private update and authorization remain bound to signed actor and request", func(t *testing.T) {
		target := "/calendar/api/v1/events/event_1/personal"
		body := []byte(`{"requestId":"synthetic-private-one","patch":{"color":"red"},"recurrenceId":"2030-03-11T10:00:00","inherit":["keywords"]}`)
		w := request(http.MethodPut, target, body, target, body)
		if w.Code != http.StatusOK || backend.privateUpdates != 1 || backend.privateRequest.RecurrenceID != "2030-03-11T10:00:00" {
			t.Fatal("private request did not reach its actor-bound backend", w.Code)
		}
		substituted := bytes.ReplaceAll(body, []byte(`"red"`), []byte(`"blue"`))
		w = request(http.MethodPut, target, substituted, target, body)
		if w.Code != http.StatusUnauthorized || backend.privateUpdates != 1 {
			t.Fatal("unsigned private substitution reached backend", w.Code)
		}
		body = []byte(`{"requestId":"synthetic-private-two","patch":{"color":"red"},"actorDid":"did:plc:cccccccccccccccccccccccc"}`)
		w = request(http.MethodPut, target, body, target, body)
		if w.Code != http.StatusBadRequest || backend.privateUpdates != 1 {
			t.Fatal("private request selected another actor", w.Code)
		}
		target = "/calendar/api/v1/personal/start"
		body = []byte(`{"requestId":"synthetic-private-login"}`)
		w = request(http.MethodPost, target, body, target, body)
		if w.Code != http.StatusAccepted || starter.profile != "member-personal" {
			t.Fatal("private authorization did not choose its signed actor profile", w.Code, starter.profile)
		}
	})
}

func bytesReader(data []byte) *bytes.Reader { return bytes.NewReader(data) }
