package calendarapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/communitycalendar"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	CalendarAudience = "comail-space-host-calendar"
	calendarPrefix   = "/calendar/api/v1"
	MaxRequestBody   = 64 * 1024
)

var eventIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

var (
	ErrInvalid     = errors.New("calendarapi: invalid request")
	ErrAccess      = errors.New("calendarapi: access denied")
	ErrConflict    = errors.New("calendarapi: calendar conflict")
	ErrUnavailable = errors.New("calendarapi: calendar unavailable")
	ErrUnsupported = errors.New("calendarapi: operation unsupported")
	ErrNotFound    = errors.New("calendarapi: calendar item not found")
	ErrFull        = errors.New("calendarapi: no room left")
)

type authorizationRequiredError struct {
	profile  string
	calendar *PendingCalendar
}

func (e authorizationRequiredError) Error() string { return "calendarapi: authorization required" }

func RequireAuthorization(profile string) error {
	switch profile {
	case "owner-data", "owner-membership", "owner-public", "member-calendar", "owner-personal", "member-personal", "owner-source", "member-source":
		return authorizationRequiredError{profile: profile}
	default:
		return ErrInvalid
	}
}

func RequireMemberCalendar(calendar PendingCalendar) error {
	calendar.MyRole = nil
	calendar.Initialized = nil
	calendar.RevisionID = nil
	calendar.PolicyID = nil
	return authorizationRequiredError{profile: "member-calendar", calendar: &calendar}
}

func IsAuthorizationRequired(err error) bool {
	var required authorizationRequiredError
	return errors.As(err, &required)
}

type Calendar struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Source           string           `json:"source"`
	MyRole           string           `json:"myRole"`
	OfferRole        string           `json:"offerRole,omitempty"`
	Initialized      bool             `json:"initialized"`
	RevisionID       *string          `json:"revisionId"`
	PolicyID         string           `json:"policyId,omitempty"`
	Members          []CalendarMember `json:"members"`
	MayUpdatePrivate bool             `json:"mayUpdatePrivate"`
	MayShare         *bool            `json:"mayShare,omitempty"`
}

type PendingCalendar struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Source         string  `json:"source"`
	MyRole         *string `json:"myRole"`
	Initialized    *bool   `json:"initialized"`
	RevisionID     *string `json:"revisionId"`
	PolicyID       *string `json:"policyId"`
	PendingConsent bool    `json:"pendingConsent"`
}

type CalendarMember struct {
	DID           string `json:"did"`
	Role          string `json:"role"`
	IsCurrentUser bool   `json:"isCurrentUser,omitempty"`
}

type CalendarList struct {
	ActorDID  string     `json:"actorDID"`
	OwnerDID  string     `json:"ownerDID"`
	Calendars []Calendar `json:"calendars"`
}

// Location is the optional place of an event. Decoding rejects any other shape.
type Location = calendar.Location

type Participant struct {
	DID                 string `json:"did"`
	ParticipationStatus string `json:"participationStatus"`
	IsCurrentUser       bool   `json:"isCurrentUser,omitempty"`
}

type Event struct {
	ActorDID                  string                 `json:"actorDID"`
	OwnerDID                  string                 `json:"ownerDID"`
	ID                        string                 `json:"id"`
	CalendarID                string                 `json:"calendarId"`
	UID                       string                 `json:"uid"`
	Title                     string                 `json:"title"`
	Description               string                 `json:"description"`
	Location                  *Location              `json:"location,omitempty"`
	Start                     string                 `json:"start"`
	TimeZone                  *string                `json:"timeZone"`
	Duration                  string                 `json:"duration"`
	ShowWithoutTime           bool                   `json:"showWithoutTime"`
	RecurrenceRules           []map[string]any       `json:"recurrenceRules,omitempty"`
	RecurrenceOverrides       map[string]any         `json:"recurrenceOverrides,omitempty"`
	SharedRecurrenceOverrides *map[string]any        `json:"sharedRecurrenceOverrides,omitempty"`
	Status                    string                 `json:"status"`
	Participants              map[string]Participant `json:"participants"`
	RevisionID                string                 `json:"revisionId"`
	PersonalRevisionID        string                 `json:"personalRevisionId,omitempty"`
	PersonalProperties        map[string]any         `json:"personalProperties,omitempty"`
}

type EventList struct {
	ActorDID    string                   `json:"actorDID"`
	OwnerDID    string                   `json:"ownerDID"`
	Initialized bool                     `json:"initialized"`
	Events      []Event                  `json:"events"`
	RevisionID  *string                  `json:"revisionId"`
	Metadata    map[string]EventMetadata `json:"metadata,omitempty"`
	State       string                   `json:"state,omitempty"`
}

type EventMetadata struct {
	Created      string                 `json:"created,omitempty"`
	Updated      string                 `json:"updated,omitempty"`
	Sequence     uint64                 `json:"sequence"`
	PublicSource *calendar.PublicSource `json:"publicSource,omitempty"`
}

type CreateRequest struct {
	RequestID string         `json:"requestId"`
	Event     map[string]any `json:"event"`
}

type PublicSubscriptionRequest struct {
	RequestID string                `json:"requestId"`
	Source    calendar.PublicSource `json:"source"`
}

type PublicRSVPRequest struct {
	RequestID       string       `json:"requestId"`
	EventURI        string       `json:"eventUri"`
	EventCID        string       `json:"eventCid"`
	ExpectedRSVPCID RSVPRevision `json:"expectedRsvpCid"`
	Status          string       `json:"status"`
}

type RSVPRevision struct {
	CID string
	Set bool
}

func (r *RSVPRevision) UnmarshalJSON(data []byte) error {
	r.Set = true
	if bytes.Equal(data, []byte("null")) {
		r.CID = ""
		return nil
	}
	var value string
	if json.Unmarshal(data, &value) != nil {
		return ErrInvalid
	}
	cid, err := syntax.ParseCID(value)
	if err != nil || cid.String() != value {
		return ErrInvalid
	}
	r.CID = value
	return nil
}

type PublicPublishRequest struct {
	RequestID   string `json:"requestId"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	StartsAt    string `json:"startsAt"`
	EndsAt      string `json:"endsAt,omitempty"`
	// Location has the same exact shape as a Space event location.
	Location *Location `json:"location,omitempty"`
}

type ShareRequest struct {
	RequestID string `json:"requestId"`
	Role      string `json:"role"`
}

type RevokeRequest struct {
	RequestID    string `json:"requestId"`
	BaseRevision string `json:"baseRevision"` // expected canonical policy ID
}

type ShareResult struct {
	Status     string         `json:"status"`
	Member     CalendarMember `json:"member"`
	PolicyID   string         `json:"policyId,omitempty"`
	RevisionID string         `json:"revisionId,omitempty"`
}

type UpdateRequest struct {
	RequestID    string         `json:"requestId"`
	BaseRevision string         `json:"baseRevision"`
	Patch        map[string]any `json:"patch"`
}

type PersonalUpdateRequest struct {
	RequestID            string          `json:"requestId"`
	BasePersonalRevision string          `json:"basePersonalRevision,omitempty"`
	RecurrenceID         string          `json:"recurrenceId,omitempty"`
	Patch                json.RawMessage `json:"patch"`
	Inherit              []string        `json:"inherit,omitempty"`
}

type RSVPRequest struct {
	RequestID    string  `json:"requestId"`
	BaseRevision string  `json:"baseRevision"`
	Status       string  `json:"status"`
	RecurrenceID *string `json:"recurrenceId,omitempty"`
}

type CancelRequest struct {
	RequestID    string `json:"requestId"`
	BaseRevision string `json:"baseRevision"`
}

type AuthorizationRequest struct {
	RequestID string `json:"requestId"`
}

type AuthorizationResult struct {
	Status string `json:"status"`
	Ticket string `json:"ticket"`
}

type AuthorizationStarter interface {
	StartAuthorization(context.Context, Actor, string, string) (AuthorizationResult, error)
}

type RebuildResult struct {
	ActorDID    string   `json:"actorDID"`
	OwnerDID    string   `json:"ownerDID"`
	Calendar    Calendar `json:"calendar"`
	Initialized bool     `json:"initialized"`
	Events      []Event  `json:"events"`
	RevisionID  *string  `json:"revisionId"`
	State       string   `json:"state,omitempty"`
}

type Backend interface {
	Calendars(context.Context, Actor) (CalendarList, error)
	Events(context.Context, Actor, time.Time, time.Time) (EventList, error)
	CreateEvent(context.Context, Actor, CreateRequest) (Event, error)
	Share(context.Context, Actor, ShareRequest) (ShareResult, error)
	Revoke(context.Context, Actor, RevokeRequest) (ShareResult, error)
	Update(context.Context, Actor, string, UpdateRequest) (Event, error)
	RSVP(context.Context, Actor, string, RSVPRequest) (Event, error)
	Cancel(context.Context, Actor, string, CancelRequest) (Event, error)
	Rebuild(context.Context, Actor) (RebuildResult, error)
}

type Handler struct {
	config  AssertionConfig
	key     ed25519.PublicKey
	backend Backend
	starter AuthorizationStarter
	now     func() time.Time
}

func NewHandler(config AssertionConfig, key ed25519.PublicKey, backend Backend, starters ...AuthorizationStarter) (*Handler, error) {
	if len(key) != ed25519.PublicKeySize || backend == nil || config.Issuer == "" || config.CalendarID == "" || config.SpaceURI == "" || config.OwnerDID == "" || config.OwnerProfileID == "" || (config.MemberDID == "") != (config.MemberProfileID == "") || config.Epoch == "" || config.Audience != CalendarAudience {
		return nil, ErrInvalid
	}
	if len(starters) > 1 {
		return nil, ErrInvalid
	}
	var starter AuthorizationStarter
	if len(starters) == 1 {
		starter = starters[0]
	}
	return &Handler{config: config, key: append(ed25519.PublicKey(nil), key...), backend: backend, starter: starter, now: time.Now}, nil
}

func KnownPath(path string) bool {
	switch path {
	case calendarPrefix + "/calendars", calendarPrefix + "/events", calendarPrefix + "/rebuild", calendarPrefix + "/share",
		calendarPrefix + "/subscriptions", calendarPrefix + "/imports",
		calendarPrefix + "/public/rsvps", calendarPrefix + "/public/events", calendarPrefix + "/public/start",
		calendarPrefix + "/sources", calendarPrefix + "/sources/atmo", calendarPrefix + "/sources/start",
		calendarPrefix + "/owner/data/start", calendarPrefix + "/owner/membership/start", calendarPrefix + "/member/consent/start", calendarPrefix + "/personal/start":
		return true
	}
	if !strings.HasPrefix(path, calendarPrefix+"/events/") {
		return false
	}
	id := strings.TrimPrefix(path, calendarPrefix+"/events/")
	if strings.HasSuffix(id, "/rsvp") {
		id = strings.TrimSuffix(id, "/rsvp")
	} else if strings.HasSuffix(id, "/personal") {
		id = strings.TrimSuffix(id, "/personal")
	}
	return eventIDPattern.MatchString(id)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	if r == nil || r.URL == nil || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.ForceQuery || !strings.HasPrefix(r.URL.Path, calendarPrefix) {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	route, eventID, status := matchRoute(r.Method, r.URL.Path)
	if status != 0 {
		writeError(w, status, errorCode(status))
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Origin")) != 0 || hasSecFetchHeader(r.Header) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	body, err := readBody(r, MaxRequestBody)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == r.Header.Get("Authorization") || token == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	actor, err := VerifyActorAssertion(token, h.key, h.config, r.Method, r.RequestURI, body, h.now().UTC())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := checkQuery(r.URL, route); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if body, err = normalizeBody(route, body); err != nil || validateContentType(r.Header, route) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if cleanup, ok := h.backend.(interface{ RetireExpiredConsent(context.Context) error }); ok {
		cleanupCtx, cleanupCancel := context.WithTimeout(ctx, 5*time.Second)
		cleanupErr := cleanup.RetireExpiredConsent(cleanupCtx)
		cleanupCancel()
		if cleanupErr != nil {
			slog.Warn("calendar expired consent cleanup remains pending")
		}
	}
	var result any
	switch route {
	case "calendars":
		result, err = h.backend.Calendars(ctx, actor)
	case "sources":
		reader, ok := h.backend.(interface {
			Sources(context.Context, Actor) (SourcePreferencesResult, error)
		})
		if !ok {
			err = ErrUnsupported
		} else {
			result, err = reader.Sources(ctx, actor)
		}
	case "source-update":
		var request SourcePreferenceRequest
		if err = decodeJSON(body, &request); err == nil && !validSourcePreferenceRequest(request) {
			err = ErrInvalid
		}
		if err == nil {
			updater, ok := h.backend.(interface {
				UpdateSources(context.Context, Actor, SourcePreferenceRequest) (SourcePreferencesResult, error)
			})
			if !ok {
				err = ErrUnsupported
			} else {
				result, err = updater.UpdateSources(ctx, actor, request)
			}
		}
	case "events":
		var after, before time.Time
		after, before, err = queryRange(r.URL)
		if err == nil {
			var events EventList
			events, err = h.backend.Events(ctx, actor, after, before)
			if r.URL.Query().Get("includeMetadata") != "true" {
				events.Metadata = nil
			}
			result = events
		}
	case "create":
		var request CreateRequest
		if err = decodeJSON(body, &request); err == nil {
			result, err = h.backend.CreateEvent(ctx, actor, request)
		}
	case "import":
		var request ImportRequest
		if err = decodeJSON(body, &request); err == nil {
			importer, ok := h.backend.(interface {
				Import(context.Context, Actor, ImportRequest) (ImportResult, error)
			})
			if !ok {
				err = ErrUnsupported
			} else {
				result, err = importer.Import(ctx, actor, request)
			}
		}
	case "subscribe":
		var request PublicSubscriptionRequest
		if err = decodeJSON(body, &request); err == nil && (!validRequestID(request.RequestID) || !request.Source.Valid()) {
			err = ErrInvalid
		}
		if err == nil && !actor.Owner {
			err = ErrAccess
		}
		if err == nil {
			subscriber, ok := h.backend.(interface {
				Subscribe(context.Context, Actor, PublicSubscriptionRequest) (Event, error)
			})
			if !ok {
				err = ErrUnsupported
			} else {
				result, err = subscriber.Subscribe(ctx, actor, request)
			}
		}
	case "public-rsvp":
		var request PublicRSVPRequest
		if err = decodeJSON(body, &request); err == nil && (!validRequestID(request.RequestID) || !(calendar.PublicSource{URI: request.EventURI, CID: request.EventCID}).Valid() || !request.ExpectedRSVPCID.Set || !slices.Contains([]string{"going", "interested", "notgoing"}, request.Status)) {
			err = ErrInvalid
		}
		if err == nil && !actor.Owner {
			err = ErrAccess
		}
		if err == nil {
			writer, ok := h.backend.(interface {
				PublicRSVP(context.Context, Actor, PublicRSVPRequest) (communitycalendar.WriteResult, error)
			})
			if !ok {
				err = ErrUnsupported
			} else {
				result, err = writer.PublicRSVP(ctx, actor, request)
			}
		}
	case "public-publish":
		var request PublicPublishRequest
		if err = decodeJSON(body, &request); err == nil && (!validRequestID(request.RequestID) || nullLocation(body)) {
			err = ErrInvalid
		}
		if err == nil && !actor.Owner {
			err = ErrAccess
		}
		if err == nil {
			writer, ok := h.backend.(interface {
				PublishPublic(context.Context, Actor, PublicPublishRequest) (communitycalendar.WriteResult, error)
			})
			if !ok {
				err = ErrUnsupported
			} else {
				result, err = writer.PublishPublic(ctx, actor, request)
			}
		}
	case "share":
		var request ShareRequest
		if err = decodeJSON(body, &request); err == nil {
			result, err = h.backend.Share(ctx, actor, request)
		}
	case "revoke":
		var request RevokeRequest
		if err = decodeJSON(body, &request); err == nil {
			result, err = h.backend.Revoke(ctx, actor, request)
		}
	case "update":
		var request UpdateRequest
		if err = decodeJSON(body, &request); err == nil {
			result, err = h.backend.Update(ctx, actor, eventID, request)
		}
	case "rsvp":
		var request RSVPRequest
		if err = decodeJSON(body, &request); err == nil {
			result, err = h.backend.RSVP(ctx, actor, eventID, request)
		}
	case "personal-update":
		var request PersonalUpdateRequest
		if err = decodeJSON(body, &request); err == nil {
			updater, ok := h.backend.(interface {
				UpdatePrivate(context.Context, Actor, string, PersonalUpdateRequest) (Event, error)
			})
			if !ok {
				err = ErrUnsupported
			} else {
				result, err = updater.UpdatePrivate(ctx, actor, eventID, request)
			}
		}
	case "cancel":
		var request CancelRequest
		if err = decodeJSON(body, &request); err == nil {
			result, err = h.backend.Cancel(ctx, actor, eventID, request)
		}
	case "rebuild":
		if err = decodeEmptyObject(body); err != nil {
			break
		}
		result, err = h.backend.Rebuild(ctx, actor)
	case "owner-data-start", "owner-membership-start", "public-start", "member-consent-start", "personal-start", "source-start":
		var request AuthorizationRequest
		if err = decodeJSON(body, &request); err == nil && (!validRequestID(request.RequestID) || h.starter == nil) {
			err = ErrInvalid
		}
		if err == nil {
			profile := "owner-data"
			switch route {
			case "owner-membership-start":
				profile = "owner-membership"
			case "public-start":
				profile = "owner-public"
			case "member-consent-start":
				profile = "member-calendar"
			case "personal-start":
				profile = "member-personal"
				if actor.Owner {
					profile = "owner-personal"
				}
			case "source-start":
				profile = "member-source"
				if actor.Owner {
					profile = "owner-source"
				}
			}
			if ((strings.HasPrefix(route, "owner-") || route == "public-start") && !actor.Owner) || (route == "member-consent-start" && (actor.Owner || actor.DID != h.config.MemberDID)) {
				err = ErrAccess
			} else if actor.ProfileID != h.config.OwnerProfileID && actor.ProfileID != h.config.MemberProfileID {
				err = ErrAccess
			} else {
				result, err = h.starter.StartAuthorization(ctx, actor, profile, request.RequestID)
			}
		}
	default:
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		writeBackendError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if share, ok := result.(ShareResult); ok && share.Status == "consent_required" {
		w.WriteHeader(http.StatusAccepted)
	}
	if authorization, ok := result.(AuthorizationResult); ok && authorization.Status == "authorization_required" {
		w.WriteHeader(http.StatusAccepted)
	}
	if json.NewEncoder(w).Encode(result) != nil {
		return
	}
}

func matchRoute(method, path string) (string, string, int) {
	switch {
	case method == http.MethodGet && path == calendarPrefix+"/calendars":
		return "calendars", "", 0
	case method == http.MethodGet && path == calendarPrefix+"/events":
		return "events", "", 0
	case method == http.MethodGet && path == calendarPrefix+"/sources":
		return "sources", "", 0
	case method == http.MethodPut && path == calendarPrefix+"/sources/atmo":
		return "source-update", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/sources/start":
		return "source-start", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/events":
		return "create", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/imports":
		return "import", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/subscriptions":
		return "subscribe", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/public/rsvps":
		return "public-rsvp", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/public/events":
		return "public-publish", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/public/start":
		return "public-start", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/share":
		return "share", "", 0
	case method == http.MethodDelete && path == calendarPrefix+"/share":
		return "revoke", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/rebuild":
		return "rebuild", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/owner/data/start":
		return "owner-data-start", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/owner/membership/start":
		return "owner-membership-start", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/member/consent/start":
		return "member-consent-start", "", 0
	case method == http.MethodPost && path == calendarPrefix+"/personal/start":
		return "personal-start", "", 0
	case method == http.MethodPut && strings.HasPrefix(path, calendarPrefix+"/events/") && strings.HasSuffix(path, "/personal"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, calendarPrefix+"/events/"), "/personal")
		if eventIDPattern.MatchString(id) {
			return "personal-update", id, 0
		}
	case method == http.MethodPut && strings.HasPrefix(path, calendarPrefix+"/events/"):
		id := strings.TrimPrefix(path, calendarPrefix+"/events/")
		if eventIDPattern.MatchString(id) {
			return "update", id, 0
		}
	case method == http.MethodPost && strings.HasPrefix(path, calendarPrefix+"/events/") && strings.HasSuffix(path, "/rsvp"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, calendarPrefix+"/events/"), "/rsvp")
		if eventIDPattern.MatchString(id) {
			return "rsvp", id, 0
		}
	case method == http.MethodDelete && strings.HasPrefix(path, calendarPrefix+"/events/"):
		id := strings.TrimPrefix(path, calendarPrefix+"/events/")
		if eventIDPattern.MatchString(id) {
			return "cancel", id, 0
		}
	}
	return "", "", http.StatusNotFound
}

func checkQuery(u *url.URL, route string) error {
	if route != "events" {
		if u.RawQuery != "" {
			return ErrInvalid
		}
		return nil
	}
	if u.RawQuery == "" {
		return nil
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) == 0 {
		return ErrInvalid
	}
	if metadata, exists := query["includeMetadata"]; exists {
		if len(metadata) != 1 || metadata[0] != "true" {
			return ErrInvalid
		}
		delete(query, "includeMetadata")
	}
	if len(query) != 0 && (len(query) != 2 || len(query["after"]) != 1 || len(query["before"]) != 1) {
		return ErrInvalid
	}
	return nil
}

func queryRange(u *url.URL) (time.Time, time.Time, error) {
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return time.Time{}, time.Time{}, ErrInvalid
	}
	if len(query["after"]) == 0 && len(query["before"]) == 0 {
		return time.Time{}, time.Time{}, nil
	}
	after, errAfter := time.Parse(time.RFC3339, query.Get("after"))
	before, errBefore := time.Parse(time.RFC3339, query.Get("before"))
	if errAfter != nil || errBefore != nil || !after.Before(before) || before.Sub(after) > 366*24*time.Hour {
		return time.Time{}, time.Time{}, ErrInvalid
	}
	return after, before, nil
}

func normalizeBody(route string, body []byte) ([]byte, error) {
	if route == "calendars" || route == "events" || route == "sources" {
		if len(body) != 0 {
			return nil, ErrInvalid
		}
		return body, nil
	}
	if len(body) == 0 || len(body) > MaxRequestBody {
		return nil, ErrInvalid
	}
	return body, nil
}

func validateContentType(header http.Header, route string) error {
	if route == "calendars" || route == "events" || route == "sources" {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return ErrInvalid
	}
	return nil
}

func hasSecFetchHeader(header http.Header) bool {
	for name := range header {
		if strings.HasPrefix(strings.ToLower(name), "sec-fetch-") {
			return true
		}
	}
	return false
}

func readBody(r *http.Request, maximum int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maximum+1))
	if err != nil || int64(len(body)) > maximum {
		return nil, ErrInvalid
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	return body, nil
}

func decodeJSON(body []byte, value any) error {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(value); err != nil {
		return ErrInvalid
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

// nullLocation reports a publish request that sends "location": null. A
// request without a place must leave the key out, as the Inbox bridge does.
func nullLocation(body []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return true
	}
	// encoding/json matches struct fields without regard to case.
	for key, value := range fields {
		if strings.EqualFold(key, "location") && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return true
		}
	}
	return false
}

func decodeEmptyObject(body []byte) error {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var value map[string]json.RawMessage
	if err := decoder.Decode(&value); err != nil || value == nil || len(value) != 0 {
		return ErrInvalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func writeBackendError(w http.ResponseWriter, err error) {
	if limited := repository.RateLimit(err); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var authorizationRequired authorizationRequiredError
	if errors.As(err, &authorizationRequired) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(struct {
			Error    string           `json:"error"`
			Profile  string           `json:"authorizationProfile"`
			Calendar *PendingCalendar `json:"calendar,omitempty"`
		}{"authorization_required", authorizationRequired.profile, authorizationRequired.calendar})
		return
	}
	switch {
	case errors.Is(err, ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, ErrAccess):
		writeError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrConflict):
		writeError(w, http.StatusConflict, "conflict")
	case errors.Is(err, ErrUnsupported):
		writeError(w, http.StatusUnprocessableEntity, "unsupported")
	case errors.Is(err, ErrFull):
		writeError(w, http.StatusRequestEntityTooLarge, "storage_full")
	default:
		writeError(w, http.StatusServiceUnavailable, "unavailable")
	}
}

func errorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "invalid_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	default:
		return "not_found"
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: code})
}
