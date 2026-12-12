package oauthclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
)

// CalendarAuthorization binds the invited account/PDS and exact calendar.
// A live getSession response proves current token acceptance by that PDS,
// not atomic authorization across the later owner and member operations.
type CalendarAuthorization struct{ SpaceURI, MemberDID, MemberOrigin string }

// WithCalendarAuthorization holds the durable member-session lease through
// action. Before action it validates the stored grant, checks the live PDS
// identity, and checks a fresh exact-Space read delegation without exchanging it.
// Tokens and OAuth session identifiers are never passed to action.
func (m *Manager) WithCalendarAuthorization(ctx context.Context, id string, target CalendarAuthorization, action func() error) error {
	if action == nil {
		return repository.ErrUnauthorized
	}
	return m.WithCalendarSession(ctx, id, target, func(*SessionDoer) error { return action() })
}

// WithCalendarSession holds the exact durable member session through action.
// The borrowed doer is live-account checked, calendar-scope checked, and
// checked for a fresh exact-Space read delegation without exchanging it.
// It is closed as soon as action returns. Callers must not retain it.
func (m *Manager) WithCalendarSession(ctx context.Context, id string, target CalendarAuthorization, action func(*SessionDoer) error) error {
	if m == nil || m.profile != grantCalendar || m.did.String() == m.authorityDID || action == nil || target.MemberDID != m.did.String() || target.MemberOrigin != m.origin || target.SpaceURI != "at://"+m.authorityDID+"/space/"+expectedCalendarNamespace(m.calendarNamespace)+"/"+m.spaceKey {
		return repository.ErrUnauthorized
	}
	doer, err := m.AcquireDoer(ctx, id)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		return ErrReauthorizationRequired
	}
	defer doer.Close()
	if doer.session == nil || doer.session.Data == nil || doer.session.Data.SessionID != id {
		return repository.ErrUnauthorized
	}
	endpoint := "com.atproto.server.getSession"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.origin+"/xrpc/"+endpoint, nil)
	if err != nil {
		return repository.ErrTarget
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	response, err := doer.Do(ctx, req, endpoint)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		return ErrReauthorizationRequired
	}
	if response == nil || response.Body == nil {
		return repository.ErrUnauthorized
	}
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != req.URL.String() || response.Request.Method != http.MethodGet {
		return repository.ErrUnauthorized
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return repository.NewRateLimitError(response.Header)
	}
	if response.StatusCode != http.StatusOK {
		return repository.ErrUnauthorized
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(data) > 65536 || !liveCalendarAccount(data, target.MemberDID) {
		return repository.ErrUnauthorized
	}
	// The member PDS can check exact-Space read authorization before the
	// owner grants membership. Discard this delegation without exchanging it.
	delegation, err := doer.MintDelegation(ctx)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		return repository.ErrUnauthorized
	}
	if delegation.Use(func(string) error { return nil }) != nil {
		return repository.ErrUnauthorized
	}
	return action(doer)
}
func liveCalendarAccount(data []byte, did string) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err = decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] != nil {
			return false
		}
		switch name {
		case "did", "handle", "active", "status", "didDoc", "email", "emailConfirmed", "emailAuthFactor":
		default:
			return false
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return false
		}
		fields[name] = raw
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return false
	}
	if _, err = decoder.Token(); err != io.EOF {
		return false
	}
	var subject, handle string
	if json.Unmarshal(fields["did"], &subject) != nil || subject != did || json.Unmarshal(fields["handle"], &handle) != nil || !bytes.Equal(fields["active"], []byte("true")) {
		return false
	}
	if _, err := syntax.ParseHandle(handle); err != nil {
		return false
	}
	if raw, ok := fields["status"]; ok {
		var status string
		if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &status) != nil || status != "" {
			return false
		}
	}
	return true
}
