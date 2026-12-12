package calendarinvite

import (
	"context"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

func (c *Coordinator) SpaceURI() string {
	if c == nil {
		return ""
	}
	return c.config.SpaceURI
}

type liveAuthorization interface {
	WithCalendarAuthorization(context.Context, string, oauthclient.CalendarAuthorization, func() error) error
}

type liveCalendarSession interface {
	WithCalendarSession(context.Context, string, oauthclient.CalendarAuthorization, func(*oauthclient.SessionDoer) error) error
}

// WithAcceptedAuthorization loads the persisted acceptance instead of trusting
// a caller's receipt. It requires an unexpired offer and a fresh exact-member
// OAuth identity/read-authorization check before action. Call only from an
// owner-controlled admission service, never an unauthenticated invitation route.
func (c *Coordinator) WithAcceptedAuthorization(ctx context.Context, token string, action func(Acceptance) error) error {
	if c == nil || action == nil {
		return ErrInvalid
	}
	_, _, record, err := c.load(ctx, token)
	if err != nil {
		return err
	}
	if record.Status != "accepted" {
		return ErrAuthentication
	}
	now := c.now().UTC()
	if !c.config.ExpiresAt.After(now) || record.AcceptedAt.After(now) {
		return ErrExpired
	}
	runtime, ok := c.oauth.(liveAuthorization)
	if !ok {
		return ErrAuthentication
	}
	target := oauthclient.CalendarAuthorization{SpaceURI: c.config.SpaceURI, MemberDID: c.config.MemberDID, MemberOrigin: c.config.MemberOrigin}
	ran := false
	var actionErr error
	err = runtime.WithCalendarAuthorization(ctx, acceptedAuthState(record), target, func() error {
		if ran {
			return ErrConflict
		}
		ran = true
		actionErr = action(receipt(record))
		return actionErr
	})
	if !ran {
		return ErrAuthentication
	}
	if actionErr != nil {
		return actionErr
	}
	if err != nil {
		return ErrAuthentication
	}
	return nil
}

// WithOngoingMemberAuthorization holds the accepted member's exact OAuth
// session while action runs. Invitation expiry blocks new admission, but does
// not end an already accepted membership. Callers must also check the current
// owner policy and provider ACL inside action before reading or writing events.
func (c *Coordinator) WithOngoingMemberAuthorization(ctx context.Context, token, memberDID string, action func(Acceptance, *oauthclient.SessionDoer) error) error {
	if c == nil || action == nil || memberDID == "" || memberDID != c.config.MemberDID {
		return ErrInvalid
	}
	_, _, record, err := c.load(ctx, token)
	if err != nil {
		return err
	}
	if record.Status != "accepted" || record.AcceptedAt.IsZero() || record.AcceptedAt.After(c.now().UTC()) || record.Config.MemberDID != memberDID {
		return ErrAuthentication
	}
	runtime, ok := c.oauth.(liveCalendarSession)
	if !ok {
		return ErrAuthentication
	}
	target := oauthclient.CalendarAuthorization{SpaceURI: record.Config.SpaceURI, MemberDID: memberDID, MemberOrigin: record.Config.MemberOrigin}
	ran := false
	var actionErr error
	err = runtime.WithCalendarSession(ctx, acceptedAuthState(record), target, func(session *oauthclient.SessionDoer) error {
		if ran || session == nil {
			return ErrConflict
		}
		ran = true
		actionErr = action(receipt(record), session)
		return actionErr
	})
	if !ran || err != nil {
		if actionErr != nil {
			return actionErr
		}
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		return ErrAuthentication
	}
	return nil
}

func acceptedAuthState(record invitationRecord) string {
	if record.AuthState != "" {
		return record.AuthState
	}
	return record.State
}

// ExistingAcceptedConsent returns only the historical consent receipt for the
// fixed accepted member. It is not proof of a live OAuth session or current
// canonical membership.
func (c *Coordinator) ExistingAcceptedConsent(ctx context.Context) (Invitation, Acceptance, error) {
	if c == nil {
		return Invitation{}, Acceptance{}, ErrInvalid
	}
	invitation, err := c.ExistingAcceptedInvitation(ctx)
	if err != nil {
		return Invitation{}, Acceptance{}, err
	}
	_, _, record, err := c.load(ctx, invitation.Token)
	if err != nil || record.Status != "accepted" {
		return Invitation{}, Acceptance{}, ErrAuthentication
	}
	return invitation, receipt(record), nil
}

// PromoteAcceptedSession rotates the live OAuth lease while retaining the
// accepted invitation's original role/policy and retained session handles.
// It rejects expired session handles and verifies a new session before swap.
// Callers must check current canonical membership and provider ACL before
// making the new lease authoritative.
func (c *Coordinator) PromoteAcceptedSession(ctx context.Context, token, sessionID string) error {
	if c == nil || sessionID == "" || !validOAuthState(sessionID) {
		return ErrInvalid
	}
	name, encoded, record, err := c.load(ctx, token)
	if err != nil || record.Status != "accepted" {
		return ErrAuthentication
	}
	for _, expired := range record.ExpiredAuth {
		if sessionID == expired {
			return ErrAuthentication
		}
	}
	if acceptedAuthState(record) == sessionID {
		return nil
	}
	for _, retained := range record.RetainedAuth {
		if retained == sessionID {
			return nil
		}
	}
	runtime, ok := c.oauth.(liveCalendarSession)
	if !ok {
		return ErrAuthentication
	}
	target := oauthclient.CalendarAuthorization{SpaceURI: record.Config.SpaceURI, MemberDID: record.Config.MemberDID, MemberOrigin: record.Config.MemberOrigin}
	verified := false
	err = runtime.WithCalendarSession(ctx, sessionID, target, func(session *oauthclient.SessionDoer) error {
		if session == nil || verified {
			return ErrAuthentication
		}
		verified = true
		return nil
	})
	if err != nil || !verified {
		return ErrAuthentication
	}
	current := acceptedAuthState(record)
	if record.AuthState == "" {
		record.AuthState = current
	}
	record.RetainedAuth = append(record.RetainedAuth, current)
	record.AuthState = sessionID
	if _, err := c.swap(ctx, name, encoded, record); err != nil {
		return err
	}
	return nil
}

// HasPendingConsent reports whether this fixed invitation can still be accepted.
// It exposes no target or member data and does not treat an accepted receipt as
// ongoing authorization.
func (c *Coordinator) HasPendingConsent(ctx context.Context, token string) bool {
	if c == nil || token == "" {
		return false
	}
	_, _, record, err := c.load(ctx, token)
	return err == nil && record.Status == "pending" && c.config.ExpiresAt.After(c.now().UTC())
}

func (c *Coordinator) HasPendingConsentForPolicy(ctx context.Context, token, policyID string) bool {
	if c == nil || token == "" || policyID == "" {
		return false
	}
	_, _, record, err := c.load(ctx, token)
	return err == nil && record.Config.PolicyID == policyID && record.Status == "pending" && c.config.ExpiresAt.After(c.now().UTC())
}
