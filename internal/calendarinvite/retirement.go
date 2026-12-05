package calendarinvite

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
)

// RetireExpired claims unfinished consent before revoking its grant. Keep old
// handles even after confirmation: an exchange already in flight may persist
// its session later. Accepted grants are never selected by invitation expiry.
func (c *Coordinator) RetireExpired(ctx context.Context, token string) error {
	var record invitationRecord
	for attempt := 0; attempt < 4; attempt++ {
		name, encoded, loaded, err := c.load(ctx, token)
		if err != nil {
			return err
		}
		record = loaded
		now := c.now().UTC()
		if record.Status == "pending" || record.Status == "accepted" || (record.FlowExpiresAt.After(now) && record.Config.ExpiresAt.After(now)) {
			break
		}
		if len(record.ExpiredAuth) >= 32 {
			return ErrUnavailable
		}
		record.ExpiredAuth = append(record.ExpiredAuth, record.State)
		record.Status, record.State, record.Challenge, record.AuthorizationURL, record.CallbackHash = "pending", "", "", "", ""
		record.FlowExpiresAt = time.Time{}
		if _, err = c.swap(ctx, name, encoded, record); err == nil {
			break
		} else if !errors.Is(err, ErrConflict) {
			return err
		} else if attempt == 3 {
			return ErrConflict
		}
	}
	if len(record.ExpiredAuth) == 0 {
		return nil
	}
	runtime, ok := c.oauth.(interface {
		RevokeAndDelete(context.Context, string) error
	})
	if !ok {
		return ErrUnavailable
	}
	failed := false
	for _, state := range record.ExpiredAuth {
		if err := runtime.RevokeAndDelete(ctx, state); err != nil && !errors.Is(err, authvault.ErrNotFound) {
			failed = true
		}
	}
	if failed {
		return ErrUnavailable
	}
	return nil
}

// RetireExpiredInvitations visits at most eight issued offers per request,
// rotating through durable handles for this exact member, Space and client.
// No request input chooses a target and no background worker is required.
func (c *Coordinator) RetireExpiredInvitations(ctx context.Context) error {
	return c.retireExpiredInvitations(ctx, false)
}

func (c *Coordinator) retireExpiredInvitations(ctx context.Context, memberAbsent bool) error {
	offers, names, err := c.issuedOffers(ctx)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	count := min(8, len(names))
	c.cleanupMu.Lock()
	start := c.cleanupNext % len(names)
	c.cleanupNext = (start + count) % len(names)
	c.cleanupMu.Unlock()
	failed := false
	for offset := 0; offset < count; offset++ {
		offer := offers[names[(start+offset)%len(names)]]
		_, _, invitation, err := offer.coordinator.load(ctx, offer.token)
		if err != nil || invitation.Config != offer.coordinator.config {
			failed = true
			continue
		}
		var retireErr error
		if memberAbsent && invitation.Status == "accepted" && !invitation.Config.ExpiresAt.After(c.now().UTC()) {
			retireErr = offer.coordinator.retireAcceptedSessions(ctx, offer.token)
		} else {
			retireErr = offer.coordinator.RetireExpired(ctx, offer.token)
		}
		if retireErr != nil {
			failed = true
		}
	}
	if failed {
		return ErrUnavailable
	}
	return nil
}

// RetireExpiredInvitationsWithoutMembership also retires expired accepted
// consent. Call only while admission is serialized and current canonical
// membership and provider ACL both confirm this exact member is absent.
func (c *Coordinator) RetireExpiredInvitationsWithoutMembership(ctx context.Context) error {
	return c.retireExpiredInvitations(ctx, true)
}

// RetireAcceptedSessions is called only after canonical membership and provider
// access are removed. Keep consent history and handles so partial retirement can
// be retried after restart; missing sessions were already retired locally.
func (c *Coordinator) RetireAcceptedSessions(ctx context.Context) error {
	invitation, err := c.ExistingAcceptedInvitation(ctx)
	if errors.Is(err, ErrNotIssued) {
		return nil
	}
	if err != nil {
		return err
	}
	return c.retireAcceptedSessions(ctx, invitation.Token)
}

func (c *Coordinator) retireAcceptedSessions(ctx context.Context, token string) error {
	_, _, record, err := c.load(ctx, token)
	if err != nil {
		return err
	}
	if record.Status != "accepted" {
		return ErrAuthentication
	}
	runtime, ok := c.oauth.(interface {
		RevokeAndDelete(context.Context, string) error
	})
	if !ok {
		return ErrUnavailable
	}
	handles := append([]string{record.State, acceptedAuthState(record)}, record.RetainedAuth...)
	handles = append(handles, record.ExpiredAuth...)
	seen := make(map[string]bool)
	failed := false
	for _, id := range handles {
		if seen[id] {
			continue
		}
		seen[id] = true
		if err := runtime.RevokeAndDelete(ctx, id); err != nil && !errors.Is(err, authvault.ErrNotFound) {
			failed = true
		}
	}
	if failed {
		return ErrUnavailable
	}
	return nil
}
