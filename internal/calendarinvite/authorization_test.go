package calendarinvite

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/oauthclient"
)

func (d *scriptedOAuth) WithCalendarAuthorization(_ context.Context, id string, target oauthclient.CalendarAuthorization, action func() error) error {
	d.mu.Lock()
	valid := d.session != nil && d.session.SessionID == id && target.SpaceURI == space && target.MemberDID == member && target.MemberOrigin == origin
	d.mu.Unlock()
	if !valid {
		return errors.New("synthetic-private-authorization-error")
	}
	return action()
}

func (d *scriptedOAuth) WithCalendarSession(_ context.Context, id string, target oauthclient.CalendarAuthorization, action func(*oauthclient.SessionDoer) error) error {
	d.mu.Lock()
	valid := d.session != nil && d.session.SessionID == id && target.SpaceURI == space && target.MemberDID == member && target.MemberOrigin == origin
	d.mu.Unlock()
	if !valid {
		return errors.New("synthetic-private-authorization-error")
	}
	return action(&oauthclient.SessionDoer{})
}
func TestPersistedAcceptanceRequiresLiveAuthorizationBeforeAction(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	actions := 0
	action := func(a Acceptance) error {
		actions++
		if a.SpaceURI != space || a.MemberDID != member || a.PolicyID != "policy-one" || a.Role != "editor" {
			t.Fatal("substituted receipt")
		}
		return nil
	}
	if c.WithAcceptedAuthorization(t.Context(), invitation.Token, action) == nil || actions != 0 {
		t.Fatal("pending invitation authorizes membership")
	}
	if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	if err := c.WithAcceptedAuthorization(t.Context(), invitation.Token, action); err != nil || actions != 1 {
		t.Fatal("accepted live member did not reach action")
	}
	sentinel := errors.New("canonical write failed")
	if err := c.WithAcceptedAuthorization(t.Context(), invitation.Token, func(Acceptance) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatal("action failure lost")
	}
	driver.session = nil
	if err := c.WithAcceptedAuthorization(t.Context(), invitation.Token, action); !errors.Is(err, ErrAuthentication) || actions != 1 {
		t.Fatal("retired session reached action")
	}
	c.now = func() time.Time { return testNow.Add(2 * time.Hour) }
	if err := c.WithAcceptedAuthorization(t.Context(), invitation.Token, action); !errors.Is(err, ErrExpired) {
		t.Fatal("expired acceptance authorizes admission")
	}
}

func TestOngoingMemberAuthorizationOutlivesOfferButRequiresAcceptedLiveSession(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow.Add(8 * 24 * time.Hour) }
	called := 0
	err = c.WithOngoingMemberAuthorization(t.Context(), invitation.Token, member, func(receipt Acceptance, _ *oauthclient.SessionDoer) error {
		called++
		if receipt.MemberDID != member || receipt.Role != "editor" {
			t.Fatal("accepted consent changed")
		}
		return nil
	})
	if err != nil || called != 1 {
		t.Fatalf("active accepted member blocked after offer expiry: called=%d err=%v", called, err)
	}
	driver.session = nil
	if err := c.WithOngoingMemberAuthorization(t.Context(), invitation.Token, member, func(Acceptance, *oauthclient.SessionDoer) error { called++; return nil }); !errors.Is(err, ErrAuthentication) || called != 1 {
		t.Fatal("retired member session authorized ongoing access")
	}
}

func TestAcceptedInvitationHandleSurvivesCanonicalPolicyChanges(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	c.oauth = &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}
	invitation, err := c.CreateOnceForPolicy(t.Context(), "policy-one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartForPolicy(t.Context(), "policy-one", invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	c.config.PolicyID = "policy-two"
	got, err := c.ExistingAcceptedInvitation(t.Context())
	if err != nil || got != invitation {
		t.Fatalf("accepted token did not survive policy advance: got=%v err=%v", got, err)
	}
	called := 0
	if err := c.WithOngoingMemberAuthorization(t.Context(), got.Token, member, func(a Acceptance, _ *oauthclient.SessionDoer) error {
		called++
		if a.PolicyID != "policy-one" {
			t.Fatalf("historical consent policy changed: %q", a.PolicyID)
		}
		return nil
	}); err != nil || called != 1 {
		t.Fatalf("accepted member was coupled to current policy: called=%d err=%v", called, err)
	}
}

func TestPromotedMemberOAuthSessionReplacesLeaseAndRetainsPriorHandle(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	c.oauth = &browserOAuth{scriptedOAuth: driver, metadata: browserMetadata(driver)}
	invitation, err := c.CreateOnceForPolicy(t.Context(), "policy-one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartForPolicy(t.Context(), "policy-one", invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	_, _, accepted, err := c.load(t.Context(), invitation.Token)
	if err != nil {
		t.Fatal(err)
	}
	oldState := accepted.State
	newState := "AQEBAQEBAQEBAQEBAQEBAQ"
	driver.session.SessionID = newState
	if err := c.PromoteAcceptedSession(t.Context(), invitation.Token, newState); err != nil {
		t.Fatal(err)
	}
	called := 0
	if err := c.WithOngoingMemberAuthorization(t.Context(), invitation.Token, member, func(a Acceptance, _ *oauthclient.SessionDoer) error {
		called++
		if a.PolicyID != "policy-one" || a.Role != "editor" {
			t.Fatal("reauthorization changed accepted consent")
		}
		return nil
	}); err != nil || called != 1 {
		t.Fatalf("new member grant was not used: called=%d err=%v", called, err)
	}
	_, _, rotated, err := c.load(t.Context(), invitation.Token)
	if err != nil || rotated.AuthState != newState || len(rotated.RetainedAuth) != 1 || rotated.RetainedAuth[0] != oldState {
		t.Fatalf("lease rotation lost cleanup handles: %+v err=%v", rotated, err)
	}
}

type authorizationRateLimit struct{}

func (authorizationRateLimit) Error() string          { return "private upstream refusal" }
func (authorizationRateLimit) HTTPStatus() int        { return 429 }
func (authorizationRateLimit) RetryAfterSeconds() int { return 120 }

type limitedCalendarOAuth struct{ *scriptedOAuth }

func (d limitedCalendarOAuth) WithCalendarSession(context.Context, string, oauthclient.CalendarAuthorization, func(*oauthclient.SessionDoer) error) error {
	return authorizationRateLimit{}
}

func TestOngoingAuthorizationKeepsRateLimitAndAcceptance(t *testing.T) {
	c, _, driver, _, _ := testCoordinator(t)
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(t.Context(), invitation.Token, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Accept(t.Context(), invitation.Token, nonce, callback()); err != nil {
		t.Fatal(err)
	}
	c.oauth = limitedCalendarOAuth{driver}
	err = c.WithOngoingMemberAuthorization(t.Context(), invitation.Token, member, func(Acceptance, *oauthclient.SessionDoer) error {
		t.Fatal("rate-limited authorization reached action")
		return nil
	})
	var limited interface{ HTTPStatus() int }
	if !errors.As(err, &limited) || limited.HTTPStatus() != 429 || strings.Contains(err.Error(), "private") {
		t.Errorf("rate limit became %v", err)
	}
	c.oauth = driver
	if err := c.WithOngoingMemberAuthorization(t.Context(), invitation.Token, member, func(Acceptance, *oauthclient.SessionDoer) error { return nil }); err != nil {
		t.Fatalf("transient rate limit dropped acceptance: %v", err)
	}
}
