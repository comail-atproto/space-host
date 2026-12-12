package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type calendarOwnerSession interface {
	officialspaces.ScopedDoer
	spacecredential.DelegationSource
}

type calendarOwnerSource struct {
	target   officialspaces.Target
	acquire  func(context.Context) (calendarOwnerSession, error)
	exchange func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error)
	// reuseReaders bounds readers that do not expose their own expiry.
	reuseReaders time.Duration
	now          func() time.Time
	cache        spacecredential.ReaderCache
	setup        sync.Once
}

func (s *calendarOwnerSource) SnapshotReaderDID() string {
	if s == nil {
		return ""
	}
	return s.target.RepoDID
}

func (s *calendarOwnerSource) AcquireWriter(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if s == nil || target != s.target {
		return nil, repository.ErrTarget
	}
	return s.acquireSession(ctx)
}

func (s *calendarOwnerSource) acquireSession(ctx context.Context) (calendarOwnerSession, error) {
	member, err := s.acquire(ctx)
	if err != nil || member == nil {
		if member != nil {
			member.Close()
		}
		if limited := repository.RateLimit(err); limited != nil {
			return nil, limited
		}
		if err != nil {
			return nil, err
		}
		return nil, repository.ErrUnauthorized
	}
	return member, nil
}
func (s *calendarOwnerSource) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if s == nil || target != s.target {
		return nil, repository.ErrTarget
	}
	s.setup.Do(func() { s.cache.Now = s.now; s.cache.MaxAge = s.reuseReaders })
	binding := "configured-grant"
	if s.acquire != nil {
		member, err := s.acquireSession(ctx)
		if err != nil {
			if confirmedAccessFailure(err) {
				s.cache.Drop()
			}
			return nil, err
		}
		if grant, ok := member.(interface{ CredentialBinding() string }); ok {
			binding = grant.CredentialBinding()
		}
		member.Close()
	}
	return s.cache.Acquire(ctx, binding, func(ctx context.Context) (spacecredential.Reader, error) {
		reader, err := s.exchange(ctx, boundOwnerDelegation{source: s, binding: binding})
		if err != nil && !authorizationRequired(err) {
			var failure *spacecredential.AcquisitionError
			if !errors.As(err, &failure) && repository.RateLimit(err) == nil {
				err = repository.ErrUnauthorized
			}
		}
		return reader, err
	})
}

// WithDelegation borrows OAuth only to mint the delegation. Host resolution,
// credential exchange and verification use no OAuth state and must not hold
// the account lease that mail also needs.
func (s *calendarOwnerSource) WithDelegation(ctx context.Context, exchange func(string) error) error {
	member, err := s.acquireSession(ctx)
	if err != nil {
		return err
	}
	closeMember := sync.OnceFunc(member.Close)
	defer closeMember()
	return member.WithDelegation(ctx, func(token string) error {
		closeMember()
		return exchange(token)
	})
}

func authorizationRequired(err error) bool {
	return calendarapi.IsAuthorizationRequired(err) || errors.Is(err, oauthclient.ErrReauthorizationRequired)
}

func confirmedAccessFailure(err error) bool {
	var status interface{ HTTPStatus() int }
	return authorizationRequired(err) ||
		errors.Is(err, repository.ErrUnauthorized) || errors.Is(err, repository.ErrRevoked) ||
		errors.Is(err, repository.ErrTarget) || errors.Is(err, spaceprovision.ErrSpaceNotFound) ||
		errors.Is(err, mailbox.ErrIntegrity) || errors.Is(err, spacesdk.ErrVerification) ||
		errors.As(err, &status) && (status.HTTPStatus() == http.StatusUnauthorized || status.HTTPStatus() == http.StatusForbidden)
}

// Membership requests borrow OAuth for each HTTP call, leaving response
// parsing and the rest of an inspection outside the account lease.
type calendarMembershipDoer struct {
	acquire func(context.Context) (officialspaces.ScopedDoer, error)
}

func (d calendarMembershipDoer) Do(ctx context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	member, err := d.acquire(ctx)
	if err != nil || member == nil {
		if member != nil {
			member.Close()
		}
		if limited := repository.RateLimit(err); limited != nil {
			return nil, limited
		}
		if err != nil {
			return nil, err
		}
		return nil, repository.ErrUnauthorized
	}
	defer member.Close()
	return member.Do(ctx, r, endpoint)
}

// A grant can change after the cache check while host resolution is in flight.
// Mint only from the same grant that was checked for this cache acquisition.
type boundOwnerDelegation struct {
	source  *calendarOwnerSource
	binding string
}

func (d boundOwnerDelegation) WithDelegation(ctx context.Context, exchange func(string) error) error {
	member, err := d.source.acquireSession(ctx)
	if err != nil {
		return err
	}
	closeMember := sync.OnceFunc(member.Close)
	defer closeMember()
	if grant, ok := member.(interface{ CredentialBinding() string }); ok && grant.CredentialBinding() != d.binding {
		return repository.ErrUnauthorized
	}
	return member.WithDelegation(ctx, func(token string) error { closeMember(); return exchange(token) })
}
