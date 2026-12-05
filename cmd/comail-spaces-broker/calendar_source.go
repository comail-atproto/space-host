package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// ownerReaderReuse is how long contacts and files lend one read credential.
// It matches how long a resolved DID document is already reused, so a moved
// host stays trusted no longer than before. Both check the owner's grant on
// every request outside the reader.
const ownerReaderReuse = 2 * time.Minute

type calendarOwnerSession interface {
	officialspaces.ScopedDoer
	spacecredential.DelegationSource
}

type calendarOwnerSource struct {
	target   officialspaces.Target
	acquire  func(context.Context) (calendarOwnerSession, error)
	exchange func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error)
	// reuseReaders, when positive, lends one read credential to the reads of
	// this target for at most that long. A new credential costs host and PLC
	// checks, an OAuth delegation and an exchange, all in sequence. Set it only
	// where every request checks the owner's grant outside the reader, as the
	// contacts and files ACL checks do, so a lost grant still fails at once.
	reuseReaders time.Duration
	now          func() time.Time

	readers sync.Mutex
	shared  *sharedOwnerReader
	// exchanging lets one read at a time make a new shared credential, so
	// reads that arrive together wait for it instead of each exchanging.
	exchanging chan struct{}
	setup      sync.Once
}

// ownerReaderMinLife is the least lifetime a credential must have left to be
// lent again. It leaves room for the read itself and for clock skew.
const ownerReaderMinLife = time.Minute

// sharedOwnerReader is a read credential lent to more than one read. It is
// closed when it is retired and no read still holds it.
type sharedOwnerReader struct {
	doer    officialspaces.ScopedDoer
	expires time.Time
	users   int
	retired bool
}

type lentOwnerReader struct {
	source  *calendarOwnerSource
	shared  *sharedOwnerReader
	release sync.Once
}

func (r *lentOwnerReader) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	response, err := r.shared.doer.Do(ctx, request, endpoint)
	if retireAfter(response, err) {
		// Never lend a credential again after the host refused it, or after
		// it failed in a way that may leave it unusable.
		r.source.retireReader(r.shared)
	}
	return response, err
}

// retireAfter reports whether a read result means its credential must not be
// lent again. A read that the caller cancelled says nothing about the
// credential. A host refusal of the credential itself comes back as
// repository.ErrRevoked or 401. A plain 403 refuses only that request.
func retireAfter(response *http.Response, err error) bool {
	if err != nil {
		return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
	}
	return response == nil || response.StatusCode == http.StatusUnauthorized
}

func (r *lentOwnerReader) Close() {
	r.release.Do(func() { r.source.releaseReader(r.shared) })
}

func (s *calendarOwnerSource) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *calendarOwnerSource) borrowReader() officialspaces.ScopedDoer {
	s.readers.Lock()
	defer s.readers.Unlock()
	shared := s.shared
	if shared == nil {
		return nil
	}
	now := s.clock()
	renewal, ok := shared.doer.(interface{ NeedsRenewal(time.Time) bool })
	if !now.Before(shared.expires) || ok && renewal.NeedsRenewal(now) {
		s.retireLocked(shared)
		return nil
	}
	shared.users++
	return &lentOwnerReader{source: s, shared: shared}
}

// lendReader shares a new credential for the rest of the reuse window, but
// never past ownerReaderMinLife before the credential itself expires. A
// credential with no reuse window left serves only the read that asked for it.
func (s *calendarOwnerSource) lendReader(doer officialspaces.ScopedDoer) officialspaces.ScopedDoer {
	now := s.clock()
	expires := now.Add(s.reuseReaders)
	if lifetime, ok := doer.(interface{ ExpiresAt() time.Time }); ok {
		if limit := lifetime.ExpiresAt().Add(-ownerReaderMinLife); limit.Before(expires) {
			expires = limit
		}
	}
	if !now.Before(expires) {
		return doer
	}
	s.readers.Lock()
	defer s.readers.Unlock()
	if s.shared != nil {
		s.retireLocked(s.shared)
	}
	shared := &sharedOwnerReader{doer: doer, expires: expires, users: 1}
	s.shared = shared
	return &lentOwnerReader{source: s, shared: shared}
}

// lockExchange waits for this read's turn to make a new shared credential.
func (s *calendarOwnerSource) lockExchange(ctx context.Context) (func(), error) {
	s.setup.Do(func() { s.exchanging = make(chan struct{}, 1) })
	select {
	case s.exchanging <- struct{}{}:
		return func() { <-s.exchanging }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *calendarOwnerSource) retireReader(shared *sharedOwnerReader) {
	s.readers.Lock()
	defer s.readers.Unlock()
	s.retireLocked(shared)
}

func (s *calendarOwnerSource) retireLocked(shared *sharedOwnerReader) {
	if s.shared == shared {
		s.shared = nil
	}
	if !shared.retired {
		shared.retired = true
		if shared.users == 0 {
			shared.doer.Close()
		}
	}
}

func (s *calendarOwnerSource) releaseReader(shared *sharedOwnerReader) {
	s.readers.Lock()
	defer s.readers.Unlock()
	shared.users--
	if shared.retired && shared.users == 0 {
		shared.doer.Close()
	}
}

// SnapshotReaderDID lets unchanged repositories reuse the verified snapshot
// cache. Every reader this source lends is the owner's own credential for the
// owner's own repository, so the owner DID identifies them all.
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
		if err != nil && authorizationRequired(err) {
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
	if s.reuseReaders > 0 {
		if reader := s.borrowReader(); reader != nil {
			return reader, nil
		}
		unlock, err := s.lockExchange(ctx)
		if err != nil {
			return nil, err
		}
		defer unlock()
		// Another read may have made a credential while this one waited.
		if reader := s.borrowReader(); reader != nil {
			return reader, nil
		}
	}
	reader, err := s.exchange(ctx, s)
	if err != nil || reader == nil {
		if reader != nil {
			reader.Close()
		}
		if authorizationRequired(err) {
			return nil, err
		}
		return nil, repository.ErrUnauthorized
	}
	if s.reuseReaders > 0 {
		return s.lendReader(reader), nil
	}
	return reader, nil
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
		if errors.Is(err, oauthclient.ErrReauthorizationRequired) {
			return nil, err
		}
		return nil, repository.ErrUnauthorized
	}
	defer member.Close()
	return member.Do(ctx, r, endpoint)
}
