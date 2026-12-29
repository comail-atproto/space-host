package onboardingbroker

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type memberSession interface {
	officialspaces.ScopedDoer
	spacecredential.DelegationSource
}

type readySessionRuntime interface {
	ResumeMember(context.Context, string) (memberSession, error)
}

type readerIssuer interface {
	AcquireReader(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error)
}

type managerSessionRuntime struct{ manager *oauthclient.Manager }

func (runtime managerSessionRuntime) ResumeMember(ctx context.Context, sessionID string) (memberSession, error) {
	return runtime.manager.AcquireDoer(ctx, sessionID)
}

type exchangerReaderIssuer struct{ exchanger *spacecredential.Exchanger }

func (issuer exchangerReaderIssuer) AcquireReader(ctx context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
	return issuer.exchanger.Acquire(ctx, source)
}

// readerReuse is a fallback for readers without an expiry. Production readers
// use their verified credential expiry and renewal margin.
const readerReuse = 5 * time.Minute

// OfficialCredentialSource binds one account, target and ready OAuth session.
// Each acquisition checks the ready record before borrowing its read credential.
type OfficialCredentialSource struct {
	account Account
	target  officialspaces.Target
	store   RecordStore
	runtime readySessionRuntime
	issuer  readerIssuer
	lease   chan struct{}
	now     func() time.Time

	readerMu sync.Mutex
	reader   *cachedReader
	// limited is the PDS's last 429 and limitedUntil its Retry-After time.
	limited      error
	limitedUntil time.Time

	// Guarded by lease. A new sign-in can try immediately.
	takedownSession string
	takedownUntil   time.Time
}

type cachedReader struct {
	sessionID string
	issued    time.Time
	doer      officialspaces.ScopedDoer
}

// NewOfficialCredentialSource binds one configured account's encrypted vault,
// steady OAuth manager, and delegated credential exchanger.
func NewOfficialCredentialSource(
	account Account,
	store *authvault.Store,
	manager *oauthclient.Manager,
	exchanger *spacecredential.Exchanger,
) (*OfficialCredentialSource, error) {
	if manager == nil || exchanger == nil {
		return nil, errors.New("onboardingbroker: steady manager and credential exchanger are required")
	}
	return newOfficialCredentialSource(
		account,
		store,
		managerSessionRuntime{manager: manager},
		exchangerReaderIssuer{exchanger: exchanger},
	)
}

func newOfficialCredentialSource(
	account Account,
	store RecordStore,
	runtime readySessionRuntime,
	issuer readerIssuer,
) (*OfficialCredentialSource, error) {
	if validateAccount(account) != nil || store == nil || runtime == nil || issuer == nil {
		return nil, errors.New("onboardingbroker: exact account, vault, and credential runtimes are required")
	}
	spaceURI := "at://" + account.DID + "/space/email.atmos.mailbox/" + account.SpaceKey
	source := &OfficialCredentialSource{
		account: account,
		target: officialspaces.Target{
			Origin: account.PDSOrigin, SpaceURI: spaceURI, RepoDID: account.DID,
			Epoch: account.MailboxEpoch(),
		},
		store: store, runtime: runtime, issuer: issuer, lease: make(chan struct{}, 1), now: time.Now,
	}
	source.lease <- struct{}{}
	return source, nil
}

// Target returns the credential-free exact target this source will serve.
func (source *OfficialCredentialSource) Target() officialspaces.Target {
	if source == nil {
		return officialspaces.Target{}
	}
	return source.target
}

// SnapshotReaderDID identifies the account bound to every ready grant this
// source can resume. The exchanged reader can read only that account's mailbox.
func (source *OfficialCredentialSource) SnapshotReaderDID() string {
	if source == nil {
		return ""
	}
	return source.account.DID
}

// SubmissionCollectionsGranted reads the resumed member session's exact scope
// grant. A previously authorized mailbox with only the legacy scope remains
// usable for mail, but it cannot enable PDS submission operations.
func (source *OfficialCredentialSource) SubmissionCollectionsGranted(ctx context.Context, target officialspaces.Target) (bool, error) {
	if source == nil || target != source.target {
		return false, repository.ErrTarget
	}
	sessionID, err := ReadySessionID(ctx, source.store, source.account)
	if err != nil {
		return false, err
	}
	member, err := source.runtime.ResumeMember(ctx, sessionID)
	if err != nil {
		return false, err
	}
	defer member.Close()
	grant, ok := member.(interface{ SubmissionCollectionsGranted() bool })
	return ok && grant.SubmissionCollectionsGranted(), nil
}

func (source *OfficialCredentialSource) IMAPCollectionsGranted(ctx context.Context, target officialspaces.Target) (bool, error) {
	if source == nil || target != source.target {
		return false, repository.ErrTarget
	}
	sessionID, err := ReadySessionID(ctx, source.store, source.account)
	if err != nil {
		return false, err
	}
	member, err := source.runtime.ResumeMember(ctx, sessionID)
	if err != nil {
		return false, err
	}
	defer member.Close()
	grant, ok := member.(interface{ IMAPCollectionsGranted() bool })
	return ok && grant.IMAPCollectionsGranted(), nil
}

func (source *OfficialCredentialSource) SubmissionReauthorizationRequired(ctx context.Context, target officialspaces.Target) (bool, error) {
	if source == nil || target != source.target {
		return false, repository.ErrTarget
	}
	sessionID, err := ReadySessionID(ctx, source.store, source.account)
	if err != nil {
		return false, err
	}
	member, err := source.runtime.ResumeMember(ctx, sessionID)
	if err != nil {
		return false, err
	}
	defer member.Close()
	grant, ok := member.(interface{ SubmissionReauthorizationRequired() bool })
	return ok && grant.SubmissionReauthorizationRequired(), nil
}

func (source *OfficialCredentialSource) AcquireWriter(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if source == nil || target != source.target {
		return nil, repository.ErrTarget
	}
	release, err := source.acquireLease(ctx)
	if err != nil {
		return nil, err
	}
	member, err := source.resumeReadyMember(ctx)
	if err != nil {
		release()
		return nil, err
	}
	return &memberLease{member: member, release: release}, nil
}

func (source *OfficialCredentialSource) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if source == nil || target != source.target {
		return nil, repository.ErrTarget
	}
	reader, err := source.acquireReader(ctx)
	if err != nil {
		return nil, err
	}
	return &renewingReader{current: reader, acquire: source.acquireReader}, nil
}

// CacheReadyReader takes ownership of a newly exchanged, proven reader only
// for the exact account and session now recorded as ready. On false, the caller
// must close it. issued is the exchange start, so proof time counts toward reuse.
func (source *OfficialCredentialSource) CacheReadyReader(ctx context.Context, account Account, sessionID string, reader officialspaces.ScopedDoer, issued time.Time) bool {
	if source == nil || reader == nil || accountFingerprint(account) != accountFingerprint(source.account) || issued.IsZero() {
		return false
	}
	// The proof can hold the OAuth lease. Do not take source.lease here:
	// another member operation may hold it while waiting for that OAuth lease.
	readyID, err := ReadySessionID(ctx, source.store, source.account)
	if err != nil || readyID != sessionID {
		return false
	}
	source.readerMu.Lock()
	previous := source.reader
	source.reader = &cachedReader{sessionID: sessionID, issued: issued, doer: reader}
	source.readerMu.Unlock()
	if previous != nil {
		previous.doer.Close()
	}
	return true
}

func (source *OfficialCredentialSource) acquireReader(ctx context.Context) (officialspaces.ScopedDoer, error) {
	sessionID, err := ReadySessionID(ctx, source.store, source.account)
	if err != nil {
		source.dropReader(nil)
		return nil, spacecredential.AcquisitionFailure("credential_ready", "ready_record", 0, err)
	}
	if cached := source.reusableReader(sessionID); cached != nil {
		return sharedReader{source: source, cached: cached}, nil
	}
	if err := source.rateLimited(); err != nil {
		return nil, err
	}
	release, err := source.acquireLease(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := source.rateLimited(); err != nil {
		return nil, err
	}
	// Another read may have exchanged a reader while this one waited.
	if cached := source.reusableReader(sessionID); cached != nil {
		return sharedReader{source: source, cached: cached}, nil
	}
	if source.takedownSession == sessionID && source.now().Before(source.takedownUntil) {
		return nil, oauthclient.ErrReauthorizationRequired
	}
	member, err := source.resumeReadyMember(ctx)
	if err != nil {
		return nil, spacecredential.AcquisitionFailure("credential_session", "resume_session", 0, err)
	}
	defer member.Close()
	reader, err := source.issuer.AcquireReader(ctx, briefMember{member})
	if err != nil {
		if reader != nil {
			reader.Close()
		}
		failure := spacecredential.AcquisitionFailure("credential_issuer", "issue_reader", 0, err)
		source.noteRateLimit(failure)
		var refusal *spacecredential.AcquisitionError
		if errors.As(failure, &refusal) && refusal.Stage() == "credential_delegation" &&
			refusal.HTTPStatus() == http.StatusUnauthorized && refusal.UpstreamError() == "AccountTakedown" {
			source.takedownSession = sessionID
			source.takedownUntil = source.now().Add(time.Minute)
		}
		return nil, failure
	}
	if reader == nil {
		return nil, spacecredential.AcquisitionFailure("credential_issuer", "missing_reader", 0, errors.New("onboardingbroker: credential exchange returned no reader"))
	}
	cached := &cachedReader{sessionID: sessionID, issued: source.now(), doer: reader}
	source.readerMu.Lock()
	previous := source.reader
	source.reader = cached
	source.readerMu.Unlock()
	if previous != nil {
		previous.doer.Close()
	}
	return sharedReader{source: source, cached: cached}, nil
}

// briefMember gives the account's OAuth lease back as soon as the PDS has made
// the delegation. The exchange uses no OAuth state, and a sign-in waits for this
// lease.
type briefMember struct{ memberSession }

func (member briefMember) WithDelegation(ctx context.Context, exchange func(token string) error) error {
	return member.memberSession.WithDelegation(ctx, func(token string) error {
		member.Close()
		return exchange(token)
	})
}

// rateLimited returns the PDS's last 429 until its Retry-After time passes.
// Asking again sooner would use up the member's limit and keep it in place.
func (source *OfficialCredentialSource) rateLimited() error {
	source.readerMu.Lock()
	defer source.readerMu.Unlock()
	if source.limited != nil && source.now().Before(source.limitedUntil) {
		var failure *spacecredential.AcquisitionError
		if errors.As(source.limited, &failure) {
			return failure.WithRetryAfterSeconds(int((source.limitedUntil.Sub(source.now())-1)/time.Second) + 1)
		}
		return source.limited
	}
	return nil
}

func (source *OfficialCredentialSource) noteRateLimit(err error) {
	var acquisition *spacecredential.AcquisitionError
	if !errors.As(err, &acquisition) || acquisition.HTTPStatus() != http.StatusTooManyRequests {
		return
	}
	seconds, ok := acquisition.RetryAfterSeconds()
	if !ok {
		seconds = 1
	}
	if seconds <= 0 {
		return
	}
	source.readerMu.Lock()
	source.limited, source.limitedUntil = err, source.now().Add(time.Duration(seconds)*time.Second)
	source.readerMu.Unlock()
}

func (source *OfficialCredentialSource) reusableReader(sessionID string) *cachedReader {
	source.readerMu.Lock()
	defer source.readerMu.Unlock()
	cached := source.reader
	if cached == nil {
		return nil
	}
	valid := cached.sessionID == sessionID
	if lifetime, ok := cached.doer.(interface{ ExpiresAt() time.Time }); ok && !lifetime.ExpiresAt().IsZero() {
		valid = valid && source.now().Add(30*time.Second).Before(lifetime.ExpiresAt())
	} else {
		valid = valid && source.now().Sub(cached.issued) < readerReuse
	}
	if expiring, ok := cached.doer.(interface{ NeedsRenewal(time.Time) bool }); ok && expiring.NeedsRenewal(source.now()) {
		valid = false
	}
	if !valid {
		source.reader = nil
		cached.doer.Close()
		return nil
	}
	return cached
}

// dropReader closes the cached reader, or only the given one if it is still cached.
func (source *OfficialCredentialSource) dropReader(only *cachedReader) {
	source.readerMu.Lock()
	cached := source.reader
	if cached == nil || (only != nil && cached != only) {
		source.readerMu.Unlock()
		return
	}
	source.reader = nil
	source.readerMu.Unlock()
	cached.doer.Close()
}

// sharedReader lends the cached reader. The source owns and closes it.
type sharedReader struct {
	source *OfficialCredentialSource
	cached *cachedReader
}

func (reader sharedReader) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	response, err := reader.cached.doer.Do(ctx, request, endpoint)
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) || response != nil && response.StatusCode == http.StatusUnauthorized {
		// A rejected, expired or closed reader must not serve another read.
		reader.source.dropReader(reader.cached)
	}
	return response, err
}

func (reader sharedReader) NeedsRenewal(now time.Time) bool {
	reader.source.readerMu.Lock()
	current := reader.source.reader == reader.cached
	reader.source.readerMu.Unlock()
	if !current {
		return true
	}
	expiring, ok := reader.cached.doer.(interface{ NeedsRenewal(time.Time) bool })
	return ok && expiring.NeedsRenewal(now)
}

func (sharedReader) Close() {}

// A recovery may take longer than a credential's actual lifetime. Renewal
// reopens the ready OAuth session and exchanges a fresh delegation and key.
// A revoked credential ends this operation; it cannot trigger renewal.
type renewingReader struct {
	mu         sync.RWMutex
	current    officialspaces.ScopedDoer
	acquire    func(context.Context) (officialspaces.ScopedDoer, error)
	revocation atomic.Bool
}

func (reader *renewingReader) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	reader.mu.RLock()
	if !reader.revocation.Load() && reader.needsRenewal() {
		reader.mu.RUnlock()
		// Wait for active calls before replacing the shared credential. Another
		// worker may have renewed it while this one waited for the lock.
		reader.mu.Lock()
		if !reader.revocation.Load() && reader.needsRenewal() {
			reader.current.Close()
			reader.current = nil
			next, err := reader.acquire(ctx)
			if err != nil {
				if next != nil {
					next.Close()
				}
				reader.mu.Unlock()
				return nil, err
			}
			reader.current = next
		}
		reader.mu.Unlock()
		reader.mu.RLock()
	}
	defer reader.mu.RUnlock()
	if reader.revocation.Load() {
		return nil, repository.ErrRevoked
	}
	if reader.current == nil {
		return nil, repository.ErrUnauthorized
	}
	response, err := reader.current.Do(ctx, request, endpoint)
	if errors.Is(err, repository.ErrRevoked) {
		reader.revocation.Store(true)
	}
	return response, err
}

// needsRenewal requires the read or write lock.
func (reader *renewingReader) needsRenewal() bool {
	expiring, ok := reader.current.(interface{ NeedsRenewal(time.Time) bool })
	return ok && expiring.NeedsRenewal(time.Now())
}

func (reader *renewingReader) Close() {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if reader.current != nil {
		reader.current.Close()
		reader.current = nil
	}
}

func (source *OfficialCredentialSource) acquireLease(ctx context.Context) (func(), error) {
	if ctx == nil {
		return nil, errors.New("onboardingbroker: operation context is required")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-source.lease:
		var once sync.Once
		return func() { once.Do(func() { source.lease <- struct{}{} }) }, nil
	}
}

func (source *OfficialCredentialSource) resumeReadyMember(ctx context.Context) (memberSession, error) {
	sessionID, err := ReadySessionID(ctx, source.store, source.account)
	if err != nil {
		return nil, err
	}
	member, err := source.runtime.ResumeMember(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if member == nil {
		return nil, repository.ErrUnauthorized
	}
	return member, nil
}

type memberLease struct {
	mu      sync.Mutex
	member  memberSession
	release func()
}

func (lease *memberLease) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.member == nil {
		return nil, repository.ErrUnauthorized
	}
	return lease.member.Do(ctx, request, endpoint)
}

func (lease *memberLease) SubmissionCollectionsGranted() bool {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.member == nil {
		return false
	}
	grant, ok := lease.member.(interface{ SubmissionCollectionsGranted() bool })
	return ok && grant.SubmissionCollectionsGranted()
}

func (lease *memberLease) IMAPCollectionsGranted() bool {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.member == nil {
		return false
	}
	grant, ok := lease.member.(interface{ IMAPCollectionsGranted() bool })
	return ok && grant.IMAPCollectionsGranted()
}

func (lease *memberLease) SubmissionReauthorizationRequired() bool {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.member == nil {
		return false
	}
	grant, ok := lease.member.(interface{ SubmissionReauthorizationRequired() bool })
	return ok && grant.SubmissionReauthorizationRequired()
}

func (lease *memberLease) Close() {
	if lease == nil {
		return
	}
	lease.mu.Lock()
	if lease.member != nil {
		lease.member.Close()
		lease.member = nil
	}
	release := lease.release
	lease.release = nil
	lease.mu.Unlock()
	if release != nil {
		release()
	}
}

var _ officialspaces.WriterSource = (*OfficialCredentialSource)(nil)
var _ officialspaces.CredentialSource = (*OfficialCredentialSource)(nil)

// ReadySessionID returns only the opaque handle from an exact ready binding.
// Shared services resume it through the same OAuth manager and refresh lease.
func ReadySessionID(ctx context.Context, store RecordStore, account Account) (string, error) {
	if store == nil || validateAccount(account) != nil {
		return "", repository.ErrUnauthorized
	}
	encoded, err := store.GetRecord(ctx, readyRecordName(accountRecordSubject(account)))
	if errors.Is(err, authvault.ErrNotFound) {
		return "", oauthclient.ErrReauthorizationRequired
	}
	if err != nil {
		return "", err
	}
	var ready readyRecord
	if decodeRecord(encoded, &ready) != nil || !validReadyRecord(ready, account) {
		return "", repository.ErrUnauthorized
	}
	return ready.SessionID, nil
}

// ConcurrentReader borrows the operation's renewal state until its owner closes.
func (reader *renewingReader) ConcurrentReader() spacecredential.Reader {
	return borrowedReader{reader}
}

type borrowedReader struct{ *renewingReader }

func (borrowedReader) Close() {}

func (reader sharedReader) Invalidate() { reader.source.dropReader(reader.cached) }
func (reader *renewingReader) Invalidate() {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if invalid, ok := reader.current.(interface{ Invalidate() }); ok {
		invalid.Invalidate()
	}
}
