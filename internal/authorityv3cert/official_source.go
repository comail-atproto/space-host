package authorityv3cert

import (
	"context"
	"errors"
	"sync"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// sessionCredentialSource owns only one opaque encrypted-vault session handle.
// It resumes a fresh member session per write and exchanges a fresh delegated
// reader per read. Close invalidates the source and releases its handle copy.
type sessionCredentialSource struct {
	mu        sync.Mutex
	target    officialspaces.Target
	manager   memberRuntime
	exchanger readerRuntime
	sessionID string
	lease     chan struct{}
	closed    bool
}

type memberDoer interface {
	officialspaces.ScopedDoer
	spacecredential.DelegationSource
}

type memberRuntime interface {
	AcquireDoer(context.Context, string) (memberDoer, error)
}

type readerRuntime interface {
	Acquire(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error)
}

type oauthMemberRuntime struct{ manager *oauthclient.Manager }

func (runtime oauthMemberRuntime) AcquireDoer(ctx context.Context, sessionID string) (memberDoer, error) {
	return runtime.manager.AcquireDoer(ctx, sessionID)
}

type credentialReaderRuntime struct{ exchanger *spacecredential.Exchanger }

func (runtime credentialReaderRuntime) Acquire(ctx context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
	return runtime.exchanger.Acquire(ctx, source)
}

func newSessionCredentialSource(
	target officialspaces.Target,
	manager *oauthclient.Manager,
	exchanger *spacecredential.Exchanger,
	sessionID string,
) (*sessionCredentialSource, error) {
	if manager == nil || exchanger == nil || !validOpaqueSessionID(sessionID) {
		return nil, errors.New("authorityv3cert: exact credential runtime is required")
	}
	source := &sessionCredentialSource{
		target: target, manager: oauthMemberRuntime{manager: manager},
		exchanger: credentialReaderRuntime{exchanger: exchanger}, sessionID: sessionID,
		lease: make(chan struct{}, 1),
	}
	source.lease <- struct{}{}
	return source, nil
}

func (source *sessionCredentialSource) AcquireWriter(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	release, manager, sessionID, err := source.acquire(ctx, target)
	if err != nil {
		return nil, err
	}
	doer, err := manager.AcquireDoer(ctx, sessionID)
	if err != nil {
		release()
		return nil, err
	}
	return &leasedDoer{ScopedDoer: doer, release: release}, nil
}

func (source *sessionCredentialSource) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	release, manager, sessionID, err := source.acquire(ctx, target)
	if err != nil {
		return nil, err
	}
	defer release()
	member, err := manager.AcquireDoer(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	defer member.Close()
	source.mu.Lock()
	exchanger := source.exchanger
	source.mu.Unlock()
	if exchanger == nil {
		return nil, repository.ErrUnauthorized
	}
	reader, err := exchanger.Acquire(ctx, member)
	if err != nil {
		if reader != nil {
			reader.Close()
		}
		return nil, err
	}
	return reader, nil
}

func (source *sessionCredentialSource) acquire(
	ctx context.Context,
	target officialspaces.Target,
) (func(), memberRuntime, string, error) {
	if source == nil || ctx == nil || target != source.target {
		return nil, nil, "", repository.ErrTarget
	}
	source.mu.Lock()
	closed := source.closed
	source.mu.Unlock()
	if closed {
		return nil, nil, "", repository.ErrUnauthorized
	}
	select {
	case <-ctx.Done():
		return nil, nil, "", ctx.Err()
	case <-source.lease:
	}
	var once sync.Once
	release := func() { once.Do(func() { source.lease <- struct{}{} }) }
	source.mu.Lock()
	manager, sessionID, closed := source.manager, source.sessionID, source.closed
	source.mu.Unlock()
	if closed || manager == nil || sessionID == "" {
		release()
		return nil, nil, "", repository.ErrUnauthorized
	}
	return release, manager, sessionID, nil
}

func (source *sessionCredentialSource) Close() {
	if source == nil {
		return
	}
	source.mu.Lock()
	if source.closed {
		source.mu.Unlock()
		return
	}
	source.closed = true
	source.mu.Unlock()
	<-source.lease
	source.mu.Lock()
	source.manager = nil
	source.exchanger = nil
	source.sessionID = ""
	source.mu.Unlock()
	// Deliberately leave the lease held: all later acquisitions fail closed.
}

type leasedDoer struct {
	once sync.Once
	officialspaces.ScopedDoer
	release func()
}

func (doer *leasedDoer) Close() {
	if doer == nil {
		return
	}
	doer.once.Do(func() {
		if doer.ScopedDoer != nil {
			doer.ScopedDoer.Close()
			doer.ScopedDoer = nil
		}
		if doer.release != nil {
			doer.release()
			doer.release = nil
		}
	})
}

func validOpaqueSessionID(value string) bool {
	if value == "" || len(value) > 1024 {
		return false
	}
	for _, character := range value {
		if character <= ' ' || character == '\x7f' {
			return false
		}
	}
	return true
}

var _ officialspaces.WriterSource = (*sessionCredentialSource)(nil)
var _ officialspaces.CredentialSource = (*sessionCredentialSource)(nil)
