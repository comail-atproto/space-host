package authorityv3

import (
	"context"
	"errors"
)

// ErrNoSyncGrant means that no current sign-in can authorize the sync service.
var ErrNoSyncGrant = errors.New("authorityv3: no sign-in can authorize sync")

// SyncSource lends read access to one mailbox Space. It never exposes the
// member's OAuth session.
type SyncSource interface {
	SyncReady(context.Context) (bool, error)
	LendDelegation(ctx context.Context, exclude []string, lend func(grant, token string) error) error
}

// SyncSources returns the lending source of each bound mailbox by Space URI.
// A mailbox that moves to another PDS keeps its Space URI and gets a new source.
func (mux *Multiplexer) SyncSources() map[string]SyncSource {
	mux.mu.RLock()
	defer mux.mu.RUnlock()
	sources := make(map[string]SyncSource, len(mux.sync))
	for space, source := range mux.sync {
		sources[space] = source
	}
	return sources
}

func (mux *Multiplexer) SyncSource(space string) (SyncSource, bool) {
	mux.mu.RLock()
	defer mux.mu.RUnlock()
	source, ok := mux.sync[space]
	return source, ok
}

func (mux *Multiplexer) setSyncLocked(binding Binding) {
	if binding.Sync == nil {
		delete(mux.sync, binding.Target.SpaceURI)
		return
	}
	mux.sync[binding.Target.SpaceURI] = binding.Sync
}
