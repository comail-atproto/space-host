package officialspaces

import "context"

// SnapshotReducedState is private derived metadata with its own integrity seal.
// Its retained bytes share the verified snapshot's cache budget.
type SnapshotReducedState interface {
	ValidateSeal() error
	RetainedBytes() int
}

// A reduction that keeps derived copies outside its cache entry drops them
// when the entry lets go of it, so they never outlive the entry.
type derivedCopyDiscarder interface {
	DiscardDerivedCopies()
}

func discardDerivedCopies(state SnapshotReducedState) {
	if discarder, ok := state.(derivedCopyDiscarder); ok {
		discarder.DiscardDerivedCopies()
	}
}

// Reduce shares one reduction for this exact cached snapshot. Uncached or
// evicted handles can still reduce, but cannot retain or restore an entry.
// The caller must obtain the snapshot through a fresh signed-commit check.
func (source *SourceAuthenticatedRepository) Reduce(ctx context.Context, build func() (SnapshotReducedState, error)) (SnapshotReducedState, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if source.ValidateSeal() != nil {
			if source != nil && source.cache != nil {
				source.cache.invalidateCommit(source.cacheKey, &signedRepoCommit{Version: commitVersion, Revision: source.revision, Hash: source.repoHash})
			}
			return nil, ErrSnapshotVerification
		}
		cache := source.cache
		if cache == nil {
			return build()
		}
		cache.mu.Lock()
		entry := cache.entries[source.cacheKey]
		if entry == nil || entry.Value.(cachedSnapshot).snapshot != source.cachedSource {
			cache.mu.Unlock()
			return build()
		}
		value := entry.Value.(cachedSnapshot)
		if value.reduced != nil {
			state := value.reduced
			cache.mu.Unlock()
			// Recompute the full seal on every reuse. A fresh commit authenticates
			// the source; this seal detects changes to its derived in-memory state.
			if state.ValidateSeal() != nil {
				cache.invalidateCommit(source.cacheKey, &signedRepoCommit{Version: commitVersion, Revision: source.revision, Hash: source.repoHash})
				return nil, ErrSnapshotVerification
			}
			return state, nil
		}
		if done := value.reducing; done != nil {
			cache.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-done:
			}
			continue
		}
		done := make(chan struct{})
		value.reducing = done
		entry.Value = value
		cache.mu.Unlock()

		state, err := build()
		size := 0
		if err == nil {
			if state == nil || state.ValidateSeal() != nil {
				err = ErrSnapshotVerification
			} else {
				size = state.RetainedBytes()
				if size <= 0 {
					err = ErrSnapshotVerification
				}
			}
		}
		if err == nil {
			err = ctx.Err()
		}
		cache.mu.Lock()
		// Invalidation, eviction, or a changed commit must never be undone by
		// reduction work that started with the old snapshot. Promotion moves
		// the same snapshot to a new list element, so match the snapshot and
		// reducing channel rather than the original element pointer.
		if current := cache.entries[source.cacheKey]; current != nil {
			value = current.Value.(cachedSnapshot)
			if value.snapshot == source.cachedSource && value.reducing == done {
				value.reducing = nil
				current.Value = value
				if err == nil {
					if value.background {
						bgEntries, bgBytes := cache.bgLimits()
						if size <= bgBytes-value.bytes {
							value.reduced = state
							value.bytes += size
							cache.bytes += size
							cache.backgroundBytes += size
							current.Value = value
							cache.evictBackground(bgEntries, bgBytes, current)
						}
					} else if size <= cache.maxBytes-value.bytes {
						value.reduced = state
						value.bytes += size
						cache.bytes += size
						current.Value = value
						cache.evictOverBudget(current)
					}
				}
			}
		}
		close(done)
		cache.mu.Unlock()
		return state, err
	}
}

// DiscardReduction drops rejected derived state without discarding a verified
// snapshot. An old handle cannot change a replacement snapshot's entry.
func (source *SourceAuthenticatedRepository) DiscardReduction() {
	if source == nil || source.cache == nil {
		return
	}
	cache := source.cache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry := cache.entries[source.cacheKey]
	if entry == nil || entry.Value.(cachedSnapshot).snapshot != source.cachedSource {
		return
	}
	value := entry.Value.(cachedSnapshot)
	if source.ValidateSeal() != nil || value.snapshot.ValidateSeal() != nil {
		cache.remove(entry)
		return
	}
	if value.reduced == nil {
		return
	}
	discardDerivedCopies(value.reduced)
	snapshotBytes := value.snapshot.RetainedBytes()
	dropped := value.bytes - snapshotBytes
	cache.bytes -= dropped
	if value.background {
		cache.backgroundBytes -= dropped
	}
	value.bytes, value.reduced = snapshotBytes, nil
	entry.Value = value
}
