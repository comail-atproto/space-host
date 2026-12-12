package officialspaces

import "context"

// SnapshotReducedState is private derived metadata with its own integrity seal.
// Its retained bytes share the verified snapshot's cache budget.
type SnapshotReducedState interface {
	ValidateSeal() error
	RetainedBytes() int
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
				cache.invalidate(source.cacheKey)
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
		// reduction work that started with the old snapshot.
		if cache.entries[source.cacheKey] == entry {
			value = entry.Value.(cachedSnapshot)
			value.reducing = nil
			if err == nil {
				if size > cache.maxBytes-value.bytes {
					cache.remove(entry)
				} else {
					value.reduced = state
					value.bytes += size
					cache.bytes += size
					entry.Value = value
					for cache.bytes > cache.maxBytes {
						cache.remove(cache.recent.Back())
					}
				}
			} else {
				entry.Value = value
			}
		}
		close(done)
		cache.mu.Unlock()
		return state, err
	}
}
