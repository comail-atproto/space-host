package officialspaces

import (
	"container/list"
	"context"
	"errors"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	// Default bounds for verified snapshots. Both limits apply independently.
	maxCachedSnapshots   = 1024
	maxCachedRecordBytes = 128 << 20
	// Three strings and a byte slice take 72 bytes per slot on 64-bit Go.
	cachedRecordSlotBytes = 72
	maxLegacyCommitMemo   = 256
)

// snapshotCacheKey keeps snapshots separate by exact target, reader and read
// mode. A read that needs the trailing head check cannot reuse an export that
// skipped it.
type snapshotCacheKey struct {
	target            Target
	readerDID         string
	trailingHeadCheck bool
}

type cachedSnapshot struct {
	key          snapshotCacheKey
	snapshot     *SourceAuthenticatedRepository
	bytes        int
	lastVerified time.Time
	reduced      SnapshotReducedState
	reducing     chan struct{}
}

type snapshotFlight struct {
	commit      signedRepoCommit
	done        chan struct{}
	invalidated bool
	snapshot    *SourceAuthenticatedRepository
	err         error
}

var sourceSnapshots = newSnapshotCache()

type snapshotCache struct {
	mu                   sync.Mutex
	entries              map[snapshotCacheKey]*list.Element
	recent               list.List
	bytes                int
	flights              map[snapshotCacheKey]*snapshotFlight
	maxEntries, maxBytes int
	// Recent forgets, so warm hints saved before them stay out.
	tombstones []forgetTombstone
}

func newSnapshotCache() *snapshotCache {
	return &snapshotCache{
		entries:    make(map[snapshotCacheKey]*list.Element),
		flights:    make(map[snapshotCacheKey]*snapshotFlight),
		maxEntries: snapshotCacheLimit("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", maxCachedSnapshots),
		maxBytes:   snapshotCacheLimit("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", maxCachedRecordBytes),
	}
}

func snapshotCacheLimit(name string, fallback int) int {
	value, err := strconv.Atoi(os.Getenv(name))
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

// getOrFetch reuses a snapshot only for the requested signed commit.
// A previous snapshot can help fetch a new commit, but cannot answer it.
func (cache *snapshotCache) getOrFetch(ctx context.Context, key snapshotCacheKey, commit signedRepoCommit, fetch func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error)) (*SourceAuthenticatedRepository, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cache.mu.Lock()
		entry := cache.entries[key]
		var previous *SourceAuthenticatedRepository
		if entry != nil {
			value := entry.Value.(cachedSnapshot)
			snapshot := value.snapshot
			if snapshot.matchesCommit(commit) {
				value.lastVerified = time.Now()
				entry.Value = value
				cache.recent.MoveToFront(entry)
				cache.mu.Unlock()
				return snapshot, nil
			}
			previous = snapshot
			cache.remove(entry)
		}
		if flight := cache.flights[key]; flight != nil {
			cache.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-flight.done:
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// Share a result for the same commit. If the fetch was canceled
			// or timed out, retry under this request's own context.
			if sameRepoState(flight.commit, commit) &&
				!errors.Is(flight.err, context.Canceled) && !errors.Is(flight.err, context.DeadlineExceeded) {
				return flight.snapshot, flight.err
			}
			continue
		}

		flight := &snapshotFlight{commit: commit, done: make(chan struct{})}
		cache.flights[key] = flight
		cache.mu.Unlock()

		snapshot, err := fetch(previous)
		size := 0
		if err == nil {
			size = snapshot.RetainedBytes()
		}
		cache.mu.Lock()
		// Discard a completed fetch if the entry was invalidated while it ran.
		if err == nil && flight.invalidated {
			snapshot, err = nil, ErrSnapshotVerification
		}
		if err == nil && size <= cache.maxBytes {
			// Keep one element per key: if an entry appeared while this fetch
			// ran, replace it so the list, the map and the byte count stay in
			// step.
			if existing := cache.entries[key]; existing != nil {
				cache.remove(existing)
			}
			cache.entries[key] = cache.recent.PushFront(cachedSnapshot{key: key, snapshot: snapshot, bytes: size, lastVerified: time.Now()})
			cache.bytes += size
			for len(cache.entries) > cache.maxEntries || cache.bytes > cache.maxBytes {
				cache.remove(cache.recent.Back())
			}
		}
		delete(cache.flights, key)
		flight.snapshot, flight.err = snapshot, err
		close(flight.done)
		cache.mu.Unlock()
		return snapshot, err
	}
}

// peek returns the cached snapshot without confirming it against a commit or
// marking it as used.
func (cache *snapshotCache) peek(key snapshotCacheKey) *SourceAuthenticatedRepository {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if entry := cache.entries[key]; entry != nil {
		return entry.Value.(cachedSnapshot).snapshot
	}
	return nil
}

func (cache *snapshotCache) invalidate(key snapshotCacheKey) {
	cache.invalidateCommit(key, nil)
}

// A failure after a verified head check belongs only to that repository state.
// Failures before that check still invalidate every state for the reader.
func (cache *snapshotCache) invalidateCommit(key snapshotCacheKey, commit *signedRepoCommit) {
	if key.readerDID == "" {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	// Both read modes share the target and reader, so clear each variant.
	for _, trailingHeadCheck := range []bool{false, true} {
		variant := snapshotCacheKey{target: key.target, readerDID: key.readerDID, trailingHeadCheck: trailingHeadCheck}
		if entry := cache.entries[variant]; entry != nil && (commit == nil || entry.Value.(cachedSnapshot).snapshot.matchesCommit(*commit)) {
			cache.remove(entry)
		}
		// A fetch already in progress must not restore the invalidated entry.
		if flight := cache.flights[variant]; flight != nil && (commit == nil || sameRepoState(flight.commit, *commit)) {
			flight.invalidated = true
		}
	}
}

// inFlight reports whether any fetch variant for key is running. The caller
// holds mu.
func (cache *snapshotCache) inFlight(key snapshotCacheKey) bool {
	for flightKey := range cache.flights {
		if flightKey.target == key.target && flightKey.readerDID == key.readerDID {
			return true
		}
	}
	return false
}

func (cache *snapshotCache) remove(entry *list.Element) {
	value := cache.recent.Remove(entry).(cachedSnapshot)
	delete(cache.entries, value.key)
	cache.bytes -= value.bytes
	discardDerivedCopies(value.reduced)
}

// The legacy verifier is deterministic for the exact bytes and context it
// receives. The caller still resolves the current key and origin before every
// lookup. Fresh response proofs are checked separately by the paired SDK.
type legacyCommitInput struct {
	target     Target
	signingKey string
	encoded    string
}

var verifiedLegacyCommits = legacyCommitMemo{entries: make(map[legacyCommitInput]struct{})}

type legacyCommitMemo struct {
	mu      sync.Mutex
	entries map[legacyCommitInput]struct{}
}

func (memo *legacyCommitMemo) contains(input legacyCommitInput) bool {
	memo.mu.Lock()
	defer memo.mu.Unlock()
	_, ok := memo.entries[input]
	return ok
}

func (memo *legacyCommitMemo) add(input legacyCommitInput) {
	memo.mu.Lock()
	defer memo.mu.Unlock()
	if len(memo.entries) == maxLegacyCommitMemo {
		clear(memo.entries)
	}
	memo.entries[input] = struct{}{}
}

// RetainedBytes estimates the heap held by this repository, including record
// capacity and the incremental verification state. It does not copy records.
func (snapshot *SourceAuthenticatedRepository) RetainedBytes() int {
	if snapshot == nil {
		return 0
	}
	size := 1024 + cap(snapshot.repoHash) + cap(snapshot.records)*cachedRecordSlotBytes
	size += len(snapshot.target.Origin) + len(snapshot.target.SpaceURI) + len(snapshot.target.RepoDID) + len(snapshot.target.Epoch)
	size += len(snapshot.revision) + len(snapshot.snapshotID) + len(snapshot.commitCID) + len(snapshot.indexCID)
	if snapshot.setHash != nil {
		size += ltHashStateBytes
	}
	for _, record := range snapshot.records {
		size += cap(record.Value) + len(record.Collection) + len(record.RKey) + len(record.CID)
	}
	return size
}
