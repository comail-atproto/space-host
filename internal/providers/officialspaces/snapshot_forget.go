package officialspaces

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/warmcache"
)

// ForgetScope names cached reads to drop when a member's access ends. DID is
// required. An empty Origin or SpaceURI matches every PDS or every Space.
//
//   - Access removed, or the account closed or deleted: {DID}.
//   - The member's PDS moved: {DID, Origin: the old PDS}.
//   - Access to one shared Space removed: {DID, SpaceURI}.
type ForgetScope struct {
	DID      string
	Origin   string
	SpaceURI string
}

// Matches reports whether a cached read for target by reader falls in the
// scope. A read matches the member as reader or as the repository owner.
func (scope ForgetScope) Matches(origin, spaceURI, repoDID, reader string) bool {
	if scope.DID == "" || (repoDID != scope.DID && reader != scope.DID) {
		return false
	}
	return (scope.Origin == "" || origin == scope.Origin) && (scope.SpaceURI == "" || spaceURI == scope.SpaceURI)
}

func (scope ForgetScope) matchesKey(key snapshotCacheKey) bool {
	return scope.Matches(key.target.Origin, key.target.SpaceURI, key.target.RepoDID, key.readerDID)
}

// Recent forgets also keep warm cache hints saved before them from coming
// back after a restart in this process. A saved hint expires anyway.
const maxForgetTombstones = 1024

type forgetTombstone struct {
	scope ForgetScope
	at    time.Time
}

var forgetting struct {
	mu        sync.Mutex
	listeners []func(ForgetScope)
}

// OnForget registers a cache outside this package that holds member data,
// so Forget clears it too.
func OnForget(listener func(ForgetScope)) {
	forgetting.mu.Lock()
	defer forgetting.mu.Unlock()
	forgetting.listeners = append(forgetting.listeners, listener)
}

// Forget drops every cached snapshot, its reduction and their unpacked copies
// in scope, and keeps fetches already running from storing theirs. A member's
// other devices and Spaces outside the scope keep their cache.
func Forget(scope ForgetScope) {
	if scope.DID == "" {
		return
	}
	forgetting.mu.Lock()
	listeners := slices.Clone(forgetting.listeners)
	forgetting.mu.Unlock()

	sourceSnapshots.forget(scope)
	for _, listener := range listeners {
		listener(scope)
	}
}

func (cache *snapshotCache) forget(scope ForgetScope) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	kept := cache.tombstones[:0]
	for _, tombstone := range cache.tombstones {
		if !warmcache.HintExpired(tombstone.at) {
			kept = append(kept, tombstone)
		}
	}
	cache.tombstones = append(kept, forgetTombstone{scope: scope, at: time.Now()})
	if excess := len(cache.tombstones) - maxForgetTombstones; excess > 0 {
		cache.tombstones = cache.tombstones[excess:]
	}
	for key, entry := range cache.entries {
		if scope.matchesKey(key) {
			cache.remove(entry)
		}
	}
	for key, flight := range cache.flights {
		if scope.matchesKey(key) {
			flight.invalidated = true
		}
	}
}

// forgottenSince reports whether a hint verified at lastVerified falls in a
// scope forgotten after it. The caller holds mu.
func (cache *snapshotCache) forgottenSince(key snapshotCacheKey, lastVerified time.Time) bool {
	for _, tombstone := range cache.tombstones {
		if !tombstone.at.Before(lastVerified) && tombstone.scope.matchesKey(key) {
			return true
		}
	}
	return false
}

// forgetAfterReadError drops a member's cache when a read proves their
// access ended. A shared Space only drops that Space, because the member's
// own access goes on. Other failures keep the existing per-read invalidation.
func forgetAfterReadError(target Target, reader string, err error) {
	if reader == "" || err == nil {
		return
	}
	var scope ForgetScope
	var mismatch *repository.TargetMismatchError
	switch {
	case errors.As(err, &mismatch) && mismatch.Reason() == "repo_pds_origin":
		scope = ForgetScope{DID: target.RepoDID, Origin: target.Origin}
	case errors.Is(err, ErrReauthorizationRequired) || errors.Is(err, repository.ErrRevoked):
		scope = ForgetScope{DID: reader}
		if spaceAuthority(target.SpaceURI) != target.RepoDID {
			scope.SpaceURI = target.SpaceURI
		}
	default:
		return
	}
	Forget(scope)
}

func spaceAuthority(spaceURI string) string {
	authority, _, _ := strings.Cut(strings.TrimPrefix(spaceURI, "at://"), "/")
	return authority
}
