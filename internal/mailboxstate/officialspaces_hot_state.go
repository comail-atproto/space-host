package mailboxstate

import (
	"container/list"
	"maps"
	"os"
	"slices"
	"strconv"
	"sync"
)

// Unpacking a cached mailbox decodes all of it as JSON on every list and
// read. Keep the unpacked form of the most recently used mailboxes, within a
// byte budget. Each copy belongs to one packed mailbox, the one held by one
// snapshot cache entry, so it is only reachable through that entry. When the
// entry drops its reduction (eviction, a new commit, a failed or revoked
// read, a bad seal), DiscardDerivedCopies drops the copy with it. The kept
// copy is never handed out: each request gets its own clone, and the clone's
// seal is checked, so a copy changed in memory is dropped and never served.
const defaultHotMailboxBytes = 64 << 20

var hotMailboxes = newHotMailboxCache(hotMailboxLimit())

// HotMailboxMaxBytes returns the configured hot mailbox cache byte limit.
func HotMailboxMaxBytes() int64 { return int64(hotMailboxLimit()) }

func hotMailboxLimit() int {
	value, err := strconv.Atoi(os.Getenv("COMAIL_SPACES_HOT_MAILBOX_BYTES"))
	if err != nil || value < 0 {
		return defaultHotMailboxBytes
	}
	return value
}

// hotMailboxCache guards the hot fields of every cachedSourceState.
type hotMailboxCache struct {
	mu              sync.Mutex
	recent          list.List // of *cachedSourceState
	bytes, maxBytes int
}

func newHotMailboxCache(maxBytes int) *hotMailboxCache {
	return &hotMailboxCache{maxBytes: maxBytes}
}

func (cache *hotMailboxCache) get(holder *cachedSourceState) *ReducedSourceState {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if holder.hot == nil {
		return nil
	}
	cache.recent.MoveToFront(holder.hotEntry)
	return holder.hot
}

func (cache *hotMailboxCache) put(holder *cachedSourceState, state *ReducedSourceState) {
	if state == nil || holder.unpacked <= 0 || holder.unpacked > cache.maxBytes {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if holder.discarded || holder.hot != nil {
		return
	}
	holder.hot, holder.hotEntry = state, cache.recent.PushFront(holder)
	cache.bytes += holder.unpacked
	for cache.bytes > cache.maxBytes {
		cache.clearLocked(cache.recent.Back().Value.(*cachedSourceState))
	}
}

// drop removes holder's copy only while it is still state, so a stale drop
// cannot remove a replacement.
func (cache *hotMailboxCache) drop(holder *cachedSourceState, state *ReducedSourceState) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if holder.hot == state {
		cache.clearLocked(holder)
	}
}

// discard removes holder's copy and keeps it from getting another one.
func (cache *hotMailboxCache) discard(holder *cachedSourceState) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	holder.discarded = true
	cache.clearLocked(holder)
}

func (cache *hotMailboxCache) clearLocked(holder *cachedSourceState) {
	if holder.hot == nil {
		return
	}
	cache.recent.Remove(holder.hotEntry)
	cache.bytes -= holder.unpacked
	holder.hot, holder.hotEntry = nil, nil
}

// cloneHotMailbox gives each request its own backing arrays, as unpacking
// does. It keeps nil and empty apart because the seal tells them apart.
func cloneHotMailbox(state *ReducedSourceState) *ReducedSourceState {
	result := *state
	result.messages = slices.Clone(state.messages)
	for i := range result.messages {
		result.messages[i].Record.References = slices.Clone(state.messages[i].Record.References)
	}
	result.messageStates = slices.Clone(state.messageStates)
	for i, source := range state.messageStates {
		target := &result.messageStates[i]
		target.MailboxIDs = slices.Clone(source.MailboxIDs)
		target.Keywords = slices.Clone(source.Keywords)
		target.Heads = slices.Clone(source.Heads)
		target.MembershipEpochs = maps.Clone(source.MembershipEpochs)
	}
	result.folders = slices.Clone(state.folders)
	for i := range result.folders {
		result.folders[i].Heads = slices.Clone(state.folders[i].Heads)
	}
	result.submissions = slices.Clone(state.submissions)
	for i, source := range state.submissions {
		target := &result.submissions[i]
		target.Intent.Recipients = slices.Clone(source.Intent.Recipients)
		target.Intent.DSNNotify = slices.Clone(source.Intent.DSNNotify)
		target.Decisions = slices.Clone(source.Decisions)
		for j := range target.Decisions {
			target.Decisions[j].Recipients = slices.Clone(source.Decisions[j].Recipients)
		}
		target.Results = slices.Clone(source.Results)
		for j := range target.Results {
			target.Results[j].Outcomes = slices.Clone(source.Results[j].Outcomes)
		}
		if source.LastResult != nil {
			last := *source.LastResult
			last.Outcomes = slices.Clone(source.LastResult.Outcomes)
			target.LastResult = &last
		}
		target.PendingRecipients = slices.Clone(source.PendingRecipients)
	}
	result.imapIdentities = slices.Clone(state.imapIdentities)
	return &result
}
