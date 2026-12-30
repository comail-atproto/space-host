package mailboxstate

import (
	"container/list"
	"crypto/sha256"
	"maps"
	"os"
	"slices"
	"strconv"
	"sync"
)

// Unpacking a cached mailbox decodes all of it as JSON on every list and
// read. Keep the unpacked form of the most recently used mailboxes, within a
// byte budget, keyed by the hash of the packed bytes: the same packed bytes
// always unpack to the same mailbox. The kept copy is never handed out. Each
// request gets its own clone, and the clone's seal is checked, so a copy
// changed in memory is dropped and never served.
const defaultHotMailboxBytes = 64 << 20

var hotMailboxes = newHotMailboxCache(hotMailboxLimit())

func hotMailboxLimit() int {
	value, err := strconv.Atoi(os.Getenv("COMAIL_SPACES_HOT_MAILBOX_BYTES"))
	if err != nil || value < 0 {
		return defaultHotMailboxBytes
	}
	return value
}

type hotMailboxCache struct {
	mu              sync.Mutex
	entries         map[[sha256.Size]byte]*list.Element
	recent          list.List
	bytes, maxBytes int
}

type hotMailbox struct {
	key   [sha256.Size]byte
	state *ReducedSourceState
	size  int
}

func newHotMailboxCache(maxBytes int) *hotMailboxCache {
	return &hotMailboxCache{entries: make(map[[sha256.Size]byte]*list.Element), maxBytes: maxBytes}
}

func (cache *hotMailboxCache) get(key [sha256.Size]byte) *ReducedSourceState {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry := cache.entries[key]
	if entry == nil {
		return nil
	}
	cache.recent.MoveToFront(entry)
	return entry.Value.(hotMailbox).state
}

func (cache *hotMailboxCache) put(key [sha256.Size]byte, state *ReducedSourceState, size int) {
	if state == nil || size <= 0 || size > cache.maxBytes {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if entry := cache.entries[key]; entry != nil {
		cache.recent.MoveToFront(entry)
		return
	}
	cache.entries[key] = cache.recent.PushFront(hotMailbox{key: key, state: state, size: size})
	cache.bytes += size
	for cache.bytes > cache.maxBytes {
		cache.removeLocked(cache.recent.Back())
	}
}

// drop removes key only while it still holds state, so a stale drop cannot
// remove a replacement.
func (cache *hotMailboxCache) drop(key [sha256.Size]byte, state *ReducedSourceState) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if entry := cache.entries[key]; entry != nil && entry.Value.(hotMailbox).state == state {
		cache.removeLocked(entry)
	}
}

func (cache *hotMailboxCache) removeLocked(entry *list.Element) {
	value := cache.recent.Remove(entry).(hotMailbox)
	delete(cache.entries, value.key)
	cache.bytes -= value.size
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
