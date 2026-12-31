package authorityv3

import (
	"fmt"
	"runtime"
	"testing"
)

// Dropping one mailbox's summaries must cost about that mailbox, not the whole
// cache. It runs after every failed list read, and a busy broker caches
// hundreds of thousands of summaries.
func TestDroppingOneMailboxDoesNotCopyTheWholeCache(t *testing.T) {
	cache := newInventorySummaryCache(64 << 20)
	target := testOfficialEngineTarget()
	value := cachedInventorySummary{versions: []verifiedSummaryVersion{{"rkey", "source"}}}
	const others, perMailbox = 500, 100
	for mailbox := range others + 1 {
		scope := inventorySummaryScope{target, fmt.Sprintf("did:example:reader-%d", mailbox)}
		for message := range perMailbox {
			cache.add(inventorySummaryKey{scope, fmt.Sprintf("cid-%d-%d", mailbox, message), "sha", 1}, value)
		}
	}
	if got := cache.values.Len(); got != (others+1)*perMailbox {
		t.Fatalf("cached %d summaries", got)
	}
	dropped := inventorySummaryScope{target, "did:example:reader-0"}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cache.invalidate(dropped)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 256<<10 {
		t.Fatalf("dropping %d summaries allocated %d bytes", perMailbox, allocated)
	}
	if got := cache.values.Len(); got != others*perMailbox {
		t.Fatalf("%d summaries left, want %d", got, others*perMailbox)
	}
	for _, key := range cache.values.Keys() {
		if key.scope == dropped {
			t.Fatal("a dropped mailbox's summary is still cached")
		}
	}
	// Evicted and dropped summaries leave nothing behind in the index.
	for cache.values.Len() > 0 {
		cache.values.RemoveOldest()
	}
	if len(cache.scopes) != 0 || cache.bytes.Load() != 0 {
		t.Fatalf("index holds %d mailboxes and %d bytes after the cache emptied", len(cache.scopes), cache.bytes.Load())
	}
}
