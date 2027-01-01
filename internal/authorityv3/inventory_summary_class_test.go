package authorityv3

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

func TestInventorySummaryBackgroundDoesNotEvictOpenTabs(t *testing.T) {
	shared := inventorySummaries
	t.Cleanup(func() { inventorySummaries = shared })

	target, base := summaryInventoryBase()
	openTab := newSummaryInventoryFixture(t, target, "did:plc:open-tab-summaries", base)
	offline := newSummaryInventoryFixture(t, target, "did:plc:offline-bg-summaries", base)
	subjectPad := strings.Repeat("s", 1<<10)
	for i := range 2 {
		openTab.put(fmt.Sprintf("open-%d", i), fmt.Sprintf("Subject: Open %d %s\r\n\r\nBody", i, subjectPad))
		offline.put(fmt.Sprintf("off-%d", i), fmt.Sprintf("Subject: Offline %d %s\r\n\r\nBody", i, subjectPad))
	}

	// Measure the exact size of the two open-tab summaries, then size the cache
	// tightly around them so any background insertion would have to evict them.
	inventorySummaries = newInventorySummaryCache(1 << 20)
	query := summaryInventoryQuery(target)
	if _, err := openTab.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	exact := int(inventorySummaries.bytes.Load())
	inventorySummaries = newInventorySummaryCache(exact)
	openTab.fetches, offline.fetches = 0, 0

	if _, err := openTab.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	if openTab.fetches != 2 {
		t.Fatalf("cold open tab fetches=%d want 2", openTab.fetches)
	}

	// Background and delivery inventory scans must not evict open tabs' summaries.
	for _, class := range []spacesdk.Class{spacesdk.Background, spacesdk.Delivery} {
		if _, err := offline.engine.Inventory(spacesdk.WithClass(t.Context(), class), query); err != nil {
			t.Fatal(err)
		}
	}
	if inventorySummaries.bytes.Load() > int64(exact) {
		t.Fatalf("summary cache exceeded limit: bytes=%d limit=%d", inventorySummaries.bytes.Load(), exact)
	}

	// Open tab summaries must still be cached with zero blob refetches.
	openTab.fetches = 0
	if _, err := openTab.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	if openTab.fetches != 0 {
		t.Fatalf("background/delivery evicted open tab summaries: refetches=%d", openTab.fetches)
	}
}

func TestInventorySummaryBackgroundPromotionForgetAndHandover(t *testing.T) {
	shared := inventorySummaries
	t.Cleanup(func() { inventorySummaries = shared })

	target, base := summaryInventoryBase()
	openTab := newSummaryInventoryFixture(t, target, "did:plc:open-tab-promo", base)
	offline := newSummaryInventoryFixture(t, target, "did:plc:offline-bg-promo", base)
	openTab.put("open-0", "Subject: Open\r\n\r\nBody")
	offline.put("off-0", "Subject: Offline\r\n\r\nBody")

	inventorySummaries = newInventorySummaryCache(1 << 20)
	query := summaryInventoryQuery(target)

	// Open tab entry is interactive; offline entry is background.
	if _, err := openTab.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	if _, err := offline.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Background), query); err != nil {
		t.Fatal(err)
	}

	// Warm handover exports open tabs' summaries, not background scans.
	exported, err := ExportSummaryHints(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(exported, []byte("did:plc:open-tab-promo")) {
		t.Fatal("warm handover omitted open tab summary")
	}
	if bytes.Contains(exported, []byte("did:plc:offline-bg-promo")) {
		t.Fatal("warm handover included background summary")
	}

	// A background hit reuses the cached background summary without refetching.
	offline.fetches = 0
	if _, err := offline.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Background), query); err != nil {
		t.Fatal(err)
	}
	if offline.fetches != 0 {
		t.Fatalf("background summary did not reuse cache: fetches=%d", offline.fetches)
	}

	// Forget clears background summaries too.
	inventorySummaries.forget(officialspaces.ForgetScope{DID: "did:plc:offline-bg-promo"})
	if _, err := offline.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Background), query); err != nil {
		t.Fatal(err)
	}
	if offline.fetches != 1 {
		t.Fatalf("forget did not clear background summary: fetches=%d", offline.fetches)
	}

	// An interactive read promotes the background summary so handover includes it.
	offline.fetches = 0
	if _, err := offline.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	if offline.fetches != 0 {
		t.Fatalf("interactive read refetched cached background summary: fetches=%d", offline.fetches)
	}
	exported, err = ExportSummaryHints(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(exported, []byte("did:plc:offline-bg-promo")) {
		t.Fatal("interactive hit did not promote background summary")
	}
	checkSummaryCacheConsistent(t, inventorySummaries)
}

func TestInventorySummaryPromoteDoesNotResurrectForgottenOrClobberUpdates(t *testing.T) {
	shared := inventorySummaries
	t.Cleanup(func() { inventorySummaries = shared })

	target, base := summaryInventoryBase()
	f := newSummaryInventoryFixture(t, target, "did:plc:promote-forget-race", base)
	f.put("msg-0", "Subject: Private\r\n\r\nBody")
	query := summaryInventoryQuery(target)

	inventorySummaries = newInventorySummaryCache(1 << 20)
	if _, err := f.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Background), query); err != nil {
		t.Fatal(err)
	}
	keys := inventorySummaries.background.Keys()
	if len(keys) != 1 {
		t.Fatalf("expected 1 background key, got %d", len(keys))
	}
	key := keys[0]

	// Hold writeMu while an interactive lookup reads from background, then
	// delete the entry as drop/Forget would before releasing writeMu.
	inventorySummaries.writeMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := f.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query)
		done <- err
	}()
	// Give the goroutine time to read from background and block on writeMu.
	time.Sleep(20 * time.Millisecond)
	inventorySummaries.background.Remove(key)
	inventorySummaries.writeMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if inventorySummaries.values.Contains(key) || inventorySummaries.background.Contains(key) {
		t.Fatal("interactive promotion resurrected a forgotten/dropped background summary")
	}
	checkSummaryCacheConsistent(t, inventorySummaries)

	// Verify concurrent interactive promotion against an update does not
	// clobber a newer verifiedSummaryVersion added before promotion commits.
	if _, err := f.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Background), query); err != nil {
		t.Fatal(err)
	}
	newerVersion := verifiedSummaryVersion{rkey: "newer-rkey", sourceKey: "newer-source"}
	inventorySummaries.writeMu.Lock()
	go func() {
		_, err := f.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	current, ok := inventorySummaries.background.Peek(key)
	if !ok {
		inventorySummaries.writeMu.Unlock()
		t.Fatal("missing background summary")
	}
	current.versions = append(append([]verifiedSummaryVersion(nil), current.versions...), newerVersion)
	current.bytes = inventorySummaryBytes(key, current)
	inventorySummaries.background.Remove(key)
	inventorySummaries.recordScope(key)
	inventorySummaries.bytes.Add(int64(current.bytes))
	inventorySummaries.backgroundBytes.Add(int64(current.bytes))
	inventorySummaries.background.Add(key, current)
	inventorySummaries.writeMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	promoted, ok := inventorySummaries.values.Peek(key)
	if !ok {
		t.Fatal("expected updated summary to be promoted")
	}
	foundNewer := false
	for _, v := range promoted.versions {
		if v == newerVersion {
			foundNewer = true
		}
	}
	if !foundNewer {
		t.Fatalf("promotion clobbered newer verified version: versions=%+v", promoted.versions)
	}
	checkSummaryCacheConsistent(t, inventorySummaries)
}

func TestInventorySummaryBackgroundHitDoesNotBumpInteractiveLRU(t *testing.T) {
	shared := inventorySummaries
	t.Cleanup(func() { inventorySummaries = shared })

	target, base := summaryInventoryBase()
	a := newSummaryInventoryFixture(t, target, "did:plc:lru-a", base)
	b := newSummaryInventoryFixture(t, target, "did:plc:lru-b", base)
	c := newSummaryInventoryFixture(t, target, "did:plc:lru-c", base)
	pad := strings.Repeat("p", 1<<10)
	a.put("a", "Subject: A "+pad+"\r\n\r\nBody")
	b.put("b", "Subject: B "+pad+"\r\n\r\nBody")
	c.put("c", "Subject: C "+pad+"\r\n\r\nBody")

	inventorySummaries = newInventorySummaryCache(1 << 20)
	query := summaryInventoryQuery(target)
	if _, err := a.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	oneSize := int(inventorySummaries.bytes.Load())
	// Room for exactly 2 interactive summaries.
	inventorySummaries = newInventorySummaryCache(2 * oneSize)
	a.fetches, b.fetches, c.fetches = 0, 0, 0

	if _, err := a.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	// Background read hitting a must not bump a ahead of b in interactive LRU.
	if _, err := a.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Background), query); err != nil {
		t.Fatal(err)
	}
	// Inserting c must evict a (oldest interactive), leaving b cached.
	if _, err := c.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	b.fetches = 0
	if _, err := b.engine.Inventory(spacesdk.WithClass(t.Context(), spacesdk.Interactive), query); err != nil {
		t.Fatal(err)
	}
	if b.fetches != 0 {
		t.Fatalf("background hit bumped older interactive summary and caused b to be evicted: fetches=%d", b.fetches)
	}
	checkSummaryCacheConsistent(t, inventorySummaries)
}

func TestInventorySummaryBackgroundCapNonDemotionAndConcurrentForget(t *testing.T) {
	cache := newInventorySummaryCache(16 << 10)
	// backgroundMaxBytes is min(16 KiB / 2, 64 MiB) = 8 KiB.
	scope := func(id string) inventorySummaryScope {
		return inventorySummaryScope{target: Target{RepoDID: id}, reader: id}
	}
	// Insert interactive entry; background update on the same key must keep it interactive.
	openKey := inventorySummaryKey{scope: scope("did:plc:open"), cid: "cid-open", sha256: "digest", size: 1}
	cache.add(openKey, cachedInventorySummary{lastVerified: time.Now()})
	cache.addBackground(openKey, cachedInventorySummary{lastVerified: time.Now().Add(time.Minute)})
	if !cache.values.Contains(openKey) || cache.background.Contains(openKey) {
		t.Fatal("background update demoted an interactive summary")
	}

	// Fill background past backgroundMaxBytes (8 KiB): oldest background entries evict, cap holds.
	for i := range 20 {
		k := inventorySummaryKey{scope: scope(fmt.Sprintf("did:plc:bg-%d", i)), cid: fmt.Sprintf("cid-%d", i), sha256: "digest", size: 1}
		cache.addBackground(k, cachedInventorySummary{lastVerified: time.Now()})
	}
	if cache.backgroundBytes.Load() > cache.backgroundMaxBytes {
		t.Fatalf("background summary bytes=%d exceeded cap=%d", cache.backgroundBytes.Load(), cache.backgroundMaxBytes)
	}
	if !cache.values.Contains(openKey) {
		t.Fatal("background insertions evicted interactive summary")
	}
	checkSummaryCacheConsistent(t, cache)

	// Concurrent forget vs background adds/drops must preserve accounting invariants.
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			s := scope(fmt.Sprintf("did:plc:race-%d", worker))
			for j := range 50 {
				k := inventorySummaryKey{scope: s, cid: fmt.Sprintf("cid-%d", j%5), sha256: "digest", size: 1}
				cache.addBackground(k, cachedInventorySummary{lastVerified: time.Now()})
				cache.drop(s)
			}
		}(i)
	}
	wg.Wait()
	checkSummaryCacheConsistent(t, cache)
}

func checkSummaryCacheConsistent(t *testing.T, cache *inventorySummaryCache) {
	t.Helper()
	cache.writeMu.Lock()
	defer cache.writeMu.Unlock()
	var totalBytes, bgBytes int64
	expectedScopes := make(map[inventorySummaryScope]map[summaryBlob]struct{})
	record := func(k inventorySummaryKey) {
		if expectedScopes[k.scope] == nil {
			expectedScopes[k.scope] = make(map[summaryBlob]struct{})
		}
		expectedScopes[k.scope][summaryBlob{k.cid, k.sha256, k.size}] = struct{}{}
	}
	for _, k := range cache.values.Keys() {
		v, ok := cache.values.Peek(k)
		if !ok {
			continue
		}
		if cache.background.Contains(k) {
			t.Fatalf("key %+v present in both values and background", k)
		}
		totalBytes += int64(v.bytes)
		record(k)
	}
	for _, k := range cache.background.Keys() {
		v, ok := cache.background.Peek(k)
		if !ok {
			continue
		}
		totalBytes += int64(v.bytes)
		bgBytes += int64(v.bytes)
		record(k)
	}
	if cache.bytes.Load() != totalBytes || cache.backgroundBytes.Load() != bgBytes {
		t.Fatalf("summary byte accounting drift: bytes=%d/%d bgBytes=%d/%d",
			cache.bytes.Load(), totalBytes, cache.backgroundBytes.Load(), bgBytes)
	}
	cache.scopeMu.Lock()
	defer cache.scopeMu.Unlock()
	if len(cache.scopes) != len(expectedScopes) {
		t.Fatalf("scope index count=%d want %d", len(cache.scopes), len(expectedScopes))
	}
	for s, wantBlobs := range expectedScopes {
		gotBlobs := cache.scopes[s]
		if len(gotBlobs) != len(wantBlobs) {
			t.Fatalf("scope %+v blobs=%d want %d", s, len(gotBlobs), len(wantBlobs))
		}
		for b := range wantBlobs {
			if _, ok := gotBlobs[b]; !ok {
				t.Fatalf("scope %+v missing blob %+v", s, b)
			}
		}
	}
}
