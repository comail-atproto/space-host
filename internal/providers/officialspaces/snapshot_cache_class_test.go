package officialspaces

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/spacesdk"
)

func TestSnapshotCacheBackgroundAndDeliveryDoNotEvictOpenTabs(t *testing.T) {
	source := &SourceAuthenticatedRepository{repoHash: make([]byte, 32)}
	commit := signedRepoCommit{Version: commitVersion, Hash: make([]byte, 32)}
	for _, test := range []struct {
		name           string
		entries, bytes int
	}{
		{"entries", 2, 1 << 20},
		{"bytes", 10, 2 * source.RetainedBytes()},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", fmt.Sprint(test.entries))
			t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", fmt.Sprint(test.bytes))
			cache := newSnapshotCache()
			fetches := make(map[string]int)
			read := func(class spacesdk.Class, id string) {
				t.Helper()
				ctx := spacesdk.WithClass(t.Context(), class)
				_, err := cache.getOrFetch(ctx, snapshotCacheKey{readerDID: id, trailingHeadCheck: true}, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
					fetches[id]++
					return source, nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			// Two open tabs fill the cache.
			read(spacesdk.Interactive, "tab-a")
			read(spacesdk.Interactive, "tab-b")
			// Offline deliveries and background checks must not evict them.
			read(spacesdk.Delivery, "offline-delivery-1")
			read(spacesdk.Background, "offline-bg-1")
			read(spacesdk.Delivery, "offline-delivery-2")
			// Both open tabs must still hit the cache without refetching.
			read(spacesdk.Interactive, "tab-a")
			read(spacesdk.Interactive, "tab-b")
			if fetches["tab-a"] != 1 || fetches["tab-b"] != 1 {
				t.Fatalf("background/delivery evicted open tabs: fetches=%v", fetches)
			}
			if len(cache.entries) > test.entries || cache.bytes > test.bytes {
				t.Fatalf("cache exceeded bounds: entries=%d/%d bytes=%d/%d", len(cache.entries), test.entries, cache.bytes, test.bytes)
			}
		})
	}
}

func TestSnapshotCacheDeliveryUpdatesOpenTabWithoutDemoting(t *testing.T) {
	first := &SourceAuthenticatedRepository{revision: "3jzfcijpj2z2a", repoHash: bytes.Repeat([]byte{1}, 32)}
	second := &SourceAuthenticatedRepository{revision: "3jzfcijpj2z2b", repoHash: bytes.Repeat([]byte{2}, 32)}
	commit1 := signedRepoCommit{Version: commitVersion, Revision: first.revision, Hash: first.repoHash}
	commit2 := signedRepoCommit{Version: commitVersion, Revision: second.revision, Hash: second.repoHash}

	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", "2")
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", fmt.Sprint(2*first.RetainedBytes()))
	cache := newSnapshotCache()

	read := func(class spacesdk.Class, id string, commit signedRepoCommit, result *SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, bool) {
		t.Helper()
		var gotPrevious *SourceAuthenticatedRepository
		fetched := false
		ctx := spacesdk.WithClass(t.Context(), class)
		_, err := cache.getOrFetch(ctx, snapshotCacheKey{readerDID: id, trailingHeadCheck: true}, commit, func(previous *SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
			fetched = true
			gotPrevious = previous
			return result, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return gotPrevious, fetched
	}

	read(spacesdk.Interactive, "tab-a", commit1, first)
	read(spacesdk.Interactive, "tab-b", commit1, first)
	// Inbound mail advances an open tab's commit: it should receive the old
	// snapshot for delta refresh and keep the tab protected as interactive.
	previous, fetched := read(spacesdk.Delivery, "tab-a", commit2, second)
	if !fetched || previous != first {
		t.Fatalf("delivery to open tab missed previous snapshot: fetched=%t previous=%v", fetched, previous != nil)
	}
	// An offline delivery must not push out the updated open tab or tab-b.
	read(spacesdk.Delivery, "offline-c", commit1, first)
	if _, fetched := read(spacesdk.Interactive, "tab-a", commit2, second); fetched {
		t.Fatal("open tab was demoted or evicted after inbound delivery")
	}
	if _, fetched := read(spacesdk.Interactive, "tab-b", commit1, first); fetched {
		t.Fatal("other open tab was evicted by offline delivery")
	}
}

func TestSnapshotCacheBackgroundBoundedAndEvictedFirst(t *testing.T) {
	source := &SourceAuthenticatedRepository{repoHash: make([]byte, 32)}
	commit := signedRepoCommit{Version: commitVersion, Hash: make([]byte, 32)}
	size := source.RetainedBytes()
	// Room for 4 snapshots total; background cap is at most half (2).
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", "4")
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", fmt.Sprint(4*size))
	cache := newSnapshotCache()

	fetches := make(map[string]int)
	read := func(class spacesdk.Class, id string) {
		t.Helper()
		ctx := spacesdk.WithClass(t.Context(), class)
		_, err := cache.getOrFetch(ctx, snapshotCacheKey{readerDID: id, trailingHeadCheck: true}, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
			fetches[id]++
			return source, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	read(spacesdk.Interactive, "tab-a")
	read(spacesdk.Interactive, "tab-b")
	read(spacesdk.Delivery, "offline-1")
	read(spacesdk.Delivery, "offline-2")
	// A third offline delivery evicts offline-1 (not tab-a or tab-b).
	read(spacesdk.Delivery, "offline-3")
	if len(cache.entries) > 4 || cache.bytes > 4*size {
		t.Fatalf("cache exceeded bounds: entries=%d bytes=%d", len(cache.entries), cache.bytes)
	}
	// Another open tab evicts background entries before open tabs.
	read(spacesdk.Interactive, "tab-c")
	read(spacesdk.Interactive, "tab-d")
	// All four open tabs must now hit without refetching.
	for _, id := range []string{"tab-a", "tab-b", "tab-c", "tab-d"} {
		read(spacesdk.Interactive, id)
		if fetches[id] != 1 {
			t.Fatalf("open tab %s was evicted: fetches=%v", id, fetches)
		}
	}
	checkSnapshotCacheTiersConsistent(t, cache)
}

func TestSnapshotCacheLargeBudgetCapsBackgroundEntries(t *testing.T) {
	source := &SourceAuthenticatedRepository{repoHash: make([]byte, 32)}
	commit := signedRepoCommit{Version: commitVersion, Hash: make([]byte, 32)}
	// 10k-member sizing: 12,000 entries and 4 GiB total.
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", "12000")
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", "4294967296")
	cache := newSnapshotCache()

	for i := range maxBackgroundSnapshotEntries + 50 {
		key := snapshotCacheKey{readerDID: fmt.Sprintf("offline-%d", i), trailingHeadCheck: true}
		if _, err := cache.getOrFetch(spacesdk.WithClass(t.Context(), spacesdk.Delivery), key, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
			return source, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if cache.background.Len() > maxBackgroundSnapshotEntries || cache.backgroundBytes > maxBackgroundSnapshotBytes {
		t.Fatalf("background tier exceeded cap: entries=%d/%d bytes=%d/%d", cache.background.Len(), maxBackgroundSnapshotEntries, cache.backgroundBytes, maxBackgroundSnapshotBytes)
	}
	// Promoting one offline entry via an interactive read moves it to the interactive list.
	promoted := snapshotCacheKey{readerDID: fmt.Sprintf("offline-%d", maxBackgroundSnapshotEntries+49), trailingHeadCheck: true}
	fetches := 0
	if _, err := cache.getOrFetch(spacesdk.WithClass(t.Context(), spacesdk.Interactive), promoted, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
		fetches++
		return source, nil
	}); err != nil || fetches != 0 {
		t.Fatalf("promotion refetched or failed: fetches=%d err=%v", fetches, err)
	}
	if cache.recent.Len() != 1 {
		t.Fatalf("promoted entry not in interactive list: recent=%d", cache.recent.Len())
	}
	checkSnapshotCacheTiersConsistent(t, cache)
}

func checkSnapshotCacheTiersConsistent(t *testing.T, cache *snapshotCache) {
	t.Helper()
	cache.mu.Lock()
	defer cache.mu.Unlock()
	totalBytes, bgBytes := 0, 0
	for element := cache.recent.Front(); element != nil; element = element.Next() {
		value := element.Value.(cachedSnapshot)
		if value.background || cache.entries[value.key] != element {
			t.Fatalf("interactive entry inconsistent: %+v", value.key)
		}
		totalBytes += value.bytes
	}
	for element := cache.background.Front(); element != nil; element = element.Next() {
		value := element.Value.(cachedSnapshot)
		if !value.background || cache.entries[value.key] != element {
			t.Fatalf("background entry inconsistent: %+v", value.key)
		}
		totalBytes += value.bytes
		bgBytes += value.bytes
	}
	if len(cache.entries) != cache.recent.Len()+cache.background.Len() || cache.bytes != totalBytes || cache.backgroundBytes != bgBytes {
		t.Fatalf("cache accounting drift: entries=%d recent=%d bg=%d bytes=%d/%d bgBytes=%d/%d",
			len(cache.entries), cache.recent.Len(), cache.background.Len(), cache.bytes, totalBytes, cache.backgroundBytes, bgBytes)
	}
}

func TestSnapshotCachePromoteDuringInFlightReduceDoesNotLivelock(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:promote-reduce", latest: fixture.latestJSON, car: fixture.car}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	previous := sourceSnapshots
	sourceSnapshots = newSnapshotCache()
	t.Cleanup(func() { sourceSnapshots = previous })

	// Populate the snapshot in the background tier via a delivery read.
	bgSource, err := client.ReadSourceAuthenticatedRepository(spacesdk.WithClass(t.Context(), spacesdk.Delivery))
	if err != nil {
		t.Fatal(err)
	}
	if sourceSnapshots.background.Len() != 1 || sourceSnapshots.recent.Len() != 0 {
		t.Fatalf("expected 1 background entry, got bg=%d recent=%d", sourceSnapshots.background.Len(), sourceSnapshots.recent.Len())
	}

	started, release := make(chan struct{}), make(chan struct{})
	builds := 0
	reduceErr := make(chan error, 1)
	go func() {
		_, err := bgSource.Reduce(t.Context(), func() (SnapshotReducedState, error) {
			builds++
			close(started)
			<-release
			return &testSnapshotReduction{bytes: 4096}, nil
		})
		reduceErr <- err
	}()
	<-started

	// Promote the snapshot to the interactive tier while Reduce is in flight.
	interactiveSource, err := client.ReadSourceAuthenticatedRepository(spacesdk.WithClass(t.Context(), spacesdk.Interactive))
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	if sourceSnapshots.recent.Len() != 1 || sourceSnapshots.background.Len() != 0 {
		close(release)
		t.Fatalf("expected promoted interactive entry, got recent=%d bg=%d", sourceSnapshots.recent.Len(), sourceSnapshots.background.Len())
	}

	close(release)
	if err := <-reduceErr; err != nil {
		t.Fatalf("in-flight reduce failed: %v", err)
	}

	// A subsequent Reduce must reuse the stored reduction immediately, not livelock.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	state, err := interactiveSource.Reduce(ctx, func() (SnapshotReducedState, error) {
		builds++
		return &testSnapshotReduction{bytes: 4096}, nil
	})
	if err != nil {
		t.Fatalf("post-promotion reduce failed or livelocked: %v", err)
	}
	if state == nil || builds != 1 {
		t.Fatalf("expected cached reduction (builds=1), got state=%v builds=%d", state != nil, builds)
	}
	checkSnapshotCacheTiersConsistent(t, sourceSnapshots)
}

func TestSnapshotCacheBackgroundReduceAndDiscard(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:bg-reduce", latest: fixture.latestJSON, car: fixture.car}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	previous := sourceSnapshots
	sourceSnapshots = newSnapshotCache()
	t.Cleanup(func() { sourceSnapshots = previous })

	source, err := client.ReadSourceAuthenticatedRepository(spacesdk.WithClass(t.Context(), spacesdk.Delivery))
	if err != nil {
		t.Fatal(err)
	}
	baseBytes := sourceSnapshots.backgroundBytes
	if _, err := source.Reduce(t.Context(), func() (SnapshotReducedState, error) {
		return &testSnapshotReduction{bytes: 4096}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if sourceSnapshots.backgroundBytes != baseBytes+4096 {
		t.Fatalf("background reduction bytes=%d want %d", sourceSnapshots.backgroundBytes, baseBytes+4096)
	}
	checkSnapshotCacheTiersConsistent(t, sourceSnapshots)

	source.DiscardReduction()
	if sourceSnapshots.backgroundBytes != baseBytes {
		t.Fatalf("discarded background reduction bytes=%d want %d", sourceSnapshots.backgroundBytes, baseBytes)
	}
	checkSnapshotCacheTiersConsistent(t, sourceSnapshots)
}

func TestSnapshotCacheInteractiveUpgradesInFlightBackgroundFetch(t *testing.T) {
	source := &SourceAuthenticatedRepository{repoHash: make([]byte, 32)}
	commit := signedRepoCommit{Version: commitVersion, Hash: make([]byte, 32)}
	cache := newSnapshotCache()
	key := snapshotCacheKey{readerDID: "did:example:upgrade-flight", trailingHeadCheck: true}

	started, release := make(chan struct{}), make(chan struct{})
	bgDone := make(chan error, 1)
	go func() {
		_, err := cache.getOrFetch(spacesdk.WithClass(t.Context(), spacesdk.Delivery), key, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
			close(started)
			<-release
			return source, nil
		})
		bgDone <- err
	}()
	<-started

	interactiveDone := make(chan error, 1)
	go func() {
		_, err := cache.getOrFetch(spacesdk.WithClass(t.Context(), spacesdk.Interactive), key, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
			t.Error("interactive caller did not coalesce with in-flight delivery fetch")
			return source, nil
		})
		interactiveDone <- err
	}()
	// Wait until the interactive caller has upgraded flight.interactive.
	deadline := time.Now().Add(2 * time.Second)
	for {
		cache.mu.Lock()
		upgraded := cache.flights[key] != nil && cache.flights[key].interactive
		cache.mu.Unlock()
		if upgraded {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("interactive caller did not upgrade in-flight fetch")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	if err := <-bgDone; err != nil {
		t.Fatal(err)
	}
	if err := <-interactiveDone; err != nil {
		t.Fatal(err)
	}
	if cache.recent.Len() != 1 || cache.background.Len() != 0 {
		t.Fatalf("upgraded flight landed in wrong tier: recent=%d bg=%d", cache.recent.Len(), cache.background.Len())
	}
	checkSnapshotCacheTiersConsistent(t, cache)
}

func TestSnapshotWarmExportPrioritizesInteractiveOverBackground(t *testing.T) {
	_, client, data := warmDeltaHints(t)
	previous := sourceSnapshots
	sourceSnapshots = newSnapshotCache()
	t.Cleanup(func() { sourceSnapshots = previous })

	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	sourceSnapshots.mu.Lock()
	var base cachedSnapshot
	for _, entry := range sourceSnapshots.entries {
		base = entry.Value.(cachedSnapshot)
		break
	}
	sourceSnapshots.mu.Unlock()
	sourceSnapshots.invalidate(base.key)

	openKey := snapshotCacheKey{target: client.target, readerDID: "did:example:open-tab-warm", trailingHeadCheck: true}
	bgKey := snapshotCacheKey{target: client.target, readerDID: "did:example:offline-bg-warm", trailingHeadCheck: true}
	commit := signedRepoCommit{Version: commitVersion, Revision: base.snapshot.revision, Hash: base.snapshot.repoHash}

	// Open tab is read first, then a newer background read arrives.
	if _, err := sourceSnapshots.getOrFetch(spacesdk.WithClass(t.Context(), spacesdk.Interactive), openKey, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
		return base.snapshot, nil
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	if _, err := sourceSnapshots.getOrFetch(spacesdk.WithClass(t.Context(), spacesdk.Delivery), bgKey, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
		return base.snapshot, nil
	}); err != nil {
		t.Fatal(err)
	}

	// Export budget fits one snapshot: the open tab must win over the newer offline delivery.
	candidates := snapshotExportCandidates(base.snapshot.RetainedBytes())
	if len(candidates) == 0 || candidates[0].key != openKey {
		t.Fatalf("warm export prioritized background over open tab: first=%+v", candidates)
	}
}
