package authorityv3

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestInventoryContinuationReleasesIdleSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache inventoryContinuationCache
		engine := &OfficialEngine{}
		cache.keep(engine, Snapshot{SnapshotID: "snapshot", Messages: []MessageVersion{{Raw: make([]byte, 1<<20)}}})
		time.Sleep(inventoryContinuationReuse - time.Nanosecond)
		synctest.Wait()
		cache.mu.Lock()
		if engine.inventoryRead == nil {
			cache.mu.Unlock()
			t.Fatal("snapshot expired inside the continuation window")
		}
		cache.mu.Unlock()
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if engine.inventoryRead != nil || cache.bytes != 0 || cache.oldest.Len() != 0 || cache.timer != nil {
			t.Fatal("idle continuation still retains data after the window")
		}
	})
}

func TestInventoryContinuationSharedBound(t *testing.T) {
	engines := make([]*OfficialEngine, 100)
	t.Cleanup(func() {
		for _, engine := range engines {
			if engine != nil {
				engine.keepInventory(Snapshot{})
			}
		}
	})
	for i := range engines {
		engines[i] = &OfficialEngine{}
		engines[i].keepInventory(Snapshot{SnapshotID: "snapshot", Messages: []MessageVersion{{Raw: make([]byte, 1<<20)}}})
	}
	retained := 0
	for _, engine := range engines {
		inventoryContinuations.mu.Lock()
		if engine.inventoryRead != nil {
			for _, message := range engine.inventoryRead.snapshot.Messages {
				retained += cap(message.Raw)
			}
		}
		inventoryContinuations.mu.Unlock()
	}
	t.Logf("100 engines, 1 MiB each: retained raw bytes=%d", retained)
	if retained > 64<<20 {
		t.Fatalf("shared continuation data exceeds 64 MiB: %d", retained)
	}
	inventoryContinuations.mu.Lock()
	defer inventoryContinuations.mu.Unlock()
	if inventoryContinuations.bytes > inventoryContinuationCacheBytes {
		t.Fatal("shared byte accounting exceeds its bound")
	}
	if engines[0].inventoryRead != nil || engines[len(engines)-1].inventoryRead == nil {
		t.Fatal("shared bound must evict the oldest inventory first")
	}
}

func TestInventoryExpiredContinuationKeepsConflict(t *testing.T) {
	target := testOfficialEngineTarget()
	snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	id := "sha256-" + strings.Repeat("2", 64)
	snapshot.States = []MessageState{{LogicalMessageID: id, Version: id}}
	snapshot.Messages = []MessageVersion{{RKey: id, LogicalMessageID: id}}
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	engine.now = func() time.Time { return now }
	reads := 0
	engine.readInventory = func(context.Context) (Snapshot, error) { reads++; return snapshot, nil }
	page, err := engine.Inventory(t.Context(), inventoryRequest{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(inventoryContinuationReuse)
	snapshot.SnapshotID = "sha256-" + strings.Repeat("3", 64)
	_, err = engine.Inventory(t.Context(), inventoryRequest{SnapshotID: page.SnapshotID, After: id, Limit: 1})
	if !errors.Is(err, ErrConflict) || reads != 2 {
		t.Fatalf("expired continuation: reads=%d err=%v", reads, err)
	}
}

func TestInventoryVerificationFailureDropsContinuation(t *testing.T) {
	target := testOfficialEngineTarget()
	snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine.keepInventory(snapshot)
	engine.readInventory = func(context.Context) (Snapshot, error) { return Snapshot{}, mailbox.ErrIntegrity }
	if _, err := engine.Inventory(t.Context(), inventoryRequest{Limit: 1}); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatal(err)
	}
	inventoryContinuations.mu.Lock()
	defer inventoryContinuations.mu.Unlock()
	if engine.inventoryRead != nil {
		t.Fatal("failed verification retained a continuation")
	}
}

func TestInventoryContinuationCountsSourceAndCapacity(t *testing.T) {
	for name, snapshot := range map[string]Snapshot{
		"verified source": {SnapshotID: "snapshot", inventory: &inventorySource{retainedBytes: inventoryContinuationCacheBytes}},
		"raw capacity":    {SnapshotID: "snapshot", Messages: []MessageVersion{{Raw: make([]byte, 0, inventoryContinuationCacheBytes)}}},
	} {
		t.Run(name, func(t *testing.T) {
			engine := &OfficialEngine{}
			engine.keepInventory(snapshot)
			inventoryContinuations.mu.Lock()
			defer inventoryContinuations.mu.Unlock()
			if engine.inventoryRead != nil {
				t.Fatal("retained a snapshot larger than the shared bound")
			}
		})
	}
}

func TestInventoryContinuationConcurrentEngines(t *testing.T) {
	var group sync.WaitGroup
	for range 100 {
		group.Go(func() {
			engine := &OfficialEngine{}
			snapshot := Snapshot{SnapshotID: "snapshot", Messages: []MessageVersion{{Raw: make([]byte, 1<<20)}}}
			engine.keepInventory(snapshot)
			engine.continuedInventory(inventoryRequest{SnapshotID: "snapshot", After: "after"})
			engine.keepInventory(Snapshot{})
		})
	}
	group.Wait()
	inventoryContinuations.mu.Lock()
	defer inventoryContinuations.mu.Unlock()
	if inventoryContinuations.bytes > inventoryContinuationCacheBytes {
		t.Fatal("concurrent engines exceeded shared bound")
	}
}
