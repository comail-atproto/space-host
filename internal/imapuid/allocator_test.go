package imapuid

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func TestAllocatorRecoversCommittedLostReplyWithoutAnotherIdentityRecord(t *testing.T) {
	store := newMemoryStore()
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}

	folder, err := allocator.EnsureFolder(t.Context(), testFolder)
	if err != nil {
		t.Fatal(err)
	}
	store.loseNextReply = true
	binding := MessageBinding{
		FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpoch,
	}
	firstBatch, err := allocator.EnsureMessages(t.Context(), []MessageBinding{binding})
	if err != nil {
		t.Fatal(err)
	}

	// A fresh allocator has no local history. It must recover the same result
	// from stored records after a process restart.
	restarted, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	replayedFolder, err := restarted.EnsureFolder(t.Context(), testFolder)
	if err != nil {
		t.Fatal(err)
	}
	replayedBatch, err := restarted.EnsureMessages(t.Context(), []MessageBinding{binding})
	if err != nil {
		t.Fatal(err)
	}
	if folder != replayedFolder || firstBatch[0] != replayedBatch[0] {
		t.Fatalf("PDS replay changed identities: folder=%+v/%+v message=%+v/%+v", folder, replayedFolder, firstBatch[0], replayedBatch[0])
	}
	if got := store.recordCount(); got != 2 {
		t.Fatalf("identity records = %d, want one folder and one message record", got)
	}
}

func TestAllocatorSerializesConcurrentUIDAllocation(t *testing.T) {
	store := newMemoryStore()
	first, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.EnsureFolder(t.Context(), testFolder); err != nil {
		t.Fatal(err)
	}

	bindings := []MessageBinding{
		{FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpoch},
		{FolderID: testFolder, LogicalMessageID: "sha256-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", Version: testVersion, MembershipEpoch: testEpochNext},
	}
	allocators := []*Allocator{first, second}
	results := make([]MessageIdentity, len(bindings))
	errorsFound := make([]error, len(bindings))
	var wait sync.WaitGroup
	for index := range bindings {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			batch, callErr := allocators[index].EnsureMessages(t.Context(), []MessageBinding{bindings[index]})
			if callErr == nil {
				results[index] = batch[0]
			}
			errorsFound[index] = callErr
		}(index)
	}
	wait.Wait()
	for _, err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	if results[0].UID == results[1].UID || min(results[0].UID, results[1].UID) != 1 || max(results[0].UID, results[1].UID) != 2 {
		t.Fatalf("concurrent UIDs = %d and %d, want unique 1 and 2", results[0].UID, results[1].UID)
	}
}

func TestAllocatorRefusesToExceedCompleteRepositoryRecordLimit(t *testing.T) {
	store := newMemoryStore()
	store.totalRecords = MaxPDSRecords
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allocator.EnsureFolder(t.Context(), testFolder); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("allocation at repository limit error = %v", err)
	}
	if got := store.recordCount(); got != 0 {
		t.Fatalf("identity records after refused allocation = %d", got)
	}
}

func TestAllocatorAdoptsAConcurrentFolderAssignmentAfterItsSlotCollides(t *testing.T) {
	store := &folderRaceStore{memoryStore: newMemoryStore(), t: t}
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := allocator.EnsureFolder(t.Context(), testFolder)
	if err != nil {
		t.Fatal(err)
	}
	if folder.FolderID != testFolder || folder.UIDValidity != 2 || store.recordCount() != 2 {
		t.Fatalf("concurrent folder allocation = %+v, records=%d", folder, store.recordCount())
	}
}

func TestAllocatorBatchesInitialMailboxAssignments(t *testing.T) {
	store := newMemoryStore()
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	bindings := manyBindings(205)
	identities, err := allocator.EnsureMessages(t.Context(), bindings)
	if err != nil {
		t.Fatal(err)
	}
	if len(identities) != len(bindings) || store.recordCount() != 206 {
		t.Fatalf("identities=%d, records=%d", len(identities), store.recordCount())
	}
	if len(store.batchSizes) != 3 || store.batchSizes[0] != 1 || store.batchSizes[1] != 200 || store.batchSizes[2] != 5 {
		t.Fatalf("write batch sizes=%v, want folder then 200 and 5 messages", store.batchSizes)
	}
	for index, identity := range identities {
		if identity.UID != uint32(index+1) || identity.LogicalMessageID != bindings[index].LogicalMessageID {
			t.Fatalf("assignment %d=%+v", index, identity)
		}
	}
}

func TestAllocatorResumesAfterACommittedBatchLosesItsReply(t *testing.T) {
	store := newMemoryStore()
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allocator.EnsureFolder(t.Context(), testFolder); err != nil {
		t.Fatal(err)
	}
	store.loseNextReply = true
	bindings := manyBindings(205)
	if _, err := allocator.EnsureMessages(t.Context(), bindings); err == nil {
		t.Fatal("lost partial-batch reply was not reported")
	}
	if got := store.recordCount(); got != 201 {
		t.Fatalf("records after lost batch reply=%d, want folder plus 200 messages", got)
	}
	restarted, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	identities, err := restarted.EnsureMessages(t.Context(), bindings)
	if err != nil {
		t.Fatal(err)
	}
	for index, identity := range identities {
		if identity.UID != uint32(index+1) {
			t.Fatalf("recovery changed UID at %d: %+v", index, identity)
		}
	}
	if len(store.batchSizes) != 3 || store.batchSizes[2] != 5 || store.recordCount() != 206 {
		t.Fatalf("recovery wrote duplicate assignments: batches=%v, records=%d", store.batchSizes, store.recordCount())
	}
}

func manyBindings(count int) []MessageBinding {
	bindings := make([]MessageBinding, count)
	for index := range bindings {
		bindings[index] = MessageBinding{FolderID: testFolder, LogicalMessageID: fmt.Sprintf("sha256-%064x", index),
			Version: testVersion, MembershipEpoch: fmt.Sprintf("state-%064x", index)}
	}
	return bindings
}

type folderRaceStore struct {
	*memoryStore
	once sync.Once
	t    *testing.T
}

func (store *folderRaceStore) CreateOnly(ctx context.Context, records ...Record) error {
	store.once.Do(func() {
		for index, folder := range []string{testFolderB, testFolder} {
			other, err := NewFolderRecord(testActor, folder, uint64(index+1))
			if err != nil {
				store.t.Fatal(err)
			}
			if err := store.memoryStore.CreateOnly(ctx, other); err != nil {
				store.t.Fatal(err)
			}
		}
	})
	return store.memoryStore.CreateOnly(ctx, records...)
}

type memoryStore struct {
	mu            sync.Mutex
	records       map[string]Record
	totalRecords  int
	loseNextReply bool
	batchSizes    []int
}

func newMemoryStore() *memoryStore { return &memoryStore{records: make(map[string]Record)} }

func (store *memoryStore) Snapshot(context.Context) (StoreSnapshot, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	result := StoreSnapshot{TotalRecordCount: store.totalRecords}
	for _, record := range store.records {
		result.Records = append(result.Records, record)
	}
	return result, nil
}

func (store *memoryStore) CreateOnly(_ context.Context, records ...Record) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(records) == 0 || len(records) > MaxCreateBatch {
		return ErrInvalidRecord
	}
	if store.totalRecords+len(records) > MaxPDSRecords {
		return ErrResourceLimit
	}
	seen := make(map[string]bool)
	for _, record := range records {
		if _, exists := store.records[record.RKey]; exists || seen[record.RKey] {
			return ErrCreateConflict
		}
		seen[record.RKey] = true
	}
	for _, record := range records {
		store.records[record.RKey] = record
	}
	store.totalRecords += len(records)
	store.batchSizes = append(store.batchSizes, len(records))
	if store.loseNextReply {
		store.loseNextReply = false
		return errors.New("transport reply lost after commit")
	}
	return nil
}

func (store *memoryStore) recordCount() int {
	store.mu.Lock()
	defer store.mu.Unlock()
	return len(store.records)
}

func TestPlanMessagesKeepsUIDNextRepresentable(t *testing.T) {
	inventory := Inventory{folders: map[string]FolderIdentity{testFolder: {FolderID: testFolder}}, lastUID: map[string]uint32{testFolder: MaxUID - 1}, nextSlot: 2}
	binding := MessageBinding{FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpoch}
	records, err := planMessages(testActor, inventory, []MessageBinding{binding})
	if !errors.Is(err, ErrUIDExhausted) || len(records) != 0 {
		t.Fatalf("allocation at UID limit returned %d records, error %v", len(records), err)
	}
}
