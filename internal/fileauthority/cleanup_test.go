package fileauthority

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

type cleanupStore struct {
	*memoryStore
	unreadable bool
}

func (store cleanupStore) Inventory(ctx context.Context, target Target, records int, bytes int64) (Inventory, error) {
	inventory, err := store.memoryStore.Inventory(ctx, target, records, bytes)
	if !store.unreadable {
		inventory.Stored = map[string]StoredFile{}
		for ref, data := range store.blobs {
			inventory.Stored[ref] = StoredFile{RecordBytes: 1, Parts: map[string]int64{"part-" + string(data[:1]): 10, "part-" + ref: int64(len(data))}}
		}
	}
	return inventory, err
}

// memoryLedger keeps every clock at the first time it saw the same users.
type memoryLedger struct {
	since map[string]time.Time
	seen  map[string][]string
	err   error
}

func (ledger *memoryLedger) Observe(_ context.Context, _ Target, unused map[string][]string, now time.Time) (map[string]time.Time, error) {
	next, seen := map[string]time.Time{}, map[string][]string{}
	for ref, users := range unused {
		next[ref], seen[ref] = now, users
		if slices.Equal(ledger.seen[ref], users) {
			next[ref] = ledger.since[ref]
		}
	}
	ledger.since, ledger.seen = next, seen
	return next, ledger.err
}

func TestCleanupReportCountsOnlyBytesNoCurrentVersionNeeds(t *testing.T) {
	ctx := context.Background()
	target, err := NewTarget("https://pds.example.test", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "private")
	if err != nil {
		t.Fatal(err)
	}
	store := cleanupStore{memoryStore: newMemoryStore()}
	authority, err := New(target, store, Limits{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	put := func(name, operation, data string, parents ...string) File {
		t.Helper()
		id := StableFileID(target.ActorDID, name)
		if parents == nil {
			parents = []string{}
		}
		file, err := authority.Put(ctx, PutRequest{FileID: id, OperationID: StableOperationID(id, operation), Name: name, MIMEType: "text/plain", Bytes: []byte(data), Parents: parents})
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	first := put("one.txt", "a", "x-old")
	second := put("one.txt", "b", "x-new", first.RevisionID)

	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ledger := &memoryLedger{}
	var got []CleanupReport
	var failures []error
	authority.ReportCleanup(ledger, func() time.Time { return now }, func(report CleanupReport, err error) {
		if err != nil {
			failures = append(failures, err)
			return
		}
		got = append(got, report)
	})
	read := func() CleanupReport {
		t.Helper()
		got = nil
		if _, err := authority.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("reports=%v failures=%v", got, failures)
		}
		return got[0]
	}
	// The part shared with the current version is not counted.
	if report := read(); report != (CleanupReport{Waiting: 1, WaitingBytes: 1 + 5}) {
		t.Fatalf("new old version: %+v", report)
	}
	now = now.Add(CleanupAge - time.Second)
	if report := read(); report.Due != 0 {
		t.Fatalf("due early: %+v", report)
	}
	now = now.Add(time.Second)
	if report := read(); report != (CleanupReport{Due: 1, DueBytes: 1 + 5}) {
		t.Fatalf("due after 30 days: %+v", report)
	}

	// A second file with the same bytes needs them again.
	copied := put("two.txt", "a", "x-old")
	if report := read(); report != (CleanupReport{}) {
		t.Fatalf("bytes in use again: %+v", report)
	}
	if err := authority.Tombstone(ctx, TombstoneRequest{FileID: copied.FileID, OperationID: StableOperationID(copied.FileID, "delete"), ExpectedHeads: []string{copied.RevisionID}}); err != nil {
		t.Fatal(err)
	}
	if report := read(); report != (CleanupReport{Waiting: 1, WaitingBytes: 1 + 5}) {
		t.Fatalf("clock did not restart: %+v", report)
	}
	if err := authority.Tombstone(ctx, TombstoneRequest{FileID: second.FileID, OperationID: StableOperationID(second.FileID, "delete"), ExpectedHeads: []string{second.RevisionID}}); err != nil {
		t.Fatal(err)
	}
	if report := read(); report != (CleanupReport{Waiting: 2, WaitingBytes: 2 + 5 + 5 + 10}) {
		t.Fatalf("deleted file: %+v", report)
	}
	if len(store.blobs) != 2 || len(store.records) != 5 {
		t.Fatalf("report changed the store: blobs=%d records=%d", len(store.blobs), len(store.records))
	}

	// A failed report never fails the member's file list.
	ledger.err = errors.New("ledger unavailable")
	if _, err := authority.Recover(ctx); err != nil || len(failures) != 1 {
		t.Fatalf("ledger failure: err=%v failures=%v", err, failures)
	}
	ledger.err, store.unreadable = nil, true
	authority.store = store
	if _, err := authority.Recover(ctx); err != nil || len(failures) != 2 {
		t.Fatalf("unreadable bytes list: err=%v failures=%v", err, failures)
	}
}
