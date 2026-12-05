package fileauthority

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

const testActor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

func testTarget(t *testing.T) Target {
	t.Helper()
	target, err := NewTarget("https://spaces.example", testActor, "private")
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestPutPersistsPrivateBytesAndCanonicalMetadataBeforeAcknowledgement(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "source:proposal-1")
	request := PutRequest{
		FileID: fileID, OperationID: StableOperationID(fileID, "upload-1"),
		Name: "private.txt", MIMEType: "text/plain", Bytes: []byte("private synthetic bytes\x00\xff"),
	}
	stored, err := authority.Put(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(store.createOrder) != 1 || len(store.writeOrder) != 1 || store.writeOrder[0] != stored.Blob.CID || store.createOrder[0] != stored.RevisionID {
		t.Fatalf("canonical order was not private bytes then metadata: writes=%v creates=%v", store.writeOrder, store.createOrder)
	}
	if store.readRecordCalls == 0 || store.readBlobCalls == 0 {
		t.Fatal("acknowledged without independent metadata and byte readback")
	}
	for _, target := range store.targets {
		if target != authority.target {
			t.Fatalf("private operation escaped exact actor Space target: %#v", target)
		}
	}
	if !bytes.Equal(store.blobs[stored.Blob.CID], request.Bytes) {
		t.Fatal("stored bytes changed")
	}
	if stored.FileID != fileID || stored.Size != int64(len(request.Bytes)) || stored.SHA256 == "" {
		t.Fatalf("unexpected canonical file metadata: %#v", stored)
	}

	retry, err := authority.Put(context.Background(), request)
	if err != nil || !sameFile(retry, stored) {
		t.Fatalf("identical retry changed canonical result: %#v %v", retry, err)
	}
	if len(store.blobs) != 1 || len(store.records) != 1 {
		t.Fatal("retry added a byte or metadata record")
	}
}

func sameFile(left, right File) bool {
	return left.Type == right.Type && left.FileID == right.FileID && left.RevisionID == right.RevisionID && left.OperationID == right.OperationID && left.Name == right.Name && left.MIMEType == right.MIMEType && left.Blob == right.Blob && left.SHA256 == right.SHA256 && left.Size == right.Size && sameStrings(left.Parents, right.Parents)
}

func TestPutRejectsConflictingRetryAndOversizedBytes(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 4, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "source:conflict")
	request := PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "upload"), Name: "a.txt", MIMEType: "text/plain", Bytes: []byte("four")}
	if _, err := authority.Put(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	request.Bytes = []byte("else")
	if _, err := authority.Put(context.Background(), request); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting retry = %v, want conflict", err)
	}
	request.Bytes = []byte("oversized")
	if _, err := authority.Put(context.Background(), request); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized bytes = %v, want too large", err)
	}
}

func TestPutRejectsRetryWhenMetadataReadbackChangesItsRecordKey(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "source:record-key")
	request := PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "upload"), Name: "key.txt", MIMEType: "text/plain", Bytes: []byte("private")}
	stored, err := authority.Put(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	record := store.records[stored.RevisionID]
	record.Key = "substituted"
	store.records[stored.RevisionID] = record
	if _, err := authority.Put(context.Background(), request); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("retry accepted substituted record key: %v", err)
	}
}

func TestDownloadRejectsPartialInventoryMissingAndCorruptPrivateBytes(t *testing.T) {
	for _, scenario := range []string{"partial", "missing", "corrupt"} {
		t.Run(scenario, func(t *testing.T) {
			store := newMemoryStore()
			authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
			if err != nil {
				t.Fatal(err)
			}
			fileID := StableFileID(testActor, "source:"+scenario)
			stored, err := authority.Put(context.Background(), PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "upload"), Name: "evidence.bin", MIMEType: "application/octet-stream", Bytes: []byte("synthetic evidence")})
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "partial":
				store.complete = false
			case "missing":
				delete(store.blobs, stored.Blob.CID)
			case "corrupt":
				store.blobs[stored.Blob.CID] = []byte("corrupt")
			}
			if _, data, err := authority.Download(context.Background(), fileID, stored.RevisionID); !errors.Is(err, ErrIntegrity) || len(data) != 0 {
				t.Fatalf("download accepted %s inventory: %v", scenario, err)
			}
		})
	}
}

func TestRecoverRejectsNoncanonicalMetadata(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "source:metadata")
	stored, err := authority.Put(context.Background(), PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "upload"), Name: "canonical.txt", MIMEType: "text/plain", Bytes: []byte("canonical")})
	if err != nil {
		t.Fatal(err)
	}
	record := store.records[stored.RevisionID]
	record.Value = append(record.Value, ' ')
	store.records[stored.RevisionID] = record
	if _, err := authority.Recover(context.Background()); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("recovery accepted noncanonical metadata: %v", err)
	}
}

func TestPutEnforcesTheConfiguredFileQuota(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 1, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	first := StableFileID(testActor, "source:first")
	if _, err := authority.Put(context.Background(), PutRequest{FileID: first, OperationID: StableOperationID(first, "upload"), Name: "one.txt", MIMEType: "text/plain", Bytes: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	second := StableFileID(testActor, "source:second")
	if _, err := authority.Put(context.Background(), PutRequest{FileID: second, OperationID: StableOperationID(second, "upload"), Name: "two.txt", MIMEType: "text/plain", Bytes: []byte("two")}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("second file bypassed quota: %v", err)
	}
	if len(store.blobs) != 1 || len(store.records) != 1 {
		t.Fatalf("rejected file wrote private state: blobs=%d records=%d", len(store.blobs), len(store.records))
	}
}

func TestPutLeavesRoomToDeleteEachLiveFile(t *testing.T) {
	for _, limits := range []Limits{
		{Enabled: true, MaxFiles: 2},
		{Enabled: true, MaxFiles: 8, MaxInventoryBytes: 3000},
	} {
		store := newMemoryStore()
		authority, err := New(testTarget(t), store, limits)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		var files []File
		for _, name := range []string{"one", "two"} {
			id := StableFileID(testActor, name)
			file, err := authority.Put(ctx, PutRequest{FileID: id, OperationID: StableOperationID(id, "create"), Name: name, MIMEType: "text/plain", Bytes: []byte(name)})
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
		}
		first := files[0]
		_, err = authority.Put(ctx, PutRequest{FileID: first.FileID, OperationID: StableOperationID(first.FileID, "edit"), Name: first.Name, MIMEType: first.MIMEType, Bytes: []byte("changed"), Parents: []string{first.RevisionID}})
		if !errors.Is(err, ErrTooLarge) || len(store.records) != 2 || len(store.blobs) != 2 {
			t.Fatalf("limits %+v: rejected edit left %d records, %d blobs, err=%v", limits, len(store.records), len(store.blobs), err)
		}
		for _, file := range files {
			if err := authority.Tombstone(ctx, TombstoneRequest{FileID: file.FileID, OperationID: StableOperationID(file.FileID, "delete"), ExpectedHeads: []string{file.RevisionID}}); err != nil {
				t.Fatal(err)
			}
		}
		state, err := authority.Recover(ctx)
		if err != nil || len(state.Tombstoned) != 2 {
			t.Fatalf("recover after deletes: %#v, %v", state, err)
		}
	}
}

func TestLegacyInventoryCanUseItsLastSlotForDeletion(t *testing.T) {
	ctx := context.Background()
	store := newMemoryStore()
	target := testTarget(t)
	original, err := New(target, store, Limits{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var last File
	for _, name := range []string{"one", "two", "two"} {
		id := StableFileID(testActor, name)
		request := PutRequest{FileID: id, OperationID: StableOperationID(id, "create"), Name: name, MIMEType: "text/plain", Bytes: []byte(name)}
		if last.FileID == id {
			request.OperationID = StableOperationID(id, "edit")
			request.Parents = []string{last.RevisionID}
		}
		last, err = original.Put(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
	}
	// This existing history has two live files and room for just one deletion.
	current, err := New(target, store, Limits{Enabled: true, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	request := TombstoneRequest{FileID: last.FileID, OperationID: StableOperationID(last.FileID, "delete"), ExpectedHeads: []string{last.RevisionID}}
	if err := current.Tombstone(ctx, request); err != nil {
		t.Fatal(err)
	}
	if err := current.Tombstone(ctx, request); err != nil {
		t.Fatalf("retry at capacity: %v", err)
	}
}

func TestPutRejectsProjectedMetadataOverQuotaBeforeWritingBytes(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 1, MaxInventoryBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "source:metadata-quota")
	_, err = authority.Put(context.Background(), PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "upload"), Name: "one.txt", MIMEType: "text/plain", Bytes: []byte("one")})
	if !errors.Is(err, ErrTooLarge) || len(store.blobs) != 0 || len(store.records) != 0 {
		t.Fatalf("over-quota metadata wrote private state: err=%v blobs=%d records=%d", err, len(store.blobs), len(store.records))
	}
}

func TestRecoverRejectsCyclicAndMultipleRootHistories(t *testing.T) {
	for _, scenario := range []string{"cycle", "multiple roots"} {
		t.Run(scenario, func(t *testing.T) {
			store := newMemoryStore()
			authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
			if err != nil {
				t.Fatal(err)
			}
			fileID := StableFileID(testActor, "source:"+scenario)
			first, err := authority.Put(context.Background(), PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "first"), Name: "history.txt", MIMEType: "text/plain", Bytes: []byte("history")})
			if err != nil {
				t.Fatal(err)
			}
			second := first
			second.OperationID = StableOperationID(fileID, "second")
			second.RevisionID = revisionID(fileID, second.OperationID)
			second.Parents = nil
			if scenario == "cycle" {
				second.Parents = []string{first.RevisionID}
				first.Parents = []string{second.RevisionID}
				firstRecord, err := canonicalRecord(first.RevisionID, first)
				if err != nil {
					t.Fatal(err)
				}
				store.records[first.RevisionID] = firstRecord
			}
			secondRecord, err := canonicalRecord(second.RevisionID, second)
			if err != nil {
				t.Fatal(err)
			}
			store.records[second.RevisionID] = secondRecord
			if _, err := authority.Recover(context.Background()); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("recovery accepted %s history: %v", scenario, err)
			}
		})
	}
}

func TestTombstoneRejectsEmptyAndAbsentFilesBeforeWritingMetadata(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "source:absent")
	for _, request := range []TombstoneRequest{
		{FileID: fileID, OperationID: StableOperationID(fileID, "empty")},
		{FileID: fileID, OperationID: StableOperationID(fileID, "absent"), ExpectedHeads: []string{revisionID(fileID, StableOperationID(fileID, "head"))}},
	} {
		if err := authority.Tombstone(context.Background(), request); err == nil {
			t.Fatal("accepted deletion for an absent or headless file")
		}
		if len(store.records) != 0 {
			t.Fatal("invalid deletion wrote a tombstone")
		}
	}
}

func TestTombstoneIsIdempotentAndPreventsResurrection(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "source:tombstone")
	stored, err := authority.Put(context.Background(), PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "upload"), Name: "gone.txt", MIMEType: "text/plain", Bytes: []byte("gone")})
	if err != nil {
		t.Fatal(err)
	}
	tombstone := TombstoneRequest{FileID: fileID, OperationID: StableOperationID(fileID, "delete"), ExpectedHeads: []string{stored.RevisionID}}
	if err := authority.Tombstone(context.Background(), tombstone); err != nil {
		t.Fatal(err)
	}
	if err := authority.Tombstone(context.Background(), tombstone); err != nil {
		t.Fatalf("tombstone retry failed: %v", err)
	}
	if _, err := authority.Put(context.Background(), PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "resurrect"), Name: "gone.txt", MIMEType: "text/plain", Bytes: []byte("new"), Parents: []string{stored.RevisionID}}); !errors.Is(err, ErrTombstoned) {
		t.Fatalf("resurrection accepted: %v", err)
	}
	state, err := authority.Recover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Files) != 0 || !state.Tombstoned[fileID] {
		t.Fatalf("tombstone was not canonical: %#v", state)
	}
}

func TestNewRejectsUncertifiedOrForeignPersonalTargets(t *testing.T) {
	target := testTarget(t)
	if _, err := New(target, newMemoryStore(), Limits{}); !errors.Is(err, ErrPrivateBytesUnavailable) {
		t.Fatalf("default profile enabled without private byte authority: %v", err)
	}
	if _, err := New(target, metadataOnlyStore{Store: newMemoryStore()}, Limits{Enabled: true, MaxFileBytes: 1, MaxFiles: 1, MaxInventoryBytes: 1}); !errors.Is(err, ErrPrivateBytesUnavailable) {
		t.Fatalf("private metadata alone enabled private bytes: %v", err)
	}
	foreign := target
	foreign.ActorDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := New(foreign, newMemoryStore(), Limits{Enabled: true, MaxFileBytes: 1, MaxFiles: 1, MaxInventoryBytes: 1}); !errors.Is(err, ErrTarget) {
		t.Fatalf("foreign actor target accepted: %v", err)
	}
}

func TestPutSerializesConcurrentLastSlotAcrossAuthorities(t *testing.T) {
	store := newMemoryStore()
	target := testTarget(t)
	limits := Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 1, MaxInventoryBytes: 8192}
	first, err := New(target, store, limits)
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(target, store, limits)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	store.inventoryHook = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	wrote := make(chan struct{}, 2)
	store.writeHook = func() { wrote <- struct{}{} }
	fileID1 := StableFileID(testActor, "source:concurrent-one")
	fileID2 := StableFileID(testActor, "source:concurrent-two")
	results := make(chan error, 2)
	go func() {
		_, err := first.Put(context.Background(), PutRequest{FileID: fileID1, OperationID: StableOperationID(fileID1, "one"), Name: "one.txt", MIMEType: "text/plain", Bytes: []byte("one")})
		results <- err
	}()
	<-entered
	go func() {
		_, err := second.Put(context.Background(), PutRequest{FileID: fileID2, OperationID: StableOperationID(fileID2, "two"), Name: "two.txt", MIMEType: "text/plain", Bytes: []byte("two")})
		results <- err
	}()
	select {
	case <-wrote:
		t.Fatal("second authority wrote while the first target mutation was preflighting")
	case <-time.After(25 * time.Millisecond):
	}
	close(release)
	firstResult, secondResult := <-results, <-results
	if (firstResult != nil || !errors.Is(secondResult, ErrTooLarge)) && (secondResult != nil || !errors.Is(firstResult, ErrTooLarge)) {
		t.Fatalf("last-slot results = %v, %v; want one success and one quota rejection", firstResult, secondResult)
	}
	state, err := first.Recover(context.Background())
	if err != nil || len(state.Files) != 1 {
		t.Fatalf("acknowledged snapshot was not recoverable: state=%#v err=%v", state, err)
	}
}

type metadataOnlyStore struct{ Store }

func TestDownloadRequiresCurrentVerifiedHead(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	id := StableFileID(testActor, "download")
	req := PutRequest{FileID: id, OperationID: StableOperationID(id, "one"), Name: "a.txt", MIMEType: "text/plain", Bytes: []byte("first")}
	first, err := authority.Put(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	file, data, err := authority.Download(t.Context(), id, first.RevisionID)
	if err != nil || file.RevisionID != first.RevisionID || string(data) != "first" {
		t.Fatal(file, string(data), err)
	}
	req.OperationID = StableOperationID(id, "two")
	req.Parents = []string{first.RevisionID}
	req.Bytes = []byte("second")
	second, err := authority.Put(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = authority.Download(t.Context(), id, first.RevisionID); !errors.Is(err, ErrNotFound) {
		t.Fatal("historical revision exposed", err)
	}
	store.blobs[second.Blob.CID] = []byte("corrupt")
	if _, data, err = authority.Download(t.Context(), id, second.RevisionID); !errors.Is(err, ErrIntegrity) || len(data) != 0 {
		t.Fatal("corrupt bytes exposed", err)
	}
	store.blobs[second.Blob.CID] = []byte("second")
	if err = authority.Tombstone(t.Context(), TombstoneRequest{FileID: id, OperationID: StableOperationID(id, "delete"), ExpectedHeads: []string{second.RevisionID}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = authority.Download(t.Context(), id, second.RevisionID); !errors.Is(err, ErrNotFound) {
		t.Fatal("tombstoned bytes exposed", err)
	}
}

func TestPermanentFilesRecoverHistoryAndRejectLegacyRecords(t *testing.T) {
	target, err := NewTarget("https://spaces.example", testActor, "private")
	if err != nil {
		t.Fatal(err)
	}
	store := newMemoryStore()
	limits := Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192}
	authority, err := New(target, store, limits)
	if err != nil {
		t.Fatal(err)
	}
	fileID := StableFileID(testActor, "permanent-history")
	request := PutRequest{FileID: fileID, OperationID: StableOperationID(fileID, "create"), Name: "history.txt", MIMEType: "text/plain", Bytes: []byte("original")}
	first, err := authority.Put(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.Type != PersonalSpaceType+".file" {
		t.Fatal("permanent write used legacy type")
	}
	restarted, err := New(target, store, limits)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := restarted.Put(context.Background(), request)
	if err != nil || !sameFile(first, retry) {
		t.Fatal("restart changed retry", err)
	}
	update := request
	update.OperationID = StableOperationID(fileID, "update")
	update.Bytes = []byte("updated")
	update.Parents = []string{first.RevisionID}
	second, err := restarted.Put(context.Background(), update)
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := restarted.Download(context.Background(), fileID, second.RevisionID)
	if err != nil || !bytes.Equal(data, update.Bytes) {
		t.Fatal("permanent download failed", err)
	}
	state, err := restarted.Recover(context.Background())
	if err != nil || len(state.Files[fileID]) != 2 {
		t.Fatal("permanent history lost", err)
	}
	legacy := first
	legacy.Type = "email.atmos.filePersonalPrototype.file"
	record, err := canonicalRecord(legacy.RevisionID, legacy)
	if err != nil {
		t.Fatal(err)
	}
	store.records[legacy.RevisionID] = record
	if _, err := restarted.Recover(context.Background()); !errors.Is(err, ErrIntegrity) {
		t.Fatal("legacy source accepted by permanent target", err)
	}
	if _, err := restarted.Put(context.Background(), request); !errors.Is(err, ErrIntegrity) {
		t.Fatal("legacy retry accepted by permanent target", err)
	}
	record, err = canonicalRecord(first.RevisionID, first)
	if err != nil {
		t.Fatal(err)
	}
	store.records[first.RevisionID] = record
	delete := TombstoneRequest{FileID: fileID, OperationID: StableOperationID(fileID, "delete"), ExpectedHeads: []string{second.RevisionID}}
	if err := restarted.Tombstone(context.Background(), delete); err != nil {
		t.Fatal(err)
	}
	state, err = restarted.Recover(context.Background())
	if err != nil || !state.Tombstoned[fileID] {
		t.Fatal("permanent deletion did not recover", err)
	}
	if err := restarted.Tombstone(context.Background(), delete); err != nil {
		t.Fatal("delete retry failed", err)
	}
}

func TestRecoveryDoesNotReadBytesAndCorruptFileIsIsolated(t *testing.T) {
	store := newMemoryStore()
	authority, err := New(testTarget(t), store, Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func(name string) PutRequest {
		id := StableFileID(testActor, name)
		return PutRequest{FileID: id, OperationID: StableOperationID(id, "upload"), Name: name + ".txt", MIMEType: "text/plain", Bytes: []byte(name)}
	}
	badRequest, goodRequest := makeRequest("broken"), makeRequest("healthy")
	bad, err := authority.Put(t.Context(), badRequest)
	if err != nil {
		t.Fatal(err)
	}
	good, err := authority.Put(t.Context(), goodRequest)
	if err != nil {
		t.Fatal(err)
	}
	store.blobs[bad.Blob.CID] = []byte("corrupt")
	reads := store.readBlobCalls
	state, err := authority.Recover(t.Context())
	if err != nil || len(state.Files) != 2 {
		t.Fatalf("metadata recovery depended on bytes: %v", err)
	}
	if store.readBlobCalls != reads {
		t.Fatal("recovery fetched private file bytes")
	}
	_, data, err := authority.Download(t.Context(), good.FileID, good.RevisionID)
	if err != nil || string(data) != "healthy" {
		t.Fatalf("unrelated corrupt file blocked download: %v", err)
	}
	if store.readBlobCalls != reads+1 {
		t.Fatalf("download fetched %d files, want one", store.readBlobCalls-reads)
	}
	if _, data, err := authority.Download(t.Context(), bad.FileID, bad.RevisionID); !errors.Is(err, ErrIntegrity) || len(data) != 0 {
		t.Fatal("corrupt download accepted", err)
	}
	if _, err := authority.Put(t.Context(), badRequest); !errors.Is(err, ErrIntegrity) {
		t.Fatal("corrupt retry acknowledged", err)
	}
	if _, err := authority.Put(t.Context(), makeRequest("new")); err != nil {
		t.Fatal("unrelated corruption blocked new write", err)
	}
	if err := authority.Tombstone(t.Context(), TombstoneRequest{FileID: bad.FileID, OperationID: StableOperationID(bad.FileID, "delete"), ExpectedHeads: []string{bad.RevisionID}}); err != nil {
		t.Fatal("corrupt bytes blocked deletion", err)
	}
}

func TestAuthorityUsesTransportCapacityLimits(t *testing.T) {
	for _, limits := range []Limits{
		{Enabled: true, MaxFileBytes: (35 << 20) + 1},
		{Enabled: true, MaxInventoryBytes: (48 << 20) + 1},
	} {
		if _, err := New(testTarget(t), newMemoryStore(), limits); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unsupported capacity accepted: %#v: %v", limits, err)
		}
	}
}

func TestRejectPrototypeFileSpace(t *testing.T) {
	const old = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.filePersonalPrototype/private"
	if Namespace(old) != "" {
		t.Fatal("prototype file Space accepted")
	}
	target, err := NewTarget("https://spaces.example", testActor, "private")
	if err != nil || target.SpaceURI != "at://"+testActor+"/space/email.atmos.filePersonal/private" {
		t.Fatal("default file target is not permanent", target, err)
	}
}
