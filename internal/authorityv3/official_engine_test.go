package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestOfficialEngineInitializationDoesNotReadMessageContents(t *testing.T) {
	target := testOfficialEngineTarget()
	writer := newFakeOfficialWriter(target)
	blobFailure := errors.New("message bodies unavailable")
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		t.Error("initialization attempted to read message contents")
		return Snapshot{}, blobFailure
	})
	if err != nil {
		t.Fatal(err)
	}
	ready := testEngineSnapshot(target, "sha256-"+strings.Repeat("8", 64))
	folderReads := 0
	engine.readFolders = func(context.Context) (Target, []FolderState, error) {
		folderReads++
		return target, ready.Folders, nil
	}
	if err := engine.InitializeMailbox(t.Context()); err != nil {
		t.Fatal(err)
	}
	if folderReads != 1 || len(writer.batches) != 0 || writer.inspectCalls != 0 {
		t.Fatalf("folder reads=%d batches=%v inspections=%d", folderReads, writer.batchSizes(), writer.inspectCalls)
	}
	wrong := target
	wrong.SpaceURI += "-other"
	engine.readFolders = func(context.Context) (Target, []FolderState, error) { return wrong, ready.Folders, nil }
	if err := engine.InitializeMailbox(t.Context()); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("wrong target error=%v", err)
	}
}

func TestOfficialEngineInitializesUnwrittenMailboxBeforeAuthorityRead(t *testing.T) {
	target := testOfficialEngineTarget()
	writer := newFakeOfficialWriter(target)
	ready := testEngineSnapshot(target, "sha256-"+strings.Repeat("0", 64))
	reads := 0
	engine, err := newInitializationTestEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return Snapshot{}, officialspaces.ErrUnwrittenRepository
		}
		return cloneOfficialEngineTestSnapshot(ready), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.now = func() time.Time { return time.Unix(9, 0).UTC() }

	if err := engine.InitializeMailbox(t.Context()); err != nil {
		t.Fatal(err)
	}
	if reads != 2 || len(writer.batches) != 1 || len(writer.batches[0]) != len(standardFolders)*2 {
		t.Fatalf("reads=%d batch sizes=%v", reads, writer.batchSizes())
	}
	for _, standard := range standardFolders {
		folderID, err := mailboxstate.StandardFolderID(target.RepoDID, standard.Role)
		if err != nil {
			t.Fatal(err)
		}
		claimKey, err := mailboxstate.FolderOperationClaimRKey(target.RepoDID, folderID, "initial")
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := writer.records[mailbox.FolderOperationCollection+"\x00"+claimKey]; !exists {
			t.Fatalf("missing initial claim for role %q", standard.Role)
		}
	}
}

func TestOfficialEngineInitializationReadsExistingMailboxAndNeverRepairsUnknownFailure(t *testing.T) {
	target := testOfficialEngineTarget()
	ready := testEngineSnapshot(target, "sha256-"+strings.Repeat("8", 64))
	writer := newFakeOfficialWriter(target)
	engine, err := newInitializationTestEngine(writer, target, func(context.Context) (Snapshot, error) {
		return cloneOfficialEngineTestSnapshot(ready), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.InitializeMailbox(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(writer.batches) != 0 || writer.inspectCalls != 0 {
		t.Fatalf("existing mailbox mutated: batches=%v inspections=%d", writer.batchSizes(), writer.inspectCalls)
	}

	unknownFailure := errors.New("synthetic source failure")
	failingWriter := newFakeOfficialWriter(target)
	failing, err := newInitializationTestEngine(failingWriter, target, func(context.Context) (Snapshot, error) {
		return Snapshot{}, unknownFailure
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := failing.InitializeMailbox(t.Context()); !errors.Is(err, unknownFailure) {
		t.Fatalf("initialization error = %v", err)
	}
	if len(failingWriter.batches) != 0 || failingWriter.inspectCalls != 0 {
		t.Fatalf("unknown failure mutated mailbox: batches=%v inspections=%d", failingWriter.batchSizes(), failingWriter.inspectCalls)
	}
}

func TestOfficialEngineInitializationRejectsIncompleteExistingMailboxWithoutMutation(t *testing.T) {
	target := testOfficialEngineTarget()
	incomplete := testEngineSnapshot(target, "sha256-"+strings.Repeat("7", 64))
	incomplete.Folders = incomplete.Folders[:len(incomplete.Folders)-1]
	writer := newFakeOfficialWriter(target)
	engine, err := newInitializationTestEngine(writer, target, func(context.Context) (Snapshot, error) {
		return cloneOfficialEngineTestSnapshot(incomplete), nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := engine.InitializeMailbox(t.Context()); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("initialization error = %v", err)
	}
	if len(writer.batches) != 0 || writer.inspectCalls != 0 {
		t.Fatalf("incomplete mailbox mutated: batches=%v inspections=%d", writer.batchSizes(), writer.inspectCalls)
	}
}

func newInitializationTestEngine(writer officialWriter, target Target, reader snapshotReader) (*OfficialEngine, error) {
	engine, err := newOfficialEngine(writer, target, reader)
	if err != nil {
		return nil, err
	}
	engine.readFolders = func(ctx context.Context) (Target, []FolderState, error) {
		snapshot, err := reader(ctx)
		if err != nil {
			return Target{}, nil, err
		}
		defer clearSnapshot(&snapshot)
		return snapshot.Target, snapshot.Folders, nil
	}
	return engine, nil
}

func TestOfficialEngineStoreReusesFreshFolderSnapshot(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("From: proof@example.test\r\n\r\nsynthetic message")
	fingerprint := sourceFingerprint(target.RepoDID, "", raw)
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	after := testEngineSnapshot(target, "sha256-"+strings.Repeat("2", 64))
	after.Messages = []MessageVersion{{RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: fingerprint, Raw: raw}}
	after.States = []MessageState{{LogicalMessageID: fingerprint, Version: fingerprint, MailboxIDs: []string{inboxID}}}
	writer := newFakeOfficialWriter(target)
	writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreisynthetic"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
	reads := 0
	engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if writer.uploadCalls == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		return cloneOfficialEngineTestSnapshot(after), nil
	})
	standards := make([]FolderSelection, 0, len(standardFolders))
	for _, folder := range standardFolders {
		standards = append(standards, FolderSelection{SourceKey: "role:" + folder.Role, Name: folder.Name, Role: folder.Role})
	}
	if err := engine.ensureInitialFolderRecords(t.Context(), standards, false); err != nil {
		t.Fatal(err)
	}
	writer.inspectCalls, writer.batches = 0, nil
	input := StoreInput{RecipientDID: target.RepoDID, Raw: raw, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}}
	if receipt, err := engine.Store(t.Context(), input); err != nil || !receipt.Verified {
		t.Fatalf("store receipt=%v err=%v", receipt, err)
	}
	if reads != 2 || writer.inspectCalls != 0 || len(writer.batches) != 1 {
		t.Fatalf("prepared mailbox repeated network work: full snapshots=%d record inspections=%d batches=%v", reads, writer.inspectCalls, writer.batchSizes())
	}
}

func TestOfficialEngineStoreAdoptsRecoveredCustomFolderIdentity(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("From: proof@example.test\r\n\r\nrecovered custom folder")
	sourceKey := "stalwart-recovery:folder-42"
	fingerprint := sourceFingerprint(target.RepoDID, sourceKey, raw)
	logicalID := logicalMessageID(target.RepoDID, sourceKey, fingerprint)
	recoveredID := "folder-" + strings.Repeat("c", 64)
	before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	before.Folders = append(before.Folders, FolderState{FolderID: recoveredID, SnapshotID: before.SnapshotID, Name: "Projects", Heads: []string{"folder-state-" + strings.Repeat("d", 64)}, Height: 1, RevisionCount: 1})
	before.Folders[len(before.Folders)-1].HeadsDigest = headsDigest("comail-folder-state-heads-v1\x00", before.Folders[len(before.Folders)-1].Heads)
	before.Folders[len(before.Folders)-1].StateDigest = folderStateDigest(before.Folders[len(before.Folders)-1])
	after := cloneOfficialEngineTestSnapshot(before)
	after.SnapshotID = "sha256-" + strings.Repeat("2", 64)
	after.Messages = []MessageVersion{{RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: logicalID, Raw: raw}}
	after.States = []MessageState{{LogicalMessageID: logicalID, Version: fingerprint, MailboxIDs: []string{recoveredID}}}
	writer := newFakeOfficialWriter(target)
	writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreisynthetic"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		if writer.uploadCalls == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		return cloneOfficialEngineTestSnapshot(after), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = engine.Store(t.Context(), StoreInput{RecipientDID: target.RepoDID, Raw: raw, Placement: Placement{
		SourceKey: sourceKey,
		Folders:   []FolderSelection{{SourceKey: "stalwart-recovery:new-folder-key", Name: "Projects"}},
	}})
	if err != nil {
		t.Fatalf("store did not adopt recovered PDS folder: %v", err)
	}
	if len(writer.batches) != 1 || !bytes.Contains(writer.batches[0][1].Value, []byte(recoveredID)) {
		t.Fatalf("writes did not retain recovered folder identity: %#v", writer.batches)
	}
}

func TestOfficialEngineStoreRejectsUnsafeRecoveredCustomFolderIdentity(t *testing.T) {
	target := testOfficialEngineTarget()
	for _, test := range []struct {
		name    string
		folders []FolderState
	}{
		{
			name: "casefold-only name",
			folders: []FolderState{
				folderTestState("folder-"+strings.Repeat("a", 64), "sha256-"+strings.Repeat("1", 64), "projects", false, []string{"folder-state-" + strings.Repeat("b", 64)}, 1, 1),
			},
		},
		{
			name: "ambiguous exact names",
			folders: []FolderState{
				folderTestState("folder-"+strings.Repeat("a", 64), "sha256-"+strings.Repeat("1", 64), "Projects", false, []string{"folder-state-" + strings.Repeat("b", 64)}, 1, 1),
				folderTestState("folder-"+strings.Repeat("c", 64), "sha256-"+strings.Repeat("1", 64), "Projects", false, []string{"folder-state-" + strings.Repeat("d", 64)}, 1, 1),
			},
		},
		{
			name: "tombstoned name",
			folders: []FolderState{
				folderTestState("folder-"+strings.Repeat("a", 64), "sha256-"+strings.Repeat("1", 64), "Projects", true, []string{"folder-state-" + strings.Repeat("b", 64)}, 1, 1),
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
			before.Folders = append(before.Folders, test.folders...)
			writer := newFakeOfficialWriter(target)
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
				return cloneOfficialEngineTestSnapshot(before), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			_, snapshot, err := engine.ensureFolders(t.Context(), []FolderSelection{{SourceKey: "stalwart-recovery:new-folder-key", Name: "Projects"}}, engine.Snapshot)
			clearSnapshot(&snapshot)
			if !errors.Is(err, mailbox.ErrInvalidRecord) || len(writer.batches) != 0 {
				t.Fatalf("unsafe recovered identity error=%v batches=%v", err, writer.batchSizes())
			}
		})
	}
}

func TestOfficialEngineAppendsCustomFolderAndReplaysExactRetry(t *testing.T) {
	target := testOfficialEngineTarget()
	before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	sourceKey := "jmap:folders/projects"
	folderID, err := folderIDFor(target.RepoDID, FolderSelection{SourceKey: sourceKey, Name: "Projects"})
	if err != nil {
		t.Fatal(err)
	}
	operationID, err := mailboxstate.CustomFolderInitialOperationID("Projects")
	if err != nil {
		t.Fatal(err)
	}
	mutation := FolderMutation{
		FolderID: folderID, SourceKey: sourceKey, OperationID: operationID, SnapshotID: before.SnapshotID,
		ExpectedHeads: []string{}, ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", []string{}),
		Name: "Projects",
	}
	createdAt := time.Unix(31, 0).UTC()
	record := mailboxstate.FolderRevisionRecord{Type: mailbox.FolderRevisionCollection, FolderID: folderID, OperationID: operationID, Parents: []string{}, Revision: 1, Name: "Projects", CreatedAt: createdAt.Format(time.RFC3339Nano)}
	rkey, err := mailboxstate.FolderRevisionRKey(target.RepoDID, record)
	if err != nil {
		t.Fatal(err)
	}
	after := cloneOfficialEngineTestSnapshot(before)
	after.SnapshotID = "sha256-" + strings.Repeat("2", 64)
	createdFolder := folderTestState(folderID, after.SnapshotID, "Projects", false, []string{rkey}, 1, 1)
	createdFolder.InitialName = "Projects"
	createdFolder.InitialNameGeneration = 1
	after.Folders = append(after.Folders, createdFolder)
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		if len(writer.batches) == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		return cloneOfficialEngineTestSnapshot(after), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.now = func() time.Time { return createdAt }
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	input := folderRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}
	response := performRequest(t, handler, "/v3/folders/append", input, "relay-secret")
	if response.Code != http.StatusOK {
		t.Fatalf("folder create through handler: status=%d body=%s", response.Code, response.Body.String())
	}
	var created folderResponse
	decodeResponse(t, response, &created)
	first := created.Folder
	expectedPublicFolder := after.Folders[len(after.Folders)-1]
	expectedPublicFolder.InitialName, expectedPublicFolder.InitialNameGeneration = "", 0
	if !reflect.DeepEqual(first, expectedPublicFolder) {
		t.Fatalf("create folder=%+v", first)
	}
	if len(writer.batches) != 1 || len(writer.batches[0]) != 2 {
		t.Fatalf("folder creates=%v", writer.batchSizes())
	}
	if _, err := mailboxstate.DecodeFolderRevisionRecord(writer.batches[0][0].Value); err != nil {
		t.Fatalf("stored folder revision is not reducer-valid wire JSON: %v", err)
	}
	if _, err := mailboxstate.DecodeFolderOperationClaimRecord(writer.batches[0][1].Value); err != nil {
		t.Fatalf("stored folder claim is not reducer-valid wire JSON: %v", err)
	}
	for _, create := range writer.batches[0] {
		if err := mailboxstate.ValidateOfficialCreate(target.RepoDID, create.Collection, create.RKey, create.Value); err != nil {
			t.Fatalf("stored folder record fails the official validator: %v", err)
		}
	}
	retry := performRequest(t, handler, "/v3/folders/append", input, "relay-secret")
	if retry.Code != http.StatusOK {
		t.Fatalf("folder retry through handler: status=%d body=%s", retry.Code, retry.Body.String())
	}
	var replayed folderResponse
	decodeResponse(t, retry, &replayed)
	if !reflect.DeepEqual(replayed.Folder, first) || len(writer.batches) != 1 {
		t.Fatalf("lost-response retry folder=%+v batches=%v", replayed.Folder, writer.batchSizes())
	}
}

func TestOfficialEngineRejectsFolderDeleteWithLiveMessagesAndStandardMutation(t *testing.T) {
	target := testOfficialEngineTarget()
	customID := "folder-" + strings.Repeat("c", 64)
	before := Snapshot{Version: ProtocolVersion, Target: target, Revision: "3jzfcijpj2z2a", SnapshotID: "sha256-" + strings.Repeat("3", 64), ManifestSHA256: "sha256-" + strings.Repeat("e", 64)}
	before.Folders = testFolders(target, before.SnapshotID, customID)
	custom := before.Folders[len(before.Folders)-1]
	before.States = []MessageState{{LogicalMessageID: "sha256-" + strings.Repeat("4", 64), MailboxIDs: []string{customID}}}
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(before), nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []FolderMutation{
		{FolderID: customID, OperationID: "delete-projects", SnapshotID: before.SnapshotID, ExpectedHeads: custom.Heads, ExpectedHeadsDigest: custom.HeadsDigest, ExpectedStateDigest: custom.StateDigest, ExpectedHeight: 1, ExpectedRevisionCount: 1, Tombstone: true},
		{FolderID: standardFolderID(target.RepoDID, "inbox"), OperationID: "rename-inbox", SnapshotID: before.SnapshotID, ExpectedHeads: before.Folders[3].Heads, ExpectedHeadsDigest: before.Folders[3].HeadsDigest, ExpectedStateDigest: before.Folders[3].StateDigest, ExpectedHeight: before.Folders[3].Height, ExpectedRevisionCount: before.Folders[3].RevisionCount, Name: "Other"},
	} {
		if _, err := engine.AppendFolder(t.Context(), mutation); !errors.Is(err, ErrConflict) {
			t.Fatalf("unsafe folder mutation error=%v", err)
		}
	}
	if len(writer.batches) != 0 {
		t.Fatalf("unsafe folder mutation wrote batches=%v", writer.batchSizes())
	}
}

func TestOfficialEngineRenamesAndTombstonesUnusedCustomFolder(t *testing.T) {
	target := testOfficialEngineTarget()
	customID := "folder-" + strings.Repeat("b", 64)
	before := Snapshot{Version: ProtocolVersion, Target: target, Revision: "3jzfcijpj2z2a", SnapshotID: "sha256-" + strings.Repeat("1", 64), ManifestSHA256: "sha256-" + strings.Repeat("e", 64)}
	before.Folders = testFolders(target, before.SnapshotID, customID)
	custom := before.Folders[len(before.Folders)-1]
	renameAt := time.Unix(41, 0).UTC()
	rename := FolderMutation{FolderID: customID, OperationID: "rename-project", SnapshotID: before.SnapshotID, ExpectedHeads: custom.Heads, ExpectedHeadsDigest: custom.HeadsDigest, ExpectedStateDigest: custom.StateDigest, ExpectedHeight: custom.Height, ExpectedRevisionCount: custom.RevisionCount, Name: "Plans"}
	renameRecord := mailboxstate.FolderRevisionRecord{Type: mailbox.FolderRevisionCollection, FolderID: customID, OperationID: rename.OperationID, Parents: custom.Heads, Revision: 2, Name: "Plans", CreatedAt: renameAt.Format(time.RFC3339Nano)}
	renameRKey, err := mailboxstate.FolderRevisionRKey(target.RepoDID, renameRecord)
	if err != nil {
		t.Fatal(err)
	}
	afterRename := cloneOfficialEngineTestSnapshot(before)
	afterRename.SnapshotID = "sha256-" + strings.Repeat("2", 64)
	afterRename.Folders[len(afterRename.Folders)-1] = folderTestState(customID, afterRename.SnapshotID, "Plans", false, []string{renameRKey}, 2, 2)
	tombstoneAt := time.Unix(42, 0).UTC()
	tombstone := FolderMutation{FolderID: customID, OperationID: "delete-project", SnapshotID: afterRename.SnapshotID, ExpectedHeads: afterRename.Folders[len(afterRename.Folders)-1].Heads, ExpectedHeadsDigest: afterRename.Folders[len(afterRename.Folders)-1].HeadsDigest, ExpectedStateDigest: afterRename.Folders[len(afterRename.Folders)-1].StateDigest, ExpectedHeight: 2, ExpectedRevisionCount: 2, Tombstone: true}
	tombstoneRecord := mailboxstate.FolderRevisionRecord{Type: mailbox.FolderRevisionCollection, FolderID: customID, OperationID: tombstone.OperationID, Parents: tombstone.ExpectedHeads, Revision: 3, Tombstone: true, CreatedAt: tombstoneAt.Format(time.RFC3339Nano)}
	tombstoneRKey, err := mailboxstate.FolderRevisionRKey(target.RepoDID, tombstoneRecord)
	if err != nil {
		t.Fatal(err)
	}
	afterTombstone := cloneOfficialEngineTestSnapshot(afterRename)
	afterTombstone.SnapshotID = "sha256-" + strings.Repeat("3", 64)
	afterTombstone.Folders[len(afterTombstone.Folders)-1] = folderTestState(customID, afterTombstone.SnapshotID, "Plans", true, []string{tombstoneRKey}, 3, 3)
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		switch len(writer.batches) {
		case 0:
			return cloneOfficialEngineTestSnapshot(before), nil
		case 1:
			return cloneOfficialEngineTestSnapshot(afterRename), nil
		default:
			return cloneOfficialEngineTestSnapshot(afterTombstone), nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.readInventory = engine.readSnapshot
	engine.readSnapshot = func(context.Context) (Snapshot, error) {
		return Snapshot{}, errors.New("message blobs unavailable; metadata remains authenticated")
	}
	engine.now = func() time.Time {
		if len(writer.batches) == 0 {
			return renameAt
		}
		return tombstoneAt
	}
	if state, err := engine.AppendFolder(t.Context(), rename); err != nil || !reflect.DeepEqual(state, afterRename.Folders[len(afterRename.Folders)-1]) {
		t.Fatalf("rename state=%+v err=%v", state, err)
	}
	if state, err := engine.AppendFolder(t.Context(), tombstone); err != nil || !reflect.DeepEqual(state, afterTombstone.Folders[len(afterTombstone.Folders)-1]) {
		t.Fatalf("tombstone state=%+v err=%v", state, err)
	}
	if len(writer.batches) != 2 {
		t.Fatalf("folder batches=%v", writer.batchSizes())
	}
}

func folderTestState(folderID, snapshotID, name string, tombstone bool, heads []string, height uint64, revisions int) FolderState {
	state := FolderState{FolderID: folderID, SnapshotID: snapshotID, Name: name, Tombstone: tombstone, Heads: heads, Height: height, RevisionCount: revisions}
	state.HeadsDigest = headsDigest("comail-folder-state-heads-v1\x00", heads)
	state.StateDigest = folderStateDigest(state)
	return state
}

func TestOfficialEngineExplicitFolderWritesCanReuseDeletedNames(t *testing.T) {
	for _, creating := range []bool{true, false} {
		t.Run(fmt.Sprintf("create_%t", creating), func(t *testing.T) {
			target := testOfficialEngineTarget()
			before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
			deleted := folderTestState("folder-"+strings.Repeat("a", 64), before.SnapshotID, "Reused", true, []string{"folder-state-" + strings.Repeat("b", 64)}, 2, 2)
			deleted.InitialName = "Reused"
			deleted.InitialNameGeneration = 1
			before.Folders = append(before.Folders, deleted)
			sourceKey := "jmap:replacement"
			folderID, err := folderIDFor(target.RepoDID, FolderSelection{SourceKey: sourceKey, Name: "Reused"})
			if err != nil {
				t.Fatal(err)
			}
			operationID, err := mailboxstate.CustomFolderInitialOperationID("Reused")
			if err != nil {
				t.Fatal(err)
			}
			mutation := FolderMutation{FolderID: folderID, SourceKey: sourceKey, OperationID: operationID, SnapshotID: before.SnapshotID,
				ExpectedHeads: []string{}, ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", nil), Name: "Reused"}
			position := len(before.Folders)
			if !creating {
				live := folderTestState(folderID, before.SnapshotID, "Other", false, []string{"folder-state-" + strings.Repeat("c", 64)}, 1, 1)
				before.Folders = append(before.Folders, live)
				mutation.SourceKey, mutation.OperationID = "", "rename-to-reused"
				mutation.ExpectedHeads, mutation.ExpectedHeadsDigest, mutation.ExpectedStateDigest = live.Heads, live.HeadsDigest, live.StateDigest
				mutation.ExpectedHeight, mutation.ExpectedRevisionCount = live.Height, live.RevisionCount
			}
			createdAt := time.Unix(55, 0).UTC()
			operationID = mutation.OperationID
			generation := uint64(1)
			if creating {
				generation = 2
				operationID, err = mailboxstate.CustomFolderGenerationOperationID(mutation.Name, generation)
				if err != nil {
					t.Fatal(err)
				}
			}
			record := mailboxstate.FolderRevisionRecord{Type: mailbox.FolderRevisionCollection, FolderID: folderID, OperationID: operationID,
				Parents: mutation.ExpectedHeads, Revision: mutation.ExpectedHeight + 1, Name: mutation.Name, CreatedAt: createdAt.Format(time.RFC3339Nano)}
			rkey, err := mailboxstate.FolderRevisionRKey(target.RepoDID, record)
			if err != nil {
				t.Fatal(err)
			}
			after := cloneOfficialEngineTestSnapshot(before)
			after.SnapshotID = "sha256-" + strings.Repeat("2", 64)
			for index := range after.Folders {
				after.Folders[index].SnapshotID = after.SnapshotID
			}
			result := folderTestState(folderID, after.SnapshotID, "Reused", false, []string{rkey}, mutation.ExpectedHeight+1, mutation.ExpectedRevisionCount+1)
			if creating {
				result.InitialName, result.InitialNameGeneration = mutation.Name, generation
			}
			if creating {
				after.Folders = append(after.Folders, result)
			} else {
				after.Folders[position] = result
			}
			writer := newFakeOfficialWriter(target)
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
				if len(writer.batches) == 0 {
					return cloneOfficialEngineTestSnapshot(before), nil
				}
				return cloneOfficialEngineTestSnapshot(after), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			engine.now = func() time.Time { return createdAt }
			state, err := engine.AppendFolder(t.Context(), mutation)
			if err != nil || state.FolderID != folderID || state.Name != "Reused" || len(writer.batches) != 1 {
				t.Fatalf("explicit folder name reuse: state=%+v err=%v writes=%d", state, err, len(writer.batches))
			}
		})
	}
}

func TestOfficialEngineRecreatesFolderNameAsNewUIDLifetime(t *testing.T) {
	target := testOfficialEngineTarget()
	writer := newFakeOfficialWriter(target)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	snapshots := []Snapshot{cloneOfficialEngineTestSnapshot(current)}
	reader := func(context.Context) (Snapshot, error) {
		index := min(len(writer.batches), len(snapshots)-1)
		return cloneOfficialEngineTestSnapshot(snapshots[index]), nil
	}
	engine, err := newOfficialEngine(writer, target, reader)
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Unix(80, 0).UTC()
	engine.now = func() time.Time { return createdAt }
	writer.afterCommitErr = errors.New("create reply lost after commit")
	lostFirstReply := true
	uidStore := &folderUIDTestStore{}
	allocator, err := imapuid.NewAllocator(target.RepoDID, uidStore)
	if err != nil {
		t.Fatal(err)
	}

	appendMutation := func(mutation FolderMutation, generation uint64) FolderState {
		before := snapshots[len(snapshots)-1]
		folderID := mutation.FolderID
		if mutation.ExpectedHeight == 0 {
			folderID, err = folderIDFor(target.RepoDID, FolderSelection{SourceKey: mutation.SourceKey, Name: mutation.Name})
			if err != nil {
				t.Fatal(err)
			}
		}
		operationID := mutation.OperationID
		if mutation.ExpectedHeight == 0 {
			operationID, err = mailboxstate.CustomFolderGenerationOperationID(mutation.Name, generation)
			if err != nil {
				t.Fatal(err)
			}
		}
		record := mailboxstate.FolderRevisionRecord{
			Type: mailbox.FolderRevisionCollection, FolderID: folderID, OperationID: operationID,
			Parents: append([]string{}, mutation.ExpectedHeads...), Revision: mutation.ExpectedHeight + 1,
			Tombstone: mutation.Tombstone, CreatedAt: createdAt.Format(time.RFC3339Nano),
		}
		if !mutation.Tombstone {
			record.Name = mutation.Name
		}
		rkey, keyErr := mailboxstate.FolderRevisionRKey(target.RepoDID, record)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		after := cloneOfficialEngineTestSnapshot(before)
		after.SnapshotID = "sha256-" + strings.Repeat(strconv.Itoa(len(snapshots)+1), 64)
		for index := range after.Folders {
			after.Folders[index].SnapshotID = after.SnapshotID
		}
		name := mutation.Name
		if mutation.Tombstone {
			previous, found := findFolder(before, folderID)
			if !found {
				t.Fatal("tombstone target is missing")
			}
			name = previous.Name
		}
		state := folderTestState(folderID, after.SnapshotID, name, mutation.Tombstone, []string{rkey}, mutation.ExpectedHeight+1, mutation.ExpectedRevisionCount+1)
		if mutation.ExpectedHeight == 0 {
			state.InitialName = mutation.Name
			state.InitialNameGeneration = generation
			after.Folders = append(after.Folders, state)
		} else {
			for index := range after.Folders {
				if after.Folders[index].FolderID == folderID {
					state.InitialName = after.Folders[index].InitialName
					state.InitialNameGeneration = after.Folders[index].InitialNameGeneration
					after.Folders[index] = state
				}
			}
		}
		snapshots = append(snapshots, after)
		result, callErr := engine.AppendFolder(t.Context(), mutation)
		if lostFirstReply {
			lostFirstReply = false
			if callErr == nil {
				t.Fatal("create returned success after the simulated lost reply")
			}
			return FolderState{}
		}
		if callErr != nil {
			t.Fatalf("append %q: %v", mutation.Name, callErr)
		}
		return result
	}

	initialID, err := mailboxstate.CustomFolderInitialOperationID("Projects")
	if err != nil {
		t.Fatal(err)
	}
	firstSource := "jmap:projects-first"
	firstFolderID, err := folderIDFor(target.RepoDID, FolderSelection{SourceKey: firstSource, Name: "Projects"})
	if err != nil {
		t.Fatal(err)
	}
	create := FolderMutation{FolderID: firstFolderID, SourceKey: firstSource, OperationID: initialID,
		SnapshotID: snapshots[0].SnapshotID, ExpectedHeads: []string{},
		ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", nil), Name: "Projects"}
	appendMutation(create, 1)
	first, err := engine.AppendFolder(t.Context(), create)
	if err != nil {
		t.Fatalf("lost create reply retry: %v", err)
	}
	if first.FolderID != firstFolderID || first.InitialNameGeneration != 1 {
		t.Fatalf("first folder identity = %+v", first)
	}
	firstUIDLifetime, err := allocator.EnsureFolder(t.Context(), firstFolderID)
	if err != nil {
		t.Fatal(err)
	}
	firstMessageBinding := imapuid.MessageBinding{
		FolderID: firstFolderID, LogicalMessageID: "sha256-" + strings.Repeat("1", 64),
		Version: "sha256-" + strings.Repeat("2", 64), MembershipEpoch: "state-" + strings.Repeat("3", 64),
	}
	firstMessageUIDs, err := allocator.EnsureMessages(t.Context(), []imapuid.MessageBinding{firstMessageBinding})
	if err != nil {
		t.Fatal(err)
	}
	if replay, replayErr := engine.AppendFolder(t.Context(), create); replayErr != nil || replay.FolderID != firstFolderID || len(writer.batches) != 1 {
		t.Fatalf("lost create reply replay = %+v, %v, writes=%d", replay, replayErr, len(writer.batches))
	}
	secondSource := "jmap:projects-concurrent"
	secondFolderID, err := folderIDFor(target.RepoDID, FolderSelection{SourceKey: secondSource, Name: "Projects"})
	if err != nil {
		t.Fatal(err)
	}
	contender, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		return cloneOfficialEngineTestSnapshot(snapshots[0]), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	concurrentCreate := create
	concurrentCreate.SourceKey, concurrentCreate.FolderID = secondSource, secondFolderID
	if _, err := contender.AppendFolder(t.Context(), concurrentCreate); !errors.Is(err, ErrConflict) || len(writer.records) != 2 {
		t.Fatalf("same-generation create contender error=%v; records=%d", err, len(writer.records))
	}
	snapshots = append(snapshots, cloneOfficialEngineTestSnapshot(snapshots[len(snapshots)-1]))

	beforeRename := snapshots[len(snapshots)-1]
	first = beforeRename.Folders[len(beforeRename.Folders)-1]
	rename := FolderMutation{FolderID: firstFolderID, OperationID: "rename-projects", SnapshotID: beforeRename.SnapshotID,
		ExpectedHeads: first.Heads, ExpectedHeadsDigest: first.HeadsDigest, ExpectedStateDigest: first.StateDigest,
		ExpectedHeight: first.Height, ExpectedRevisionCount: first.RevisionCount, Name: "Work"}
	renamed := appendMutation(rename, 0)
	if renamed.FolderID != firstFolderID || renamed.InitialNameGeneration != 1 {
		t.Fatalf("rename changed folder lifetime: %+v", renamed)
	}
	renamedUIDLifetime, err := allocator.EnsureFolder(t.Context(), renamed.FolderID)
	if err != nil || renamedUIDLifetime != firstUIDLifetime {
		t.Fatalf("rename changed UIDVALIDITY: before=%+v after=%+v err=%v", firstUIDLifetime, renamedUIDLifetime, err)
	}
	renamedMessageUIDs, err := allocator.EnsureMessages(t.Context(), []imapuid.MessageBinding{firstMessageBinding})
	if err != nil || renamedMessageUIDs[0] != firstMessageUIDs[0] {
		t.Fatalf("rename changed message UID: before=%+v after=%+v err=%v", firstMessageUIDs[0], renamedMessageUIDs, err)
	}

	beforeDelete := snapshots[len(snapshots)-1]
	renamed = beforeDelete.Folders[len(beforeDelete.Folders)-1]
	remove := FolderMutation{FolderID: firstFolderID, OperationID: "delete-projects", SnapshotID: beforeDelete.SnapshotID,
		ExpectedHeads: renamed.Heads, ExpectedHeadsDigest: renamed.HeadsDigest, ExpectedStateDigest: renamed.StateDigest,
		ExpectedHeight: renamed.Height, ExpectedRevisionCount: renamed.RevisionCount, Tombstone: true}
	deleted := appendMutation(remove, 0)
	if !deleted.Tombstone || deleted.FolderID != firstFolderID {
		t.Fatalf("deleted folder state = %+v", deleted)
	}

	beforeRecreate := snapshots[len(snapshots)-1]
	secondSource = "jmap:projects-second"
	secondFolderID, err = folderIDFor(target.RepoDID, FolderSelection{SourceKey: secondSource, Name: "Projects"})
	if err != nil {
		t.Fatal(err)
	}
	recreate := FolderMutation{FolderID: secondFolderID, SourceKey: secondSource, OperationID: initialID,
		SnapshotID: beforeRecreate.SnapshotID, ExpectedHeads: []string{},
		ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", nil), Name: "Projects"}
	second := appendMutation(recreate, 2)
	if second.FolderID == firstFolderID || second.InitialNameGeneration != 2 || second.Tombstone {
		t.Fatalf("recreated folder identity = %+v; old=%s", second, firstFolderID)
	}
	if len(writer.batches) != 5 || writer.batches[0][1].RKey == writer.batches[4][1].RKey {
		t.Fatalf("folder writes=%d, first/recreated claim keys=%q/%q", len(writer.batches), writer.batches[0][1].RKey, writer.batches[4][1].RKey)
	}
	var firstRoot, secondRoot mailboxstate.FolderRevisionRecord
	if err := json.Unmarshal(writer.batches[0][0].Value, &firstRoot); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(writer.batches[4][0].Value, &secondRoot); err != nil {
		t.Fatal(err)
	}
	if firstRoot.OperationID != initialID || secondRoot.OperationID == initialID {
		t.Fatalf("root operation IDs = %q and %q", firstRoot.OperationID, secondRoot.OperationID)
	}

	secondUIDLifetime, err := allocator.EnsureFolder(t.Context(), secondFolderID)
	if err != nil {
		t.Fatal(err)
	}
	if firstUIDLifetime.UIDValidity == secondUIDLifetime.UIDValidity {
		t.Fatalf("delete/recreate reused UIDVALIDITY %d", firstUIDLifetime.UIDValidity)
	}
}

func TestOfficialEngineConcurrentFolderNameCreatesHaveOneWinner(t *testing.T) {
	target := testOfficialEngineTarget()
	baseWriter := newFakeOfficialWriter(target)
	initial := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	writer := &concurrentFolderTestWriter{fakeOfficialWriter: baseWriter, latest: cloneOfficialEngineTestSnapshot(initial)}
	var arrived sync.WaitGroup
	arrived.Add(2)
	makeEngine := func() *OfficialEngine {
		firstRead := true
		reader := func(context.Context) (Snapshot, error) {
			if firstRead {
				firstRead = false
				arrived.Done()
				arrived.Wait()
				return cloneOfficialEngineTestSnapshot(initial), nil
			}
			return writer.readLatest(), nil
		}
		engine, err := newOfficialEngine(writer, target, reader)
		if err != nil {
			t.Fatal(err)
		}
		engine.now = func() time.Time { return time.Unix(81, 0).UTC() }
		return engine
	}
	engines := []*OfficialEngine{makeEngine(), makeEngine()}
	operationID, err := mailboxstate.CustomFolderInitialOperationID("Projects")
	if err != nil {
		t.Fatal(err)
	}
	mutations := make([]FolderMutation, 2)
	for index, sourceKey := range []string{"jmap:concurrent-a", "jmap:concurrent-b"} {
		folderID, idErr := folderIDFor(target.RepoDID, FolderSelection{SourceKey: sourceKey, Name: "Projects"})
		if idErr != nil {
			t.Fatal(idErr)
		}
		mutations[index] = FolderMutation{FolderID: folderID, SourceKey: sourceKey, OperationID: operationID,
			SnapshotID: initial.SnapshotID, ExpectedHeads: []string{},
			ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", nil), Name: "Projects"}
	}
	states := make([]FolderState, 2)
	errorsFound := make([]error, 2)
	var wait sync.WaitGroup
	for index := range engines {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			states[index], errorsFound[index] = engines[index].AppendFolder(t.Context(), mutations[index])
		}(index)
	}
	wait.Wait()
	winners := 0
	for index, err := range errorsFound {
		if err == nil {
			winners++
			if states[index].FolderID != mutations[index].FolderID {
				t.Fatalf("winner folder=%q; want %q", states[index].FolderID, mutations[index].FolderID)
			}
		} else if !errors.Is(err, ErrConflict) {
			t.Fatalf("losing create error=%v", err)
		}
	}
	if winners != 1 || len(baseWriter.records) != 2 {
		t.Fatalf("concurrent create winners=%d; stored records=%d", winners, len(baseWriter.records))
	}
}

type concurrentFolderTestWriter struct {
	*fakeOfficialWriter
	mu     sync.Mutex
	latest Snapshot
}

func (writer *concurrentFolderTestWriter) readLatest() Snapshot {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	return cloneOfficialEngineTestSnapshot(writer.latest)
}

func (writer *concurrentFolderTestWriter) CreateBatch(ctx context.Context, creates []officialspaces.Create) ([]officialspaces.CreateResult, error) {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	results, err := writer.fakeOfficialWriter.CreateBatch(ctx, creates)
	if err != nil {
		return results, err
	}
	var revision mailboxstate.FolderRevisionRecord
	if json.Unmarshal(creates[0].Value, &revision) != nil {
		return nil, errors.New("invalid folder test revision")
	}
	after := cloneOfficialEngineTestSnapshot(writer.latest)
	after.SnapshotID = "sha256-" + strings.Repeat("2", 64)
	for index := range after.Folders {
		after.Folders[index].SnapshotID = after.SnapshotID
	}
	state := folderTestState(revision.FolderID, after.SnapshotID, revision.Name, false, []string{creates[0].RKey}, 1, 1)
	state.InitialName = revision.Name
	state.InitialNameGeneration = 1
	after.Folders = append(after.Folders, state)
	writer.latest = after
	return results, nil
}

type folderUIDTestStore struct{ records []imapuid.Record }

func (store *folderUIDTestStore) Snapshot(context.Context) (imapuid.StoreSnapshot, error) {
	return imapuid.StoreSnapshot{Records: slices.Clone(store.records), TotalRecordCount: len(store.records)}, nil
}

func (store *folderUIDTestStore) CreateOnly(_ context.Context, records ...imapuid.Record) error {
	seen := make(map[string]struct{}, len(store.records))
	for _, record := range store.records {
		seen[record.RKey] = struct{}{}
	}
	for _, record := range records {
		if _, exists := seen[record.RKey]; exists {
			return imapuid.ErrCreateConflict
		}
		seen[record.RKey] = struct{}{}
	}
	store.records = append(store.records, records...)
	return nil
}

func TestOfficialEngineStoreDoesNotRepairIncompleteOrFailedSnapshot(t *testing.T) {
	for _, failed := range []bool{false, true} {
		target := testOfficialEngineTarget()
		writer := newFakeOfficialWriter(target)
		engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
			if failed {
				return Snapshot{}, errors.New("synthetic read failure")
			}
			incomplete := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
			incomplete.Folders = incomplete.Folders[1:]
			return incomplete, nil
		})
		input := StoreInput{RecipientDID: target.RepoDID, Raw: []byte("synthetic"), Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}}
		if _, err := engine.Store(t.Context(), input); err == nil {
			t.Fatal("invalid source snapshot was accepted")
		}
		if len(writer.batches) != 0 || writer.uploadCalls != 0 || writer.inspectCalls != 0 {
			t.Fatal("failed source snapshot caused initialization or message writes")
		}
	}
}

func TestOfficialEngineStoreInitializesOnlyExplicitUnwrittenRepository(t *testing.T) {
	target := testOfficialEngineTarget()
	writer := newFakeOfficialWriter(target)
	ready := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	reads := 0
	engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return Snapshot{}, officialspaces.ErrUnwrittenRepository
		}
		return cloneOfficialEngineTestSnapshot(ready), nil
	})
	folders, snapshot, err := engine.ensureFolders(t.Context(), []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}, engine.Snapshot)
	defer clearSnapshot(&snapshot)
	if err != nil || len(folders) != 1 || reads != 2 || len(writer.batches) != 1 || len(writer.batches[0]) != 14 {
		t.Fatalf("unwritten initialization folders=%v err=%v reads=%d batches=%v", folders, err, reads, writer.batchSizes())
	}
}

func TestOfficialEngineStoresMemberAuthoredMessageAfterStandardFolderInitialization(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("Message-ID: <engine-store@test>\r\nSubject: engine\r\n\r\nbody")
	fingerprint := sourceFingerprint(target.RepoDID, "", raw)
	inboxID, err := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	base := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	final := testEngineSnapshot(target, "sha256-"+strings.Repeat("2", 64))
	final.Messages = []MessageVersion{{
		URI:  target.SpaceURI + "/" + target.RepoDID + "/" + mailbox.MessageCollection + "/" + fingerprint,
		RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: fingerprint,
		SHA256: rawSHA256(raw), Size: int64(len(raw)), Raw: append([]byte(nil), raw...),
	}}
	final.States = []MessageState{{
		LogicalMessageID: fingerprint, SnapshotID: final.SnapshotID, Version: fingerprint,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"},
		Heads: []string{"state-" + strings.Repeat("3", 64)}, Height: 1, RevisionCount: 1,
	}}

	writer := newFakeOfficialWriter(target)
	writer.upload = mailbox.BlobRef{
		Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreiengine"},
		MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw)),
	}
	reads := 0
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return cloneOfficialEngineTestSnapshot(base), nil
		}
		return cloneOfficialEngineTestSnapshot(final), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.now = func() time.Time { return time.Unix(10, 0).UTC() }

	input := StoreInput{
		RecipientDID: target.RepoDID, Raw: raw,
		Placement: Placement{
			Folders:  []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}},
			Keywords: []string{"$seen"},
		},
	}
	receipt, err := engine.Store(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Target != target || receipt.Fingerprint != fingerprint || !receipt.Verified || reads != 2 {
		t.Fatalf("receipt=%+v reads=%d", receipt, reads)
	}
	if len(writer.batches) != 1 || len(writer.batches[0]) != 3 {
		t.Fatalf("batch sizes=%v", writer.batchSizes())
	}
	messageCreate, revisionCreate, claimCreate := writer.batches[0][0], writer.batches[0][1], writer.batches[0][2]
	if messageCreate.Collection != mailbox.MessageCollection || messageCreate.RKey != fingerprint ||
		revisionCreate.Collection != mailbox.MessageStateRevisionCollection ||
		claimCreate.Collection != mailbox.MessageStateOperationCollection {
		t.Fatalf("message batch=%+v", writer.batches[0])
	}
	revision, err := mailboxstate.DecodeRevisionRecord(revisionCreate.Value)
	if err != nil {
		t.Fatal(err)
	}
	if revision.LogicalMessageID != fingerprint || revision.OperationID != "initial" || revision.Revision != 1 ||
		len(revision.Parents) != 0 || len(revision.MailboxIDs) != 1 || revision.MailboxIDs[0] != inboxID ||
		len(revision.Keywords) != 1 || revision.Keywords[0].Name != "$seen" || !revision.Keywords[0].Present {
		t.Fatalf("initial revision=%+v", revision)
	}
	claim, err := mailboxstate.DecodeOperationClaimRecord(claimCreate.Value)
	if err != nil || claim.RequestDigest != StoreRequestDigest(input) {
		t.Fatalf("initial operation claim=%+v err=%v", claim, err)
	}
	final.States[0].Heads = []string{revisionCreate.RKey}
	inspectBeforeRetry := writer.inspectCalls
	historyBeforeRetry := writer.historyReads
	retry, err := engine.Store(t.Context(), input)
	if err != nil || retry != receipt || writer.uploadCalls != 1 || len(writer.batches) != 1 {
		t.Fatalf("initial exact retry=%+v err=%v uploads=%d batches=%v", retry, err, writer.uploadCalls, writer.batchSizes())
	}
	// The complete source proves standard folders and message history without
	// adding any per-node authenticated reads.
	if writer.inspectCalls != inspectBeforeRetry || writer.historyReads != historyBeforeRetry+1 {
		t.Fatalf("retry reads inspect=%d->%d history=%d->%d", inspectBeforeRetry, writer.inspectCalls, historyBeforeRetry, writer.historyReads)
	}
	for name, mutate := range map[string]func(*StoreInput){
		"changed keywords": func(changed *StoreInput) {
			changed.Placement.Keywords = nil
		},
		"changed folder": func(changed *StoreInput) {
			changed.Placement.Folders = []FolderSelection{{SourceKey: "role:archive", Name: "Archive", Role: "archive"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			changed.Placement.Folders = append([]FolderSelection(nil), input.Placement.Folders...)
			changed.Placement.Keywords = append([]string(nil), input.Placement.Keywords...)
			mutate(&changed)
			if _, err := engine.Store(t.Context(), changed); !errors.Is(err, ErrConflict) {
				t.Fatalf("changed initial request error=%v", err)
			}
		})
	}
	claim.RequestDigest = "invalid"
	storedClaim := writer.records[mailbox.MessageStateOperationCollection+"\x00"+claimCreate.RKey]
	storedClaim.Value, err = json.Marshal(claim)
	if err != nil {
		t.Fatal(err)
	}
	writer.records[mailbox.MessageStateOperationCollection+"\x00"+claimCreate.RKey] = storedClaim
	if _, err := engine.Store(t.Context(), input); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("malformed initial request digest error=%v", err)
	}
	capabilities, err := engine.Capabilities(t.Context())
	if err != nil || !capabilities.supports(target) {
		t.Fatalf("capabilities=%+v error=%v", capabilities, err)
	}
}

func TestOfficialEngineAppendsAndIdempotentlyReadsSourceVersion(t *testing.T) {
	target := testOfficialEngineTarget()
	sourceKey := "jmap:account:edited-draft"
	oldRaw := []byte("Message-ID: <engine-version@test>\r\nSubject: old\r\n\r\nold")
	newRaw := []byte("Message-ID: <engine-version@test>\r\nSubject: new\r\n\r\nnew")
	oldFingerprint := sourceFingerprint(target.RepoDID, sourceKey, oldRaw)
	newFingerprint := sourceFingerprint(target.RepoDID, sourceKey, newRaw)
	logicalID := mailbox.LogicalMessageID(target.RepoDID, sourceKey, oldFingerprint)
	inboxID, err := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	current.Messages = []MessageVersion{{
		RKey: oldFingerprint, Fingerprint: oldFingerprint, LogicalMessageID: logicalID,
		SourceKey: sourceKey, SHA256: rawSHA256(oldRaw), Size: int64(len(oldRaw)), Raw: oldRaw,
	}}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: oldFingerprint,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"},
		Heads: []string{"state-" + strings.Repeat("2", 64)}, Height: 1, RevisionCount: 1,
	}}
	final := testEngineSnapshot(target, "sha256-"+strings.Repeat("3", 64))
	final.Messages = append(append([]MessageVersion(nil), current.Messages...), MessageVersion{
		RKey: newFingerprint, Fingerprint: newFingerprint, LogicalMessageID: logicalID,
		SourceKey: sourceKey, SHA256: rawSHA256(newRaw), Size: int64(len(newRaw)), Raw: newRaw,
	})
	final.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: final.SnapshotID, Version: newFingerprint,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$flagged", "$seen"},
		Heads: []string{"state-" + strings.Repeat("4", 64)}, Height: 2, RevisionCount: 2,
	}}
	writer := newFakeOfficialWriter(target)
	rootRKey := seedFakeStateRevision(t, writer, target, mailboxstate.RevisionRecord{
		Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: logicalID,
		OperationID: "initial", Parents: []string{}, Revision: 1, Version: oldFingerprint,
		MailboxIDs: []string{inboxID}, Keywords: []mailboxstate.KeywordAssignment{{Name: "$seen", Present: true}},
		CreatedAt: time.Unix(14, 0).UTC().Format(time.RFC3339Nano),
	}, "sha256-"+strings.Repeat("c", 64))
	current.States[0].Heads = []string{rootRKey}
	writer.upload = mailbox.BlobRef{
		Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreiversion"},
		MIMEType: mailbox.MessageMIMEType, Size: int64(len(newRaw)),
	}
	reads := 0
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return cloneOfficialEngineTestSnapshot(current), nil
		}
		return cloneOfficialEngineTestSnapshot(final), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.now = func() time.Time { return time.Unix(15, 0).UTC() }
	input := StoreInput{
		RecipientDID: target.RepoDID, Raw: newRaw,
		Placement: Placement{
			SourceKey: sourceKey,
			Folders:   []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}},
			Keywords:  []string{"$flagged", "$seen"},
		},
	}
	receipt, err := engine.Store(t.Context(), input)
	if err != nil || receipt.Fingerprint != newFingerprint || !receipt.Verified {
		t.Fatalf("source-version receipt=%+v err=%v", receipt, err)
	}
	if writer.uploadCalls != 1 || len(writer.batches) != 1 || len(writer.batches[0]) != 3 {
		t.Fatalf("source-version writes uploads=%d batches=%v", writer.uploadCalls, writer.batchSizes())
	}
	final.States[0].Heads = []string{writer.batches[0][1].RKey}
	revision, err := mailboxstate.DecodeRevisionRecord(writer.batches[0][1].Value)
	if err != nil {
		t.Fatal(err)
	}
	if revision.LogicalMessageID != logicalID || revision.Version != newFingerprint || revision.Revision != 2 ||
		revision.OperationID != "version-"+strings.TrimPrefix(newFingerprint, "sha256-") ||
		len(revision.Parents) != 1 || revision.Parents[0] != current.States[0].Heads[0] {
		t.Fatalf("source-version revision=%+v", revision)
	}
	claim, err := mailboxstate.DecodeOperationClaimRecord(writer.batches[0][2].Value)
	if err != nil || claim.RequestDigest != StoreRequestDigest(input) {
		t.Fatalf("source-version claim=%+v err=%v", claim, err)
	}

	retry, err := engine.Store(t.Context(), input)
	if err != nil || retry != receipt || writer.uploadCalls != 1 || len(writer.batches) != 1 {
		t.Fatalf("idempotent source-version retry=%+v err=%v uploads=%d batches=%v", retry, err, writer.uploadCalls, writer.batchSizes())
	}
	for name, mutate := range map[string]func(*StoreInput){
		"changed keywords": func(changed *StoreInput) {
			changed.Placement.Keywords = []string{"$seen"}
		},
		"changed folder": func(changed *StoreInput) {
			changed.Placement.Folders = []FolderSelection{{SourceKey: "role:archive", Name: "Archive", Role: "archive"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			changed.Placement.Folders = append([]FolderSelection(nil), input.Placement.Folders...)
			changed.Placement.Keywords = append([]string(nil), input.Placement.Keywords...)
			mutate(&changed)
			if _, err := engine.Store(t.Context(), changed); !errors.Is(err, ErrConflict) {
				t.Fatalf("changed same-version request error=%v", err)
			}
		})
	}
	claimKey, err := mailboxstate.OperationClaimRKey(target.RepoDID, logicalID, "version-"+strings.TrimPrefix(newFingerprint, "sha256-"))
	if err != nil {
		t.Fatal(err)
	}
	storedClaim := writer.records[mailbox.MessageStateOperationCollection+"\x00"+claimKey]
	claimRecord, err := mailboxstate.DecodeOperationClaimRecord(storedClaim.Value)
	if err != nil {
		t.Fatal(err)
	}
	claimRecord.RevisionRKey = "state-" + strings.Repeat("f", 64)
	storedClaim.Value, err = json.Marshal(claimRecord)
	if err != nil {
		t.Fatal(err)
	}
	writer.records[mailbox.MessageStateOperationCollection+"\x00"+claimKey] = storedClaim
	if _, err := engine.Store(t.Context(), input); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("malformed same-version claim error=%v", err)
	}
	if len(final.Messages) != 2 || len(final.States) != 1 || final.States[0].Version != newFingerprint {
		t.Fatalf("final source-version inventory messages=%d states=%+v", len(final.Messages), final.States)
	}
}

func TestOfficialEngineReselectsExistingSourceVersionWithoutRewritingBytes(t *testing.T) {
	target := testOfficialEngineTarget()
	sourceKey := "jmap:account:reverted-draft"
	oldRaw := []byte("Message-ID: <engine-reselect@test>\r\nSubject: old\r\n\r\nold")
	newRaw := []byte("Message-ID: <engine-reselect@test>\r\nSubject: new\r\n\r\nnew")
	oldFingerprint := sourceFingerprint(target.RepoDID, sourceKey, oldRaw)
	newFingerprint := sourceFingerprint(target.RepoDID, sourceKey, newRaw)
	logicalID := mailbox.LogicalMessageID(target.RepoDID, sourceKey, oldFingerprint)
	inboxID, err := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("5", 64))
	current.Messages = []MessageVersion{
		{RKey: oldFingerprint, Fingerprint: oldFingerprint, LogicalMessageID: logicalID, SourceKey: sourceKey, Raw: oldRaw},
		{RKey: newFingerprint, Fingerprint: newFingerprint, LogicalMessageID: logicalID, SourceKey: sourceKey, Raw: newRaw},
	}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: newFingerprint,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$flagged"},
		Heads: []string{"state-" + strings.Repeat("6", 64)}, StateDigest: "sha256-" + strings.Repeat("7", 64),
		Height: 2, RevisionCount: 2,
	}}
	final := cloneOfficialEngineTestSnapshot(current)
	final.SnapshotID = "sha256-" + strings.Repeat("8", 64)
	final.States[0].SnapshotID = final.SnapshotID
	final.States[0].Version = oldFingerprint
	final.States[0].Keywords = []string{"$seen"}
	final.States[0].Heads = []string{"state-" + strings.Repeat("9", 64)}
	final.States[0].Height = 3
	final.States[0].RevisionCount = 3
	writer := newFakeOfficialWriter(target)
	reads := 0
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return cloneOfficialEngineTestSnapshot(current), nil
		}
		return cloneOfficialEngineTestSnapshot(final), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	input := StoreInput{
		RecipientDID: target.RepoDID, Raw: oldRaw,
		Placement: Placement{
			SourceKey: sourceKey,
			Folders:   []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}},
			Keywords:  []string{"$seen"},
		},
	}
	receipt, err := engine.Store(t.Context(), input)
	if err != nil || receipt.Fingerprint != oldFingerprint || !receipt.Verified {
		t.Fatalf("reselection receipt=%+v err=%v", receipt, err)
	}
	if writer.uploadCalls != 0 || len(writer.batches) != 1 || len(writer.batches[0]) != 2 {
		t.Fatalf("reselection rewrote bytes: uploads=%d batches=%v", writer.uploadCalls, writer.batchSizes())
	}
	revision, err := mailboxstate.DecodeRevisionRecord(writer.batches[0][0].Value)
	if err != nil {
		t.Fatal(err)
	}
	if revision.Version != oldFingerprint || revision.LogicalMessageID != logicalID || revision.Revision != 3 ||
		!strings.HasPrefix(revision.OperationID, "select-") || len(revision.Parents) != 1 ||
		revision.Parents[0] != current.States[0].Heads[0] {
		t.Fatalf("reselection revision=%+v", revision)
	}
	claim, err := mailboxstate.DecodeOperationClaimRecord(writer.batches[0][1].Value)
	if err != nil || claim.RequestDigest != StoreRequestDigest(input) {
		t.Fatalf("reselection claim=%+v err=%v", claim, err)
	}
	final.States[0].Heads = []string{writer.batches[0][0].RKey}
	retry, err := engine.Store(t.Context(), input)
	if err != nil || retry != receipt || writer.uploadCalls != 0 || len(writer.batches) != 1 {
		t.Fatalf("reselection retry=%+v err=%v uploads=%d batches=%v", retry, err, writer.uploadCalls, writer.batchSizes())
	}
}

func TestOfficialEngineExactRetryNeverMutatesDeleteState(t *testing.T) {
	target := testOfficialEngineTarget()
	inboxID, err := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name          string
		sourceKey     string
		deletePending bool
		tombstone     bool
	}{
		{name: "inbound delete pending", deletePending: true},
		{name: "inbound tombstone", tombstone: true},
		{name: "source delete pending", sourceKey: "jmap:account:retry", deletePending: true},
		{name: "source tombstone", sourceKey: "jmap:account:retry", tombstone: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte("Message-ID: <engine-deleted-retry@test>\r\nSubject: retry\r\n\r\nbody")
			fingerprint := sourceFingerprint(target.RepoDID, test.sourceKey, raw)
			logicalID := mailbox.LogicalMessageID(target.RepoDID, test.sourceKey, fingerprint)
			current := testEngineSnapshot(target, "sha256-"+strings.Repeat("a", 64))
			current.Messages = []MessageVersion{{
				RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: logicalID,
				SourceKey: test.sourceKey, Raw: raw,
			}}
			current.States = []MessageState{{
				LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: fingerprint,
				MailboxIDs: []string{inboxID}, DeletePending: test.deletePending, Tombstone: test.tombstone,
				Heads: []string{"state-" + strings.Repeat("b", 64)}, Height: 2, RevisionCount: 2,
			}}
			input := StoreInput{
				RecipientDID: target.RepoDID, Raw: raw,
				Placement: Placement{
					SourceKey: test.sourceKey,
					Folders:   []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}},
				},
			}
			writer := newFakeOfficialWriter(target)
			rootRKey := seedFakeStateRevision(t, writer, target, mailboxstate.RevisionRecord{
				Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: logicalID,
				OperationID: "initial", Parents: []string{}, Revision: 1, Version: fingerprint,
				MailboxIDs: []string{inboxID}, CreatedAt: time.Unix(30, 0).UTC().Format(time.RFC3339Nano),
			}, StoreRequestDigest(input))
			deleteRecord := mailboxstate.RevisionRecord{
				Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: logicalID,
				OperationID: "delete-state", Parents: []string{rootRKey}, Revision: 2,
				CreatedAt: time.Unix(31, 0).UTC().Format(time.RFC3339Nano),
			}
			if test.tombstone {
				deleteRecord.Tombstone = true
			} else {
				deleteRecord.Version = fingerprint
				deleteRecord.MailboxIDs = []string{inboxID}
				deletePending := true
				deleteRecord.DeletePending = &deletePending
			}
			current.States[0].Heads = []string{seedFakeStateRevision(
				t, writer, target, deleteRecord, "sha256-"+strings.Repeat("d", 64),
			)}
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
				return cloneOfficialEngineTestSnapshot(current), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			standards := make([]FolderSelection, 0, len(standardFolders))
			for _, standard := range standardFolders {
				standards = append(standards, FolderSelection{SourceKey: "role:" + standard.Role, Name: standard.Name, Role: standard.Role})
			}
			if err := engine.ensureInitialFolderRecords(t.Context(), standards, false); err != nil {
				t.Fatal(err)
			}
			writer.batches = nil
			receipt, err := engine.Store(t.Context(), input)
			if err != nil || receipt.Fingerprint != fingerprint || !receipt.Verified ||
				writer.uploadCalls != 0 || len(writer.batches) != 0 {
				t.Fatalf("exact retry receipt=%+v err=%v uploads=%d batches=%v", receipt, err, writer.uploadCalls, writer.batchSizes())
			}
		})
	}
}

func TestStoredStateRequestHistoryUsesOneAuthenticatedSetAndPreservesNodeCap(t *testing.T) {
	target := testOfficialEngineTarget()
	writer := newFakeOfficialWriter(target)
	logicalID := "sha256-" + strings.Repeat("5", 64)
	version := "sha256-" + strings.Repeat("4", 64)
	parent := ""
	for index := 0; index < maxStoredRequestRevisionTraversal+1; index++ {
		record := mailboxstate.RevisionRecord{
			Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: logicalID,
			OperationID: fmt.Sprintf("history-%04d", index), Revision: uint64(index + 1),
			Version: version, CreatedAt: time.Unix(int64(index+1), 0).UTC().Format(time.RFC3339Nano),
		}
		if parent != "" {
			record.Parents = []string{parent}
		}
		parent = seedFakeStateRevision(t, writer, target, record, "sha256-"+strings.Repeat("a", 64))
	}
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return Snapshot{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	state := MessageState{LogicalMessageID: logicalID, Heads: []string{parent}}
	if _, err := engine.storedStateRequestExists(t.Context(), state, version, "sha256-"+strings.Repeat("b", 64)); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("history cap error=%v", err)
	}
	if writer.historyReads != 1 || writer.inspectCalls != 0 {
		t.Fatalf("history reads=%d per-record reads=%d", writer.historyReads, writer.inspectCalls)
	}
}

func TestOfficialEngineRejectsHistoricalReselectionAfterDeletePending(t *testing.T) {
	target := testOfficialEngineTarget()
	sourceKey := "jmap:account:deleted-reselection"
	oldRaw := []byte("Message-ID: <deleted-reselect@test>\r\nSubject: old\r\n\r\nold")
	newRaw := []byte("Message-ID: <deleted-reselect@test>\r\nSubject: new\r\n\r\nnew")
	oldFingerprint := sourceFingerprint(target.RepoDID, sourceKey, oldRaw)
	newFingerprint := sourceFingerprint(target.RepoDID, sourceKey, newRaw)
	logicalID := mailbox.LogicalMessageID(target.RepoDID, sourceKey, oldFingerprint)
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("c", 64))
	current.Messages = []MessageVersion{
		{RKey: oldFingerprint, Fingerprint: oldFingerprint, LogicalMessageID: logicalID, SourceKey: sourceKey, Raw: oldRaw},
		{RKey: newFingerprint, Fingerprint: newFingerprint, LogicalMessageID: logicalID, SourceKey: sourceKey, Raw: newRaw},
	}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: newFingerprint,
		MailboxIDs: []string{inboxID}, DeletePending: true,
		Heads: []string{"state-" + strings.Repeat("d", 64)}, Height: 2, RevisionCount: 2,
	}}
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		return cloneOfficialEngineTestSnapshot(current), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = engine.Store(t.Context(), StoreInput{
		RecipientDID: target.RepoDID, Raw: oldRaw,
		Placement: Placement{
			SourceKey: sourceKey,
			Folders:   []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}},
		},
	})
	if !errors.Is(err, ErrConflict) || writer.uploadCalls != 0 || len(writer.batches) != 0 {
		t.Fatalf("historical delete reselection err=%v uploads=%d batches=%v", err, writer.uploadCalls, writer.batchSizes())
	}
}

func TestOfficialEngineAppendsCompleteStateFromExactCausalHeads(t *testing.T) {
	target := testOfficialEngineTarget()
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	archiveID, _ := mailboxstate.StandardFolderID(target.RepoDID, "archive")
	mailboxIDs := []string{archiveID, inboxID}
	if mailboxIDs[0] > mailboxIDs[1] {
		mailboxIDs[0], mailboxIDs[1] = mailboxIDs[1], mailboxIDs[0]
	}
	version := "sha256-" + strings.Repeat("4", 64)
	logicalID := "sha256-" + strings.Repeat("5", 64)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	current.Folders = []FolderState{{FolderID: inboxID}, {FolderID: archiveID}}
	current.Messages = []MessageVersion{{RKey: version, LogicalMessageID: logicalID}}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$flagged", "$seen"},
		Heads:       []string{"state-" + strings.Repeat("7", 64), "state-" + strings.Repeat("8", 64)},
		HeadsDigest: "sha256-" + strings.Repeat("9", 64), StateDigest: "sha256-" + strings.Repeat("a", 64),
		Height: 2, RevisionCount: 3,
	}}
	mutation := StateMutation{
		SnapshotID: current.SnapshotID, LogicalMessageID: logicalID, OperationID: "jmap-state-2",
		ExpectedHeads:       append([]string(nil), current.States[0].Heads...),
		ExpectedHeadsDigest: current.States[0].HeadsDigest, ExpectedStateDigest: current.States[0].StateDigest,
		ExpectedHeight: 2, ExpectedRevisionCount: 3, Version: version,
		MailboxIDs: mailboxIDs, Keywords: []string{"$answered", "$seen"}, DeletePending: true,
	}
	final := testEngineSnapshot(target, "sha256-"+strings.Repeat("b", 64))
	final.Folders = current.Folders
	final.Messages = current.Messages
	final.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: final.SnapshotID, Version: version,
		MailboxIDs: mailboxIDs, Keywords: mutation.Keywords, DeletePending: true,
		Heads: []string{"state-" + strings.Repeat("c", 64)}, Height: 3, RevisionCount: 4,
	}}
	writer := newFakeOfficialWriter(target)
	reads := 0
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return current, nil
		}
		return final, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.readInventory = engine.readSnapshot
	engine.readSnapshot = func(context.Context) (Snapshot, error) {
		return Snapshot{}, errors.New("message blobs unavailable; metadata remains authenticated")
	}
	engine.now = func() time.Time { return time.Unix(20, 0).UTC() }

	state, err := engine.AppendState(t.Context(), mutation)
	if err != nil || state.SnapshotID != final.SnapshotID {
		t.Fatalf("state=%+v error=%v", state, err)
	}
	if len(writer.batches) != 1 || len(writer.batches[0]) != 2 {
		t.Fatalf("batch sizes=%v", writer.batchSizes())
	}
	revision, err := mailboxstate.DecodeRevisionRecord(writer.batches[0][0].Value)
	if err != nil {
		t.Fatal(err)
	}
	if revision.OperationID != mutation.OperationID || revision.Revision != 3 ||
		!slices.Equal(revision.Parents, mutation.ExpectedHeads) || !slices.Equal(revision.MailboxIDs, mailboxIDs) ||
		revision.DeletePending == nil || !*revision.DeletePending {
		t.Fatalf("state revision=%+v", revision)
	}
	claim, err := mailboxstate.DecodeOperationClaimRecord(writer.batches[0][1].Value)
	if err != nil || claim.RequestDigest != StateMutationRequestDigest(mutation) {
		t.Fatalf("state operation claim=%+v err=%v", claim, err)
	}
	wantKeywords := []mailboxstate.KeywordAssignment{
		{Name: "$answered", Present: true}, {Name: "$flagged", Present: false}, {Name: "$seen", Present: true},
	}
	if len(revision.Keywords) != len(wantKeywords) {
		t.Fatalf("keyword assignments=%+v", revision.Keywords)
	}
	for index := range wantKeywords {
		if revision.Keywords[index] != wantKeywords[index] {
			t.Fatalf("keyword assignments=%+v", revision.Keywords)
		}
	}

	stale := mutation
	stale.ExpectedStateDigest = "sha256-" + strings.Repeat("f", 64)
	readerCalls := 0
	conflictEngine, _ := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) {
		readerCalls++
		return current, nil
	})
	if _, err := conflictEngine.AppendState(t.Context(), stale); !errors.Is(err, ErrConflict) || readerCalls != 1 {
		t.Fatalf("stale append error=%v reads=%d", err, readerCalls)
	}
}

func TestOfficialEngineAppendStateAcceptsExactLostResponseReplay(t *testing.T) {
	target := testOfficialEngineTarget()
	inboxID, err := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	version := "sha256-" + strings.Repeat("4", 64)
	logicalID := "sha256-" + strings.Repeat("5", 64)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	current.Folders = []FolderState{{FolderID: inboxID}}
	current.Messages = []MessageVersion{{RKey: version, LogicalMessageID: logicalID}}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"},
		Heads:       []string{"state-" + strings.Repeat("7", 64)},
		HeadsDigest: "sha256-" + strings.Repeat("8", 64), StateDigest: "sha256-" + strings.Repeat("9", 64),
		Height: 1, RevisionCount: 1,
	}}
	mutation := StateMutation{
		SnapshotID: current.SnapshotID, LogicalMessageID: logicalID, OperationID: "lost-response-retry",
		ExpectedHeads:       append([]string(nil), current.States[0].Heads...),
		ExpectedHeadsDigest: current.States[0].HeadsDigest, ExpectedStateDigest: current.States[0].StateDigest,
		ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$flagged", "$seen"},
	}
	deletePending := false
	record := mailboxstate.RevisionRecord{
		Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: logicalID,
		OperationID: mutation.OperationID, Parents: mutation.ExpectedHeads,
		Revision: 2, Version: version, MailboxIDs: mutation.MailboxIDs,
		Keywords:      []mailboxstate.KeywordAssignment{{Name: "$flagged", Present: true}, {Name: "$seen", Present: true}},
		DeletePending: &deletePending, CreatedAt: time.Unix(20, 0).UTC().Format(time.RFC3339Nano),
	}
	head, err := mailboxstate.StateRevisionRKey(target.RepoDID, record)
	if err != nil {
		t.Fatal(err)
	}
	final := testEngineSnapshot(target, "sha256-"+strings.Repeat("a", 64))
	final.Folders = current.Folders
	final.Messages = current.Messages
	final.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: final.SnapshotID, Version: version,
		MailboxIDs: mutation.MailboxIDs, Keywords: mutation.Keywords,
		Heads: []string{head}, Height: 2, RevisionCount: 2,
	}}

	writer := newFakeOfficialWriter(target)
	reads := 0
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return cloneOfficialEngineTestSnapshot(current), nil
		}
		return cloneOfficialEngineTestSnapshot(final), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(20, 0).UTC()
	engine.now = func() time.Time {
		result := now
		now = now.Add(time.Second)
		return result
	}

	first, err := engine.AppendState(t.Context(), mutation)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := engine.AppendState(t.Context(), mutation)
	if err != nil {
		t.Fatalf("exact lost-response replay: %v", err)
	}
	if !reflect.DeepEqual(retry, first) {
		t.Fatalf("first=%+v retry=%+v", first, retry)
	}
	if reads != 3 || len(writer.batches) != 1 {
		t.Fatalf("reads=%d batches=%v", reads, writer.batchSizes())
	}

	for name, mutate := range map[string]func(*StateMutation){
		"snapshot ID": func(changed *StateMutation) {
			changed.SnapshotID = "sha256-" + strings.Repeat("b", 64)
		},
		"heads digest": func(changed *StateMutation) {
			changed.ExpectedHeadsDigest = "sha256-" + strings.Repeat("c", 64)
		},
		"state digest": func(changed *StateMutation) {
			changed.ExpectedStateDigest = "sha256-" + strings.Repeat("d", 64)
		},
		"semantic payload": func(changed *StateMutation) {
			changed.Keywords = []string{"$seen"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := mutation
			mutate(&changed)
			if _, err := engine.AppendState(t.Context(), changed); !errors.Is(err, ErrConflict) {
				t.Fatalf("changed request reusing operation ID error = %v", err)
			}
		})
	}
	if len(writer.batches) != 1 {
		t.Fatalf("changed replay wrote batches=%v", writer.batchSizes())
	}
}

func TestOfficialEngineRejectsStateChangesAfterTombstoneBeforeWrite(t *testing.T) {
	target := testOfficialEngineTarget()
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	version := "sha256-" + strings.Repeat("4", 64)
	logicalID := "sha256-" + strings.Repeat("5", 64)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	current.Folders = []FolderState{{FolderID: inboxID}}
	current.Messages = []MessageVersion{{RKey: version, LogicalMessageID: logicalID}}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"}, Tombstone: true,
		Heads:       []string{"state-" + strings.Repeat("7", 64)},
		HeadsDigest: "sha256-" + strings.Repeat("8", 64), StateDigest: "sha256-" + strings.Repeat("9", 64),
		Height: 2, RevisionCount: 2,
	}}
	base := StateMutation{
		SnapshotID: current.SnapshotID, LogicalMessageID: logicalID, OperationID: "after-delete",
		ExpectedHeads:       append([]string(nil), current.States[0].Heads...),
		ExpectedHeadsDigest: current.States[0].HeadsDigest, ExpectedStateDigest: current.States[0].StateDigest,
		ExpectedHeight: 2, ExpectedRevisionCount: 2, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"},
	}
	for _, test := range []struct {
		name   string
		mutate func(*StateMutation)
	}{
		{name: "live resurrection"},
		{name: "repeat tombstone", mutate: func(mutation *StateMutation) { mutation.Tombstone = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer := newFakeOfficialWriter(target)
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return current, nil })
			if err != nil {
				t.Fatal(err)
			}
			mutation := base
			if test.mutate != nil {
				test.mutate(&mutation)
			}
			if _, err := engine.AppendState(t.Context(), mutation); !errors.Is(err, ErrConflict) {
				t.Fatalf("AppendState error = %v", err)
			}
			if len(writer.batches) != 0 {
				t.Fatalf("rejected mutation wrote batches %v", writer.batchSizes())
			}
		})
	}
}

func TestOfficialEnginePreflightsCanonicalTombstoneBeforeWrite(t *testing.T) {
	target := testOfficialEngineTarget()
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	version := "sha256-" + strings.Repeat("4", 64)
	logicalID := "sha256-" + strings.Repeat("5", 64)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	current.Folders = []FolderState{{FolderID: inboxID}}
	current.Messages = []MessageVersion{{RKey: version, LogicalMessageID: logicalID}}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"}, DeletePending: true,
		Heads:       []string{"state-" + strings.Repeat("7", 64)},
		HeadsDigest: "sha256-" + strings.Repeat("8", 64), StateDigest: "sha256-" + strings.Repeat("9", 64),
		Height: 2, RevisionCount: 2,
	}}
	base := StateMutation{
		SnapshotID: current.SnapshotID, LogicalMessageID: logicalID, OperationID: "delete",
		ExpectedHeads:       append([]string(nil), current.States[0].Heads...),
		ExpectedHeadsDigest: current.States[0].HeadsDigest, ExpectedStateDigest: current.States[0].StateDigest,
		ExpectedHeight: 2, ExpectedRevisionCount: 2, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"}, Tombstone: true,
	}
	for _, test := range []struct {
		name   string
		mutate func(*StateMutation)
	}{
		{name: "changed version", mutate: func(mutation *StateMutation) { mutation.Version = "sha256-" + strings.Repeat("a", 64) }},
		{name: "changed folders", mutate: func(mutation *StateMutation) { mutation.MailboxIDs = nil }},
		{name: "changed keywords", mutate: func(mutation *StateMutation) { mutation.Keywords = nil }},
		{name: "retained delete pending", mutate: func(mutation *StateMutation) { mutation.DeletePending = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer := newFakeOfficialWriter(target)
			engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return current, nil })
			mutation := base
			test.mutate(&mutation)
			if _, err := engine.AppendState(t.Context(), mutation); !errors.Is(err, ErrConflict) {
				t.Fatalf("AppendState error = %v", err)
			}
			if len(writer.batches) != 0 {
				t.Fatalf("rejected tombstone wrote batches %v", writer.batchSizes())
			}
		})
	}
}

func TestOfficialEngineAppendsCanonicalTombstone(t *testing.T) {
	target := testOfficialEngineTarget()
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	version := "sha256-" + strings.Repeat("4", 64)
	logicalID := "sha256-" + strings.Repeat("5", 64)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	current.Folders = []FolderState{{FolderID: inboxID}}
	current.Messages = []MessageVersion{{RKey: version, LogicalMessageID: logicalID}}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"}, DeletePending: true,
		Heads:       []string{"state-" + strings.Repeat("7", 64)},
		HeadsDigest: "sha256-" + strings.Repeat("8", 64), StateDigest: "sha256-" + strings.Repeat("9", 64),
		Height: 2, RevisionCount: 2,
	}}
	mutation := StateMutation{
		SnapshotID: current.SnapshotID, LogicalMessageID: logicalID, OperationID: "delete",
		ExpectedHeads:       append([]string(nil), current.States[0].Heads...),
		ExpectedHeadsDigest: current.States[0].HeadsDigest, ExpectedStateDigest: current.States[0].StateDigest,
		ExpectedHeight: 2, ExpectedRevisionCount: 2, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"}, Tombstone: true,
	}
	final := testEngineSnapshot(target, "sha256-"+strings.Repeat("a", 64))
	final.Folders = current.Folders
	final.Messages = current.Messages
	final.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: final.SnapshotID, Version: version,
		MailboxIDs: []string{inboxID}, Keywords: []string{"$seen"}, Tombstone: true,
		Heads: []string{"state-" + strings.Repeat("b", 64)}, Height: 3, RevisionCount: 3,
	}}
	reads := 0
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return current, nil
		}
		return final, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := engine.AppendState(t.Context(), mutation)
	if err != nil || !state.Tombstone || state.DeletePending {
		t.Fatalf("state=%+v error=%v", state, err)
	}
	if got := writer.batchSizes(); len(got) != 1 || got[0] != 2 {
		t.Fatalf("canonical tombstone batches=%v", got)
	}
	revision, err := mailboxstate.DecodeRevisionRecord(writer.batches[0][0].Value)
	if err != nil {
		t.Fatal(err)
	}
	if !revision.Tombstone || revision.Version != "" || revision.MailboxIDs != nil || revision.DeletePending != nil || len(revision.Keywords) != 0 {
		t.Fatalf("tombstone revision=%+v", revision)
	}
}

func TestOfficialEngineCreatesMissingCustomFolderBeforeMessageWrite(t *testing.T) {
	target := testOfficialEngineTarget()
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	writer := newFakeOfficialWriter(target)
	selection := FolderSelection{SourceKey: "jmap-mailbox-1", Name: "Projects"}
	folderID, _ := folderIDFor(target.RepoDID, selection)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		result := cloneOfficialEngineTestSnapshot(current)
		if len(writer.batches) > 0 {
			result.Folders = append(result.Folders, FolderState{FolderID: folderID, Name: selection.Name})
		}
		return result, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	folders, snapshot, err := engine.ensureFolders(t.Context(), []FolderSelection{selection}, engine.Snapshot)
	defer clearSnapshot(&snapshot)
	if err != nil || len(folders) != 1 || folders[0].FolderID != folderID || folders[0].Name != selection.Name {
		t.Fatalf("custom folder preparation failed: folders=%v err=%v", folders, err)
	}
	if got := writer.batchSizes(); len(got) != 1 || got[0] != 2 || writer.uploadCalls != 0 {
		t.Fatalf("custom folder preparation batches=%v", got)
	}
	if _, _, err := engine.ensureFolders(t.Context(), []FolderSelection{selection}, engine.Snapshot); err != nil || len(writer.batches) != 1 {
		t.Fatalf("folder retry added records or failed: %v", err)
	}
}

func TestOfficialEngineRejectsConflictingCustomNamesBeforeCreation(t *testing.T) {
	for _, selections := range [][]FolderSelection{
		{{SourceKey: "source-a", Name: "Projects"}, {SourceKey: "source-b", Name: "projects"}},
		{{SourceKey: "source-a", Name: "inbox"}},
	} {
		target := testOfficialEngineTarget()
		current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
		writer := newFakeOfficialWriter(target)
		engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(current), nil })
		if _, _, err := engine.ensureFolders(t.Context(), selections, engine.Snapshot); err == nil {
			t.Fatal("accepted conflicting or reserved custom names")
		}
		if got := writer.batchSizes(); len(got) != 0 || writer.uploadCalls != 0 {
			t.Fatalf("rejected names created custom records: batches=%v", got)
		}
	}
}

func TestOfficialEngineCustomFolderCreationFailsClosedOnStaleNameReservation(t *testing.T) {
	target := testOfficialEngineTarget()
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	writer := newFakeOfficialWriter(target)
	first := FolderSelection{SourceKey: "source-a", Name: "Projects"}
	second := FolderSelection{SourceKey: "source-b", Name: "projects"}
	engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		return cloneOfficialEngineTestSnapshot(current), nil
	})
	firstID, _ := folderIDFor(target.RepoDID, first)
	_, revision, claim, err := engine.initialFolderCreates(first, firstID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.CreateBatch(t.Context(), []officialspaces.Create{revision, claim}); err != nil {
		t.Fatal(err)
	}
	// The losing importer saw the same name as absent before the winner's
	// batch committed. Its stale read cannot authorize a second root.
	writer.inspectMisses = map[string]int{claim.Collection + "\x00" + claim.RKey: 1}
	if _, _, err := engine.ensureFolders(t.Context(), []FolderSelection{second}, engine.Snapshot); err == nil {
		t.Fatal("stale importer accepted a competing name reservation")
	}
	secondID, _ := folderIDFor(target.RepoDID, second)
	_, losingRevision, _, err := engine.initialFolderCreates(second, secondID)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := writer.records[losingRevision.Collection+"\x00"+losingRevision.RKey]; exists {
		t.Fatal("losing atomic batch left an orphaned folder revision")
	}
	if writer.uploadCalls != 0 {
		t.Fatal("conflicting folder caused a message upload")
	}
}

func TestOfficialEngineCustomFolderCreationRequiresVerifiedResult(t *testing.T) {
	target := testOfficialEngineTarget()
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	writer := newFakeOfficialWriter(target)
	engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		return cloneOfficialEngineTestSnapshot(current), nil
	})
	if _, _, err := engine.ensureFolders(t.Context(), []FolderSelection{{SourceKey: "source-a", Name: "Projects"}}, engine.Snapshot); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("unverified folder was accepted: %v", err)
	}
	if writer.uploadCalls != 0 {
		t.Fatal("unverified folder caused a message upload")
	}
}

func TestOfficialEngineRejectsNewVersionAfterTombstoneBeforeBlobOrMessageWrite(t *testing.T) {
	target := testOfficialEngineTarget()
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	oldRaw := []byte("Message-ID: <draft@test>\r\nSubject: old\r\n\r\nold")
	newRaw := []byte("Message-ID: <draft@test>\r\nSubject: new\r\n\r\nnew")
	sourceKey := "jmap-message-1"
	oldFingerprint := sourceFingerprint(target.RepoDID, sourceKey, oldRaw)
	newFingerprint := sourceFingerprint(target.RepoDID, sourceKey, newRaw)
	logicalID := mailbox.LogicalMessageID(target.RepoDID, sourceKey, newFingerprint)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("6", 64))
	current.Messages = []MessageVersion{{RKey: oldFingerprint, LogicalMessageID: logicalID, Raw: oldRaw}}
	current.States = []MessageState{{
		LogicalMessageID: logicalID, SnapshotID: current.SnapshotID, Version: oldFingerprint,
		MailboxIDs: []string{inboxID}, Tombstone: true,
		Heads: []string{"state-" + strings.Repeat("7", 64)}, Height: 2, RevisionCount: 2,
	}}
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return current, nil })
	if err != nil {
		t.Fatal(err)
	}
	_, err = engine.Store(t.Context(), StoreInput{
		RecipientDID: target.RepoDID, Raw: newRaw,
		Placement: Placement{SourceKey: sourceKey, Folders: []FolderSelection{{
			SourceKey: "role:inbox", Name: "Inbox", Role: "inbox",
		}}},
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("Store error = %v", err)
	}
	if writer.uploadCalls != 0 {
		t.Fatalf("rejected source version uploaded %d blobs", writer.uploadCalls)
	}
	if got := writer.batchSizes(); len(got) != 0 {
		t.Fatalf("rejected source version wrote unexpected batches %v", got)
	}
}

func TestOfficialEngineRejectsUnpinnedOrMismatchedTarget(t *testing.T) {
	target := testOfficialEngineTarget()
	writer := newFakeOfficialWriter(target)
	wrong := target
	wrong.AuthorityCertificateGeneration = "legacy-v2"
	if _, err := newOfficialEngine(writer, wrong, nil); err == nil {
		t.Fatal("legacy generation was accepted")
	}
	wrong = target
	wrong.SpaceURI += "-other"
	if _, err := newOfficialEngine(writer, wrong, nil); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("mismatched target error=%v", err)
	}
}

type fakeOfficialWriter struct {
	target         officialspaces.Target
	records        map[string]officialspaces.UnverifiedRecord
	batches        [][]officialspaces.Create
	afterCommitErr error
	upload         mailbox.BlobRef
	uploadCalls    int
	inspectCalls   int
	inspectMisses  map[string]int
	historyReads   int
	imapGranted    bool
	imapGrantCalls int
}

func newFakeOfficialWriter(target Target) *fakeOfficialWriter {
	return &fakeOfficialWriter{
		target:  officialspaces.Target{Origin: target.Origin, SpaceURI: target.SpaceURI, RepoDID: target.RepoDID, Epoch: target.Epoch},
		records: make(map[string]officialspaces.UnverifiedRecord),
	}
}

func (*fakeOfficialWriter) TransportID() string {
	return "official-spaces-transport@" + officialspaces.PinnedEpoch
}

func (writer *fakeOfficialWriter) Target() officialspaces.Target { return writer.target }

func (writer *fakeOfficialWriter) IMAPCollectionsGranted(context.Context) (bool, error) {
	writer.imapGrantCalls++
	return writer.imapGranted, nil
}

func (writer *fakeOfficialWriter) UploadMessageBlob(context.Context, []byte) (mailbox.BlobRef, error) {
	writer.uploadCalls++
	return writer.upload, nil
}

func (writer *fakeOfficialWriter) CreateBatch(_ context.Context, creates []officialspaces.Create) ([]officialspaces.CreateResult, error) {
	batch := make([]officialspaces.Create, len(creates))
	copy(batch, creates)
	writer.batches = append(writer.batches, batch)
	for _, create := range creates {
		if _, exists := writer.records[create.Collection+"\x00"+create.RKey]; exists {
			return nil, repository.ErrExists
		}
	}
	results := make([]officialspaces.CreateResult, len(creates))
	for index, create := range creates {
		key := create.Collection + "\x00" + create.RKey
		writer.records[key] = officialspaces.UnverifiedRecord{
			Collection: create.Collection, RKey: create.RKey, Value: append(json.RawMessage(nil), create.Value...),
		}
		results[index] = officialspaces.CreateResult{URI: "at://synthetic/" + create.Collection + "/" + create.RKey}
	}
	if writer.afterCommitErr != nil {
		err := writer.afterCommitErr
		writer.afterCommitErr = nil
		return nil, err
	}
	return results, nil
}

func (writer *fakeOfficialWriter) InspectRecord(_ context.Context, collection, rkey string) (officialspaces.UnverifiedRecord, error) {
	writer.inspectCalls++
	if writer.inspectMisses[collection+"\x00"+rkey] > 0 {
		writer.inspectMisses[collection+"\x00"+rkey]--
		return officialspaces.UnverifiedRecord{}, repository.ErrNotFound
	}
	record, exists := writer.records[collection+"\x00"+rkey]
	if !exists {
		return officialspaces.UnverifiedRecord{}, repository.ErrNotFound
	}
	return record, nil
}

func (writer *fakeOfficialWriter) ReadSourceAuthenticatedRecords(context.Context) (officialspaces.Target, []officialspaces.SourceAuthenticatedRecord, error) {
	writer.historyReads++
	records := make([]officialspaces.SourceAuthenticatedRecord, 0, len(writer.records))
	for _, record := range writer.records {
		records = append(records, officialspaces.SourceAuthenticatedRecord{
			Collection: record.Collection, RKey: record.RKey,
			Value: append(json.RawMessage(nil), record.Value...),
		})
	}
	return writer.target, records, nil
}

func (writer *fakeOfficialWriter) batchSizes() []int {
	result := make([]int, len(writer.batches))
	for index, batch := range writer.batches {
		result[index] = len(batch)
	}
	return result
}

func testOfficialEngineTarget() Target {
	return Target{
		ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch,
		Origin:     "https://spaces.example", SpaceURI: "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.mailbox/primary",
		RepoDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Epoch: officialspaces.PinnedEpoch,
		AuthorityCertificateSHA256: strings.Repeat("d", 64), AuthorityCertificateGeneration: AuthorityGeneration,
	}
}

func testEngineSnapshot(target Target, snapshotID string) Snapshot {
	snapshot := Snapshot{
		Version: ProtocolVersion, Target: target, Revision: "3jzfcijpj2z2a",
		SnapshotID: snapshotID, ManifestSHA256: "sha256-" + strings.Repeat("e", 64),
	}
	for _, standard := range standardFolders {
		folderID, _ := mailboxstate.StandardFolderID(target.RepoDID, standard.Role)
		snapshot.Folders = append(snapshot.Folders, FolderState{FolderID: folderID, Name: standard.Name, Role: standard.Role})
	}
	return snapshot
}

func cloneOfficialEngineTestSnapshot(snapshot Snapshot) Snapshot {
	cloned := snapshot
	cloned.Folders = append([]FolderState(nil), snapshot.Folders...)
	cloned.Messages = append([]MessageVersion(nil), snapshot.Messages...)
	for index := range cloned.Messages {
		cloned.Messages[index].Raw = append([]byte(nil), snapshot.Messages[index].Raw...)
	}
	cloned.States = append([]MessageState(nil), snapshot.States...)
	for index := range cloned.States {
		cloned.States[index].MailboxIDs = append([]string(nil), snapshot.States[index].MailboxIDs...)
		cloned.States[index].Keywords = append([]string(nil), snapshot.States[index].Keywords...)
		cloned.States[index].Heads = append([]string(nil), snapshot.States[index].Heads...)
	}
	return cloned
}

func seedFakeStateRevision(
	t *testing.T,
	writer *fakeOfficialWriter,
	target Target,
	record mailboxstate.RevisionRecord,
	requestDigest string,
) string {
	t.Helper()
	revision := mailboxstate.StateRevision{Record: record}
	var err error
	revision.RKey, err = mailboxstate.StateRevisionRKey(target.RepoDID, record)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := mailboxstate.NewOperationClaim(target.RepoDID, revision, requestDigest)
	if err != nil {
		t.Fatal(err)
	}
	revisionValue, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	claimValue, err := json.Marshal(claim.Record)
	if err != nil {
		t.Fatal(err)
	}
	writer.records[mailbox.MessageStateRevisionCollection+"\x00"+revision.RKey] = officialspaces.UnverifiedRecord{
		Collection: mailbox.MessageStateRevisionCollection, RKey: revision.RKey, Value: revisionValue,
	}
	writer.records[mailbox.MessageStateOperationCollection+"\x00"+claim.RKey] = officialspaces.UnverifiedRecord{
		Collection: mailbox.MessageStateOperationCollection, RKey: claim.RKey, Value: claimValue,
	}
	return revision.RKey
}

var _ officialWriter = (*fakeOfficialWriter)(nil)

func TestOfficialSnapshotRetriesOnlyVerifiedSourceChanges(t *testing.T) {
	target := testOfficialEngineTarget()
	for _, test := range []struct {
		name      string
		failure   error
		wantReads int
	}{
		{"source changed", officialspaces.ErrSourceChanged, 2},
		{"read timeout", officialspaces.ErrReadUnavailable, 2},
		{"unknown read", officialspaces.ErrReadFailed, 1},
		{"unknown read with provider failure", errors.Join(officialspaces.ErrReadFailed, &officialspaces.ProviderError{Status: 503}), 1},
		{"upstream 502", &officialspaces.ProviderError{Status: 502}, 2},
		{"upstream 503", &officialspaces.ProviderError{Status: 503}, 2},
		{"upstream 504", &officialspaces.ProviderError{Status: 504}, 2},
		{"upstream 429", &officialspaces.ProviderError{Status: 429}, 1},
		{"upstream 404", &officialspaces.ProviderError{Status: 404}, 1},
		{"upstream 401", &officialspaces.ProviderError{Status: 401}, 1},
		{"upstream 500", &officialspaces.ProviderError{Status: 500}, 1},
		{"changed but revoked", errors.Join(officialspaces.ErrSourceChanged, repository.ErrRevoked), 1},
		{"changed but corrupt", errors.Join(officialspaces.ErrSourceChanged, mailbox.ErrIntegrity), 1},
		{"upstream but corrupt", errors.Join(&officialspaces.ProviderError{Status: 503}, mailbox.ErrIntegrity), 1},
		{"upstream but unverified", errors.Join(&officialspaces.ProviderError{Status: 503}, officialspaces.ErrSnapshotVerification), 1},
		{"verification", officialspaces.ErrSnapshotVerification, 1},
		{"revoked", repository.ErrRevoked, 1},
		{"unauthorized", repository.ErrUnauthorized, 1},
		{"reauthorize", officialspaces.ErrReauthorizationRequired, 1},
		{"target", repository.ErrTarget, 1},
		{"integrity", mailbox.ErrIntegrity, 1},
		{"unknown", errors.New("private-error-body-token"), 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			rejected := []byte("unverified message bytes")
			engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) {
				reads++
				if reads == 1 {
					return Snapshot{Messages: []MessageVersion{{Raw: rejected}}}, test.failure
				}
				return testEngineSnapshot(target, "sha256-"+strings.Repeat("9", 64)), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := engine.Snapshot(t.Context())
			defer clearSnapshot(&snapshot)
			if reads != test.wantReads || (err == nil) != (test.wantReads == 2) {
				t.Fatalf("reads=%d error=%v", reads, err)
			}
			if !bytes.Equal(rejected, make([]byte, len(rejected))) {
				t.Fatal("failed snapshot bytes were retained")
			}
			if len(engine.client.(*fakeOfficialWriter).batches) != 0 {
				t.Fatal("snapshot retry wrote records")
			}
		})
	}
}

func TestOfficialSnapshotRetryIsBoundedAndCancelable(t *testing.T) {
	target := testOfficialEngineTarget()
	for _, canceled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reads := 0
		engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) {
			reads++
			if canceled {
				cancel()
			}
			return Snapshot{}, officialspaces.ErrSourceChanged
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = engine.Snapshot(ctx)
		wantReads := 3
		if canceled {
			wantReads = 1
		}
		if reads != wantReads || (!canceled && !errors.Is(err, officialspaces.ErrSourceChanged)) || (canceled && !errors.Is(err, context.Canceled)) {
			t.Fatalf("canceled=%t reads=%d error=%v", canceled, reads, err)
		}
	}
}

func TestOfficialEngineStoreUsesMessageScopedVerification(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("From: proof@example.test\r\n\r\nsynthetic message")
	fingerprint := sourceFingerprint(target.RepoDID, "", raw)
	inboxID, _ := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
	before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	after := testEngineSnapshot(target, "sha256-"+strings.Repeat("2", 64))
	after.Messages = []MessageVersion{{RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: fingerprint, Raw: raw}}
	after.States = []MessageState{{LogicalMessageID: fingerprint, Version: fingerprint, MailboxIDs: []string{inboxID}}}
	writer := newFakeOfficialWriter(target)
	writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreisynthetic"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
	reads := 0
	storeReads := 0
	engine, _ := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		reads++
		if writer.uploadCalls == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		return cloneOfficialEngineTestSnapshot(after), nil
	})
	engine.readStoreSnapshot = func(ctx context.Context, requested string) (Snapshot, error) {
		storeReads++
		if requested != fingerprint {
			t.Fatalf("wrong requested message fingerprint %q", requested)
		}
		if writer.uploadCalls == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		return cloneOfficialEngineTestSnapshot(after), nil
	}
	standards := make([]FolderSelection, 0, len(standardFolders))
	for _, folder := range standardFolders {
		standards = append(standards, FolderSelection{SourceKey: "role:" + folder.Role, Name: folder.Name, Role: folder.Role})
	}
	if err := engine.ensureInitialFolderRecords(t.Context(), standards, false); err != nil {
		t.Fatal(err)
	}
	writer.inspectCalls, writer.batches = 0, nil
	input := StoreInput{RecipientDID: target.RepoDID, Raw: raw, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}}
	if receipt, err := engine.Store(t.Context(), input); err != nil || !receipt.Verified {
		t.Fatalf("store receipt=%v err=%v", receipt, err)
	}
	if reads != 0 || storeReads != 2 || writer.inspectCalls != 0 || len(writer.batches) != 1 {
		t.Fatalf("store downloaded unrelated mailbox content: full reads=%d selected reads=%d", reads, storeReads)
	}
}

func TestOfficialEngineStoreWithoutReaderFailsBeforeWriting(t *testing.T) {
	target := testOfficialEngineTarget()
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	input := StoreInput{RecipientDID: target.RepoDID, Raw: []byte("From: proof@example.test\r\n\r\nsynthetic"), Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}}
	receipt, err := engine.Store(t.Context(), input)
	if err == nil || receipt.Verified || writer.uploadCalls != 0 || len(writer.batches) != 0 {
		t.Fatalf("unconfigured store receipt=%v error=%v writes=%d", receipt, err, writer.uploadCalls)
	}
}

func TestOfficialEngineNativeCreateUsesPDSFoldersAndNeverReselectsContent(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("From: proof@example.test\r\nSubject: native draft\r\n\r\nbody")
	source := "native:synthetic-draft"
	fp := sourceFingerprint(target.RepoDID, source, raw)
	logical := logicalMessageID(target.RepoDID, source, fp)
	folderID := "folder-" + strings.Repeat("c", 64)
	before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	before.Folders = append(before.Folders, FolderState{FolderID: folderID, Name: "Renamed projects"})
	after := cloneOfficialEngineTestSnapshot(before)
	after.SnapshotID = "sha256-" + strings.Repeat("2", 64)
	after.Messages = []MessageVersion{{RKey: fp, Fingerprint: fp, LogicalMessageID: logical, Raw: raw}}
	after.States = []MessageState{{LogicalMessageID: logical, Version: fp, MailboxIDs: []string{folderID}, Keywords: []string{"$draft"}}}
	writer := newFakeOfficialWriter(target)
	writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreisynthetic"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		if writer.uploadCalls == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		return cloneOfficialEngineTestSnapshot(after), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var placement Placement
	if err := json.Unmarshal([]byte(`{"sourceKey":"native:synthetic-draft","mailboxIds":["`+folderID+`"],"keywords":["$draft"]}`), &placement); err != nil {
		t.Fatal(err)
	}
	input := StoreInput{RecipientDID: target.RepoDID, Raw: raw, Placement: placement}
	receipt, err := engine.Store(t.Context(), input)
	if err != nil || !receipt.Verified {
		t.Fatalf("native create: receipt=%+v err=%v", receipt, err)
	}
	if len(writer.batches) != 1 || len(writer.batches[0]) != 3 {
		t.Fatalf("unexpected writes: %v", writer.batchSizes())
	}
	revision, err := mailboxstate.DecodeRevisionRecord(writer.batches[0][1].Value)
	if err != nil || !slices.Equal(revision.MailboxIDs, []string{folderID}) {
		t.Fatalf("placement=%v err=%v", revision.MailboxIDs, err)
	}
	after.States[0].Heads = []string{writer.batches[0][1].RKey}
	retry, err := engine.Store(t.Context(), input)
	if err != nil || retry != receipt || writer.uploadCalls != 1 || len(writer.batches) != 1 {
		t.Fatalf("retry=%+v err=%v uploads=%d batches=%v", retry, err, writer.uploadCalls, writer.batchSizes())
	}
	changed := input
	changed.Raw = []byte("Subject: different bytes\r\n\r\nchanged")
	if _, err := engine.Store(t.Context(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("reused create identity: %v", err)
	}
	// Another writer selected a newer version. Replaying the first create must
	// not turn that old version back into the current message.
	after.States[0].Version = "sha256-" + strings.Repeat("d", 64)
	if _, err := engine.Store(t.Context(), input); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale create retry: %v", err)
	}
	if writer.uploadCalls != 1 || len(writer.batches) != 1 {
		t.Fatal("conflicting create changed PDS content")
	}
}

func TestOfficialEngineNativeCreateRejectsMissingAndDeletedFolders(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		t.Run(fmt.Sprint(deleted), func(t *testing.T) {
			target := testOfficialEngineTarget()
			snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
			folderID := "folder-" + strings.Repeat("a", 64)
			if deleted {
				snapshot.Folders = append(snapshot.Folders, FolderState{FolderID: folderID, Name: "Deleted", Tombstone: true})
			}
			writer := newFakeOfficialWriter(target)
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(snapshot), nil })
			if err != nil {
				t.Fatal(err)
			}
			var placement Placement
			if err := json.Unmarshal([]byte(`{"sourceKey":"native:test","mailboxIds":["`+folderID+`"]}`), &placement); err != nil {
				t.Fatal(err)
			}
			_, err = engine.Store(t.Context(), StoreInput{RecipientDID: target.RepoDID, Raw: []byte("Subject: synthetic\r\n\r\nbody"), Placement: placement})
			if err == nil || len(writer.batches) != 0 || writer.uploadCalls != 0 {
				t.Fatalf("err=%v uploads=%d batches=%v", err, writer.uploadCalls, writer.batchSizes())
			}
		})
	}
}

func TestOfficialEngineStoresInitialDeletedFlagAtomically(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("From: proof@example.test\r\n\r\nsynthetic")
	source := "imap-append:deleted"
	fp := sourceFingerprint(target.RepoDID, source, raw)
	logical := logicalMessageID(target.RepoDID, source, fp)
	folderID := standardFolderID(target.RepoDID, "inbox")
	before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	after := cloneOfficialEngineTestSnapshot(before)
	after.SnapshotID = "sha256-" + strings.Repeat("2", 64)
	after.Messages = []MessageVersion{{RKey: fp, Fingerprint: fp, LogicalMessageID: logical, Raw: raw}}
	after.States = []MessageState{{LogicalMessageID: logical, Version: fp, MailboxIDs: []string{folderID}, Keywords: []string{"$seen"}, DeletePending: true}}
	writer := newFakeOfficialWriter(target)
	writer.imapGranted = true
	writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreisynthetic"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		if writer.uploadCalls == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		return cloneOfficialEngineTestSnapshot(after), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	input := StoreInput{RecipientDID: target.RepoDID, Raw: raw, DeletePending: true, Placement: Placement{SourceKey: source, MailboxIDs: []string{folderID}, Keywords: []string{"$seen"}}}
	receipt, err := engine.Store(t.Context(), input)
	if err != nil || !receipt.Verified {
		t.Fatalf("receipt=%+v err=%v", receipt, err)
	}
	if len(writer.batches) != 1 || len(writer.batches[0]) != 3 {
		t.Fatalf("batches=%v", writer.batchSizes())
	}
	revision, err := mailboxstate.DecodeRevisionRecord(writer.batches[0][1].Value)
	if err != nil || revision.DeletePending == nil || !*revision.DeletePending {
		t.Fatalf("revision=%+v err=%v", revision, err)
	}
	claim, err := mailboxstate.DecodeOperationClaimRecord(writer.batches[0][2].Value)
	if err != nil || claim.RequestDigest != StoreRequestDigest(input) {
		t.Fatalf("claim=%+v err=%v", claim, err)
	}
	after.States[0].Heads = []string{writer.batches[0][1].RKey}
	changed := input
	changed.DeletePending = false
	if _, err := engine.Store(t.Context(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed flag replay=%v", err)
	}
	if len(writer.batches) != 1 {
		t.Fatal("changed retry wrote another batch")
	}
}
