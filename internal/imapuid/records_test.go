package imapuid

import (
	"errors"
	"math"
	"strings"
	"testing"
)

const (
	testActor   = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"
	testFolder  = "folder-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testFolderB = "folder-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	testMessage = "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testVersion = "sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testEpoch   = "state-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

var testEpochNext = "state-" + strings.Repeat("d", 64)

func TestReduceInventoryKeepsMembershipUIDAndAssignsNewUIDAfterReadd(t *testing.T) {
	folder, err := NewFolderRecord(testActor, testFolder, 1)
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewMessageRecord(testActor, 2, MessageBinding{
		FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpoch,
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	readded, err := NewMessageRecord(testActor, 3, MessageBinding{
		FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpochNext,
	}, 2)
	if err != nil {
		t.Fatal(err)
	}

	inventory, err := ReduceInventory(testActor, []Record{readded, folder, first})
	if err != nil {
		t.Fatal(err)
	}
	identity, ok := inventory.Folder(testFolder)
	nextUID, err := inventory.UIDNext(testFolder)
	if err != nil || !ok || identity.UIDValidity != 1 || nextUID != 3 {
		t.Fatalf("folder identity = %+v, next UID = %d, error=%v", identity, nextUID, err)
	}
	oldUID, ok := inventory.Message(testFolder, testMessage, testEpoch)
	if !ok || oldUID.UID != 1 {
		t.Fatalf("old membership UID = %+v, found=%t", oldUID, ok)
	}
	newUID, ok := inventory.Message(testFolder, testMessage, testEpochNext)
	if !ok || newUID.UID != 2 {
		t.Fatalf("re-added membership UID = %+v, found=%t", newUID, ok)
	}
}

func TestReduceInventoryRejectsMissingOrDuplicateGlobalSlots(t *testing.T) {
	folder, err := NewFolderRecord(testActor, testFolder, 1)
	if err != nil {
		t.Fatal(err)
	}
	secondFolder, err := NewFolderRecord(testActor, testFolderB, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReduceInventory(testActor, []Record{folder, secondFolder}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("inventory with a missing global slot error = %v", err)
	}
	secondFolder.RKey = folder.RKey
	if _, err := ReduceInventory(testActor, []Record{folder, secondFolder}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("inventory with duplicate global slot error = %v", err)
	}
}

func TestReduceInventoryRejectsUIDGapsAndWrongMembershipReplay(t *testing.T) {
	folder, err := NewFolderRecord(testActor, testFolder, 1)
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewMessageRecord(testActor, 2, MessageBinding{
		FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpoch,
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	gap, err := NewMessageRecord(testActor, 3, MessageBinding{
		FolderID: testFolder, LogicalMessageID: "sha256-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		Version: testVersion, MembershipEpoch: testEpochNext,
	}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReduceInventory(testActor, []Record{folder, first, gap}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("inventory with a UID gap error = %v", err)
	}

	wrongBinding, err := NewMessageRecord(testActor, 3, MessageBinding{
		FolderID: testFolder, LogicalMessageID: testMessage, Version: "sha256-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		MembershipEpoch: testEpoch,
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReduceInventory(testActor, []Record{folder, first, wrongBinding}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("inventory that reuses an epoch for changed bytes error = %v", err)
	}
}

func TestRecordRejectsUIDAndUIDValidityExhaustion(t *testing.T) {
	if _, err := NewFolderRecord(testActor, testFolder, uint64(math.MaxUint32)+1); !errors.Is(err, ErrUIDExhausted) {
		t.Fatalf("UIDVALIDITY overflow error = %v", err)
	}
	if _, err := NewMessageRecord(testActor, 1, MessageBinding{
		FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpoch,
	}, 0); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("zero message UID error = %v", err)
	}
	inventory := Inventory{
		folders: map[string]FolderIdentity{testFolder: {FolderID: testFolder, UIDValidity: 1}},
		lastUID: map[string]uint32{testFolder: math.MaxUint32},
	}
	if _, err := inventory.UIDNext(testFolder); !errors.Is(err, ErrUIDExhausted) {
		t.Fatalf("UIDNEXT overflow error = %v", err)
	}
}
