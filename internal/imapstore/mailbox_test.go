package imapstore

import (
	"errors"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
)

func TestMailboxViewKeepsExpungedUIDsAndFindsNewMembership(t *testing.T) {
	logical := "sha256-" + strings.Repeat("a", 64)
	version := "sha256-" + strings.Repeat("b", 64)
	oldEpoch := "state-" + strings.Repeat("c", 64)
	newEpoch := "state-" + strings.Repeat("d", 64)
	folderRecord, _ := imapuid.NewFolderRecord(actor, folder, 1)
	oldBinding := imapuid.MessageBinding{FolderID: folder, LogicalMessageID: logical, Version: version, MembershipEpoch: oldEpoch}
	oldRecord, _ := imapuid.NewMessageRecord(actor, 2, oldBinding, 1)
	records := []imapuid.Record{folderRecord, oldRecord}
	folders := []mailboxstate.ReducedFolderState{{FolderID: folder, Name: "Inbox"}}
	states := []mailboxstate.ReducedState{{LogicalMessageID: logical, Version: version,
		MailboxIDs: []string{folder}, MembershipEpochs: map[string]string{folder: newEpoch},
		DeletePending: true, DeletedAt: "2026-08-20T01:02:03Z"}}

	view, missing, err := buildMailboxView(actor, folder, "snapshot", folders, states, records)
	if err != nil || len(missing) != 1 || len(view.Messages) != 0 || view.UIDNext != 2 {
		t.Fatalf("new membership reused an expunged UID: view=%+v missing=%+v err=%v", view, missing, err)
	}
	newRecord, err := imapuid.NewMessageRecord(actor, 3, missing[0], 2)
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, newRecord)
	view, missing, err = buildMailboxView(actor, folder, "fresh-snapshot", folders, states, records)
	if err != nil || len(missing) != 0 || len(view.Messages) != 1 || view.Messages[0].UID != 2 ||
		view.UIDValidity != 1 || view.UIDNext != 3 || view.SnapshotID != "fresh-snapshot" ||
		// Older clients reject unknown fields, so the view leaves the time out.
		view.Messages[0].State.DeletedAt != "" {
		t.Fatalf("recovered view=%+v missing=%+v err=%v", view, missing, err)
	}
	states[0].Tombstone = true
	view, missing, err = buildMailboxView(actor, folder, "expunged", folders, states, records)
	if err != nil || len(missing) != 0 || len(view.Messages) != 0 || view.UIDNext != 3 {
		t.Fatalf("expunge changed UID history: view=%+v missing=%+v err=%v", view, missing, err)
	}
}

func TestMailboxViewRejectsDeletedFolderAndChangedVersion(t *testing.T) {
	folderRecord, _ := imapuid.NewFolderRecord(actor, folder, 1)
	binding := imapuid.MessageBinding{FolderID: folder, LogicalMessageID: "sha256-" + strings.Repeat("a", 64),
		Version: "sha256-" + strings.Repeat("b", 64), MembershipEpoch: "state-" + strings.Repeat("c", 64)}
	messageRecord, _ := imapuid.NewMessageRecord(actor, 2, binding, 1)
	folders := []mailboxstate.ReducedFolderState{{FolderID: folder, Tombstone: true}}
	states := []mailboxstate.ReducedState{{LogicalMessageID: binding.LogicalMessageID, Version: binding.Version,
		MailboxIDs: []string{folder}, MembershipEpochs: map[string]string{folder: binding.MembershipEpoch}}}
	if _, _, err := buildMailboxView(actor, folder, "snapshot", folders, states, []imapuid.Record{folderRecord, messageRecord}); !errors.Is(err, ErrMailboxNotFound) {
		t.Fatalf("deleted mailbox accepted: %v", err)
	}
	folders[0].Tombstone = false
	states[0].Version = "sha256-" + strings.Repeat("d", 64)
	if _, _, err := buildMailboxView(actor, folder, "snapshot", folders, states, []imapuid.Record{folderRecord, messageRecord}); !errors.Is(err, imapuid.ErrOperationReplay) {
		t.Fatalf("changed message reused old UID: %v", err)
	}
}
