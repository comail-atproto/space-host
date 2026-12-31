package mailboxstate

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailbox"
)

// mailHistory adds folder and message changes to a valid mailbox. Any order of
// the records gives the same mailbox.
type mailHistory struct {
	*testing.T
	officialSpacesInventory
}

func (h *mailHistory) folder(id, operation, name string, tombstone bool, parents ...FolderStateRevision) FolderStateRevision {
	h.Helper()
	revision := FolderStateRevision{Record: FolderRevisionRecord{Type: FolderRevisionCollection, FolderID: id, OperationID: operation,
		Parents: []string{}, Revision: 1, Name: name, Tombstone: tombstone, CreatedAt: time.Unix(3, 0).UTC().Format(time.RFC3339Nano)}}
	for _, parent := range parents {
		revision.Record.Parents = append(revision.Record.Parents, parent.RKey)
		revision.Record.Revision = max(revision.Record.Revision, parent.Record.Revision+1)
	}
	var err error
	if revision.RKey, err = FolderRevisionRKey(h.target.RepoDID, revision.Record); err != nil {
		h.Fatal(err)
	}
	claim, err := NewFolderOperationClaim(h.target.RepoDID, revision)
	if err != nil {
		h.Fatal(err)
	}
	h.records = append(h.records, sourceRecord(h.T, FolderRevisionCollection, revision.RKey, revision.Record), sourceRecord(h.T, FolderOperationCollection, claim.RKey, claim.Record))
	return revision
}

// message adds a change of the one message of validOfficialInventory.
func (h *mailHistory) message(operation string, parent StateRevision, change func(*RevisionRecord)) StateRevision {
	h.Helper()
	revision := StateRevision{Record: RevisionRecord{Type: MessageStateRevisionCollection, LogicalMessageID: parent.Record.LogicalMessageID, OperationID: operation,
		Parents: []string{parent.RKey}, Revision: parent.Record.Revision + 1, CreatedAt: time.Unix(3, 0).UTC().Format(time.RFC3339Nano)}}
	change(&revision.Record)
	var err error
	if revision.RKey, err = StateRevisionRKey(h.target.RepoDID, revision.Record); err != nil {
		h.Fatal(err)
	}
	claim, err := NewOperationClaim(h.target.RepoDID, revision, testRequestDigest())
	if err != nil {
		h.Fatal(err)
	}
	h.records = append(h.records, sourceRecord(h.T, MessageStateRevisionCollection, revision.RKey, revision.Record), sourceRecord(h.T, MessageStateOperationCollection, claim.RKey, claim.Record))
	return revision
}

func (h *mailHistory) firstMessage() StateRevision {
	h.Helper()
	for _, source := range h.records {
		if source.Collection == MessageStateRevisionCollection {
			record, err := decodeOfficialMessageRevision(source.Value)
			if err != nil {
				h.Fatal(err)
			}
			return StateRevision{RKey: source.RKey, Record: record}
		}
	}
	h.Fatal("no message")
	return StateRevision{}
}

func (h *mailHistory) reduce() *ReducedSourceState {
	h.Helper()
	state, err := reduceOfficialSpacesInventory(context.Background(), h.officialSpacesInventory)
	if err != nil {
		h.Fatal(err)
	}
	reversed := h.clone()
	slices.Reverse(reversed.records)
	again, err := reduceOfficialSpacesInventory(context.Background(), reversed)
	if err != nil || again.seal != state.seal {
		h.Fatalf("record order changes the mailbox: %v", err)
	}
	return state
}

func liveNames(state *ReducedSourceState) map[string]string {
	names := map[string]string{}
	for _, folder := range state.Folders() {
		if !folder.Tombstone {
			names[folder.FolderID] = folder.Name
		}
	}
	return names
}

// Two brokers, or a save that the PDS finishes late, can rename two folders to
// one name.
func TestTwoFoldersWithOneNameStayApart(t *testing.T) {
	h := &mailHistory{t, validOfficialInventory(t)}
	first := "folder-" + strings.Repeat("1", 64)
	second, third := "folder-"+strings.Repeat("2", 64), "folder-"+strings.Repeat("3", 64)
	a, b := h.folder(first, "create-a", "Receipts", false), h.folder(second, "create-b", "Invoices", false)
	h.folder(third, "create-c", "Money (2)", false)
	renamed := h.folder(first, "rename-a", "Money", false, a)
	h.folder(second, "rename-b", "money", false, b)
	names := liveNames(h.reduce())
	if names[first] != "Money" || names[second] != "money (3)" || names[third] != "Money (2)" {
		t.Fatalf("names: %q %q %q", names[first], names[second], names[third])
	}
	// The number goes away with the reason for it.
	h.folder(first, "rename-again", "Receipts", false, renamed)
	if names := liveNames(h.reduce()); names[second] != "money" {
		t.Fatalf("name without a second folder: %q", names[second])
	}
}

func TestMailInADeletedFolderShowsInTheInbox(t *testing.T) {
	h := &mailHistory{t, validOfficialInventory(t)}
	inbox := mustStandardFolderID(t, h.target.RepoDID, "inbox")
	trip := "folder-" + strings.Repeat("1", 64)
	created := h.folder(trip, "create", "Trip", false)
	h.folder(trip, "delete", "", true, created)
	moved := h.message("move", h.firstMessage(), func(record *RevisionRecord) { record.MailboxIDs = []string{trip} })
	state := h.reduce()
	if states := state.MessageStates(); len(states) != 1 || !slices.Equal(states[0].MailboxIDs, []string{inbox}) || states[0].MembershipEpochs[inbox] != moved.RKey || len(states[0].MembershipEpochs) != 1 {
		t.Fatalf("message states: %+v", states)
	}
	if state.leftOut != 0 {
		t.Fatalf("left out %d readable records", state.leftOut)
	}
	// The next change of the message can move it as usual.
	archive := mustStandardFolderID(t, h.target.RepoDID, "archive")
	h.message("move-again", moved, func(record *RevisionRecord) { record.MailboxIDs = []string{archive} })
	if states := h.reduce().MessageStates(); !slices.Equal(states[0].MailboxIDs, []string{archive}) {
		t.Fatalf("mailboxes after the next move: %v", states[0].MailboxIDs)
	}
}

// Each case adds one change that this version cannot read to a mailbox with a
// message and a folder. Both show as they were before that change.
func TestMailboxShowsTheRestWithoutAnUnreadableChange(t *testing.T) {
	h := &mailHistory{t, validOfficialInventory(t)}
	trip := "folder-" + strings.Repeat("1", 64)
	created := h.folder(trip, "create", "Trip", false)
	read := h.message("read", h.firstMessage(), func(record *RevisionRecord) {
		record.Keywords = []KeywordAssignment{{Name: "$seen", Present: true}}
	})
	want := h.reduce()
	for name, change := range map[string]func(*mailHistory) string{
		"message change": func(h *mailHistory) string {
			return h.message("newer", read, func(record *RevisionRecord) { record.MailboxIDs = []string{trip} }).RKey
		},
		"folder change": func(h *mailHistory) string { return h.folder(trip, "newer", "Holiday", false, created).RKey },
	} {
		t.Run(name, func(t *testing.T) {
			h := &mailHistory{t, h.clone()}
			key := change(h)
			for index, source := range h.records {
				if source.RKey != key {
					continue
				}
				encoded, _, err := officialRecordJSON(source.Value)
				if err != nil {
					t.Fatal(err)
				}
				h.records[index] = sourceRecord(t, source.Collection, key, map[string]any{"$type": source.Collection, "newer": string(encoded)})
			}
			state := h.reduce()
			if state.leftOut != 2 {
				t.Fatalf("left out=%d, want the change and its claim", state.leftOut)
			}
			got, before := state.MessageStates(), want.MessageStates()
			if len(got) != 1 || got[0].StateDigest != before[0].StateDigest || liveNames(state)[trip] != "Trip" {
				t.Fatalf("messages=%+v folders=%v", got, liveNames(state))
			}
		})
	}
	t.Run("whole message", func(t *testing.T) {
		h := &mailHistory{t, h.clone()}
		other := sourceMessageRecord(t, h.target.RepoDID, "", "other")
		h.records = append(h.records, sourceRecord(t, mailbox.MessageCollection, other.DeliveryFingerprint, map[string]any{"$type": mailbox.MessageCollection, "newer": true}))
		state := h.reduce()
		if state.leftOut != 1 || len(state.Messages()) != 1 || len(state.MessageStates()) != 1 {
			t.Fatalf("messages=%d states=%d left out=%d", len(state.Messages()), len(state.MessageStates()), state.leftOut)
		}
	})
}

// UIDs are given out in order. After a gap none are trusted, and the numbers in
// use are not given out again.
func TestIMAPIdentitiesStopAtTheFirstUnreadableOne(t *testing.T) {
	var records []imapuid.Record
	for sequence := range uint64(4) {
		record, err := imapuid.NewFolderRecord(testRepoDID, "folder-"+strings.Repeat(string(rune('1'+sequence)), 64), sequence+1)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	if kept := imapIdentityPrefix(testRepoDID, records); len(kept) != 4 {
		t.Fatalf("complete list: %d", len(kept))
	}
	if kept := imapIdentityPrefix(testRepoDID, append(slices.Clone(records[:1]), records[2:]...)); len(kept) != 1 {
		t.Fatalf("list with a gap: %d", len(kept))
	}
}
