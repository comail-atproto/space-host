package authorityv3

import (
	"testing"
	"time"
)

func TestDatedStoreRequestDigestKeepsTheIMAPInternalDate(t *testing.T) {
	input := StoreInput{RecipientDID: "did:plc:recipient", Placement: Placement{
		SourceKey: "native:compose-1", MailboxIDs: []string{"folder-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "folder-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, Keywords: []string{"$draft"}},
		Raw: []byte("From: synthetic@example.invalid\r\n\r\nbody"), DeliveredAt: time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)}
	want := "sha256-0d13c7e792acb637e7c414506d8669f324f4807cb74d5582faed3b9a3dd1ff00"
	if got := StoreRequestDigest(input); got != want {
		t.Fatalf("dated digest=%s want=%s", got, want)
	}
	input.DeliveredAt = input.DeliveredAt.In(time.FixedZone("same instant", 3600))
	if got := StoreRequestDigest(input); got != want {
		t.Fatal("timezone changed the same instant's request identity")
	}
	input.DeliveredAt = input.DeliveredAt.Add(time.Second)
	if got := StoreRequestDigest(input); got == want {
		t.Fatal("changed internal date reused a claim")
	}
	input.DeliveredAt = time.Time{}
	if got := StoreRequestDigest(input); got != "sha256-1eba972747cc834b07ac9b435e90441f0cb497c18919a065a70c7f9be0c57920" {
		t.Fatal("ordinary native creation changed its existing request identity")
	}
}

func TestStateMutationRequestDigestCommitsEveryField(t *testing.T) {
	base := StateMutation{
		SnapshotID: "sha256-snapshot", LogicalMessageID: "sha256-logical", OperationID: "operation",
		ExpectedHeads: []string{"state-one", "state-two"}, ExpectedHeadsDigest: "sha256-heads",
		ExpectedStateDigest: "sha256-state", ExpectedHeight: 2, ExpectedRevisionCount: 3,
		Version: "sha256-version", MailboxIDs: []string{"folder-one", "folder-two"},
		Keywords: []string{"$flagged", "$seen"}, DeletePending: true,
	}
	want := "sha256-2a8053f0802a436acc1a3acc47e25bed7f42772df0481dc705eb32811313d536"
	if got := StateMutationRequestDigest(base); got != want {
		t.Fatalf("digest=%q want=%q", got, want)
	}
	changes := []func(*StateMutation){
		func(value *StateMutation) { value.SnapshotID += "-changed" },
		func(value *StateMutation) { value.LogicalMessageID += "-changed" },
		func(value *StateMutation) { value.OperationID += "-changed" },
		func(value *StateMutation) { value.ExpectedHeads[0] += "-changed" },
		func(value *StateMutation) { value.ExpectedHeadsDigest += "-changed" },
		func(value *StateMutation) { value.ExpectedStateDigest += "-changed" },
		func(value *StateMutation) { value.ExpectedHeight++ },
		func(value *StateMutation) { value.ExpectedRevisionCount++ },
		func(value *StateMutation) { value.Version += "-changed" },
		func(value *StateMutation) { value.MailboxIDs[0] += "-changed" },
		func(value *StateMutation) { value.Keywords[0] += "-changed" },
		func(value *StateMutation) { value.DeletePending = false },
		func(value *StateMutation) { value.Tombstone = true },
	}
	for index, change := range changes {
		changed := base
		changed.ExpectedHeads = append([]string(nil), base.ExpectedHeads...)
		changed.MailboxIDs = append([]string(nil), base.MailboxIDs...)
		changed.Keywords = append([]string(nil), base.Keywords...)
		change(&changed)
		if got := StateMutationRequestDigest(changed); got == want {
			t.Fatalf("change %d did not affect digest", index)
		}
	}
}

func TestStoreRequestDigestCommitsBytesAndPlacement(t *testing.T) {
	base := StoreInput{
		RecipientDID: "did:plc:recipient",
		Placement: Placement{
			SourceKey: "source", Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}},
			Keywords: []string{"$seen"},
		},
		Raw: []byte("From: synthetic@example.invalid\r\n\r\nbody"),
	}
	want := "sha256-f2760a8d17b83993991998d83460934953a3fdac97ff9b432ab4b9d8eebb9667"
	if got := StoreRequestDigest(base); got != want {
		t.Fatalf("digest=%q want=%q", got, want)
	}
	changed := base
	changed.Raw = []byte("From: synthetic@example.invalid\r\n\r\nchanged")
	if StoreRequestDigest(changed) == want {
		t.Fatal("changed message bytes retained request digest")
	}
	changed = base
	changed.Placement.Keywords = []string{"$flagged"}
	if StoreRequestDigest(changed) == want {
		t.Fatal("changed placement retained request digest")
	}
}

func TestNativeCreateRequestDigestCommitsBytesMailboxIDsAndSourceKey(t *testing.T) {
	base := StoreInput{
		RecipientDID: "did:plc:recipient",
		Placement: Placement{
			SourceKey:  "native:compose-1",
			MailboxIDs: []string{"folder-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "folder-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			Keywords:   []string{"$draft"},
		},
		Raw: []byte("From: synthetic@example.invalid\r\n\r\nbody"),
	}
	want := "sha256-1eba972747cc834b07ac9b435e90441f0cb497c18919a065a70c7f9be0c57920"
	if got := StoreRequestDigest(base); got != want {
		t.Fatalf("digest=%q want=%q", got, want)
	}
	changes := []struct {
		name   string
		change func(*StoreInput)
	}{
		{name: "message bytes", change: func(value *StoreInput) { value.Raw = []byte("From: synthetic@example.invalid\r\n\r\nchanged") }},
		{name: "mailbox IDs", change: func(value *StoreInput) {
			value.Placement.MailboxIDs[1] = "folder-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		}},
		{name: "source key", change: func(value *StoreInput) { value.Placement.SourceKey = "native:compose-2" }},
	}
	for _, test := range changes {
		t.Run(test.name, func(t *testing.T) {
			changed := base
			changed.Placement.MailboxIDs = append([]string(nil), base.Placement.MailboxIDs...)
			test.change(&changed)
			if got := StoreRequestDigest(changed); got == want {
				t.Fatalf("changed %s retained digest %q", test.name, got)
			}
		})
	}
}
