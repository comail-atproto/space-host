package authorityv3

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
)

func TestBuildCertificationStateCreatesRequiresExactSyntheticPreconditions(t *testing.T) {
	current := MessageState{
		LogicalMessageID: "sha256-" + strings.Repeat("1", 64), SnapshotID: "sha256-" + strings.Repeat("2", 64),
		Version: "sha256-" + strings.Repeat("3", 64), MailboxIDs: []string{"folder-" + strings.Repeat("4", 64)},
		Keywords: []string{"$seen"}, Heads: []string{"state-" + strings.Repeat("5", 64)},
		HeadsDigest: "sha256-" + strings.Repeat("6", 64), StateDigest: "sha256-" + strings.Repeat("7", 64),
		Height: 1, RevisionCount: 1,
	}
	mutation := mutationForState(current, "comail-cert-v3-test-run-fork-a")
	mutation.Keywords = []string{"$flagged", "$seen"}
	creates, err := BuildCertificationStateCreates("did:plc:certificationtest", current, mutation, time.Unix(10, 0).UTC())
	if err != nil || len(creates) != 2 {
		t.Fatalf("creates=%+v err=%v", creates, err)
	}
	revision, err := mailboxstate.DecodeRevisionRecord(creates[0].Value)
	if err != nil || creates[0].Collection != mailbox.MessageStateRevisionCollection ||
		creates[1].Collection != mailbox.MessageStateOperationCollection || revision.OperationID != mutation.OperationID ||
		revision.Revision != 2 || len(revision.Parents) != 1 || revision.Parents[0] != current.Heads[0] {
		t.Fatalf("revision=%+v creates=%+v err=%v", revision, creates, err)
	}
	claim, err := mailboxstate.DecodeOperationClaimRecord(creates[1].Value)
	if err != nil || claim.RequestDigest != StateMutationRequestDigest(mutation) {
		t.Fatalf("claim=%+v err=%v", claim, err)
	}

	for name, mutate := range map[string]func(*StateMutation){
		"operation namespace": func(value *StateMutation) { value.OperationID = "user-operation" },
		"snapshot":            func(value *StateMutation) { value.SnapshotID = "sha256-" + strings.Repeat("8", 64) },
		"heads":               func(value *StateMutation) { value.ExpectedHeads = nil },
		"height":              func(value *StateMutation) { value.ExpectedHeight++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := mutation
			mutate(&changed)
			if _, err := BuildCertificationStateCreates("did:plc:certificationtest", current, changed, time.Unix(10, 0).UTC()); !errors.Is(err, ErrConflict) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func mutationForState(state MessageState, operationID string) StateMutation {
	return StateMutation{
		SnapshotID: state.SnapshotID, LogicalMessageID: state.LogicalMessageID, OperationID: operationID,
		ExpectedHeads: append([]string(nil), state.Heads...), ExpectedHeadsDigest: state.HeadsDigest,
		ExpectedStateDigest: state.StateDigest, ExpectedHeight: state.Height,
		ExpectedRevisionCount: state.RevisionCount, Version: state.Version,
		MailboxIDs: append([]string(nil), state.MailboxIDs...), Keywords: append([]string(nil), state.Keywords...),
		DeletePending: state.DeletePending,
	}
}
