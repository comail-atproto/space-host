package authorityv3

import (
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// BuildCertificationStateCreates constructs one direct append pair for the
// destructive synthetic hosted challenge. It performs no network operation
// and is deliberately restricted to the certification operation namespace.
// The caller still must submit the pair only to a disposable cert target.
func BuildCertificationStateCreates(
	repoDID string,
	current MessageState,
	mutation StateMutation,
	createdAt time.Time,
) ([]officialspaces.Create, error) {
	did, didErr := syntax.ParseDID(repoDID)
	preconditionsMatch := didErr == nil && did.String() == repoDID &&
		strings.HasPrefix(mutation.OperationID, "comail-cert-v3-") &&
		!createdAt.IsZero() && createdAt.Location() == time.UTC && !current.Tombstone &&
		mutation.SnapshotID == current.SnapshotID && mutation.LogicalMessageID == current.LogicalMessageID &&
		mutation.ExpectedHeadsDigest == current.HeadsDigest && mutation.ExpectedStateDigest == current.StateDigest &&
		mutation.ExpectedHeight == current.Height && mutation.ExpectedRevisionCount == current.RevisionCount &&
		slices.Equal(mutation.ExpectedHeads, current.Heads)
	if !preconditionsMatch {
		return nil, ErrConflict
	}
	record := mailboxstate.RevisionRecord{
		Type: mailboxstate.MessageStateRevisionCollection, LogicalMessageID: mutation.LogicalMessageID,
		OperationID: mutation.OperationID, Parents: append([]string(nil), mutation.ExpectedHeads...),
		Revision: mutation.ExpectedHeight + 1, CreatedAt: createdAt.Format(time.RFC3339Nano),
	}
	if mutation.Tombstone {
		if mutation.Version != current.Version || !slices.Equal(mutation.MailboxIDs, current.MailboxIDs) ||
			!slices.Equal(mutation.Keywords, current.Keywords) || mutation.DeletePending {
			return nil, ErrConflict
		}
		record.Tombstone = true
	} else {
		record.Version = mutation.Version
		record.MailboxIDs = append([]string(nil), mutation.MailboxIDs...)
		record.Keywords = keywordAssignments(current.Keywords, mutation.Keywords)
		deletePending := mutation.DeletePending
		record.DeletePending = &deletePending
	}
	revision, claim, err := buildStateCreates(repoDID, record, StateMutationRequestDigest(mutation))
	if err != nil {
		return nil, err
	}
	return []officialspaces.Create{revision, claim}, nil
}
