package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func (engine *OfficialEngine) ReplaceDraft(ctx context.Context, input DraftInput) (Receipt, MessageState, error) {
	if engine == nil || input.RecipientDID != engine.target.RepoDID ||
		!validText(input.SourceKey, 512) || len(input.Raw) == 0 || len(input.Raw) > mailbox.MaxRawMessageBytes ||
		!validMutation(input.Mutation) || input.Mutation.Version != sourceFingerprint(input.RecipientDID, input.SourceKey, input.Raw) ||
		input.Mutation.DeletePending || input.Mutation.Tombstone || !slices.Contains(input.Mutation.Keywords, "$draft") {
		return Receipt{}, MessageState{}, mailbox.ErrInvalidRecord
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	mutation := input.Mutation
	digest := DraftRequestDigest(input)
	reader := engine.readSnapshot
	if engine.readStoreSnapshot != nil {
		reader = func(ctx context.Context) (Snapshot, error) { return engine.readStoreSnapshot(ctx, mutation.Version) }
	}
	current, err := engine.snapshot(ctx, reader)
	if err != nil {
		return Receipt{}, MessageState{}, err
	}
	defer clearSnapshot(&current)
	state, found := findState(current, mutation.LogicalMessageID)
	matches := found && current.SnapshotID == mutation.SnapshotID && state.SnapshotID == mutation.SnapshotID &&
		state.HeadsDigest == mutation.ExpectedHeadsDigest && state.StateDigest == mutation.ExpectedStateDigest &&
		state.Height == mutation.ExpectedHeight && state.RevisionCount == mutation.ExpectedRevisionCount &&
		slices.Equal(state.Heads, mutation.ExpectedHeads)
	if !matches {
		if found {
			replayed, exact, replayErr := engine.replayStateMutation(ctx, mutation, digest, state)
			if replayErr != nil {
				return Receipt{}, MessageState{}, replayErr
			}
			version, exists := findVersion(current, mutation.Version)
			if exact && exists && version.LogicalMessageID == mutation.LogicalMessageID && version.SourceKey == input.SourceKey && bytes.Equal(version.Raw, input.Raw) {
				return engine.receipt(mutation.Version, input.Raw), replayed, nil
			}
		}
		return Receipt{}, MessageState{}, ErrConflict
	}
	_, claimed, err := engine.inspectStateAppend(ctx, mutation.LogicalMessageID, mutation.OperationID, digest)
	if err != nil {
		return Receipt{}, MessageState{}, err
	}
	if claimed {
		return Receipt{}, MessageState{}, ErrConflict
	}
	selected, exists := findVersion(current, state.Version)
	if !exists || selected.LogicalMessageID != mutation.LogicalMessageID || selected.SourceKey != input.SourceKey ||
		mailbox.LogicalMessageID(input.RecipientDID, input.SourceKey, mutation.Version) != mutation.LogicalMessageID ||
		state.Tombstone || state.DeletePending || !slices.Contains(state.Keywords, "$draft") ||
		!liveFolderSet(current.Folders, mutation.MailboxIDs) {
		return Receipt{}, MessageState{}, ErrConflict
	}
	existing, versionExists := findVersion(current, mutation.Version)
	if versionExists && (existing.LogicalMessageID != mutation.LogicalMessageID ||
		existing.SourceKey != input.SourceKey || !bytes.Equal(existing.Raw, input.Raw)) {
		return Receipt{}, MessageState{}, mailbox.ErrIntegrity
	}
	record := mailboxstate.RevisionRecord{
		Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: mutation.LogicalMessageID,
		OperationID: mutation.OperationID, Parents: append([]string(nil), mutation.ExpectedHeads...),
		Revision: mutation.ExpectedHeight + 1, Version: mutation.Version,
		MailboxIDs: append([]string(nil), mutation.MailboxIDs...),
		Keywords:   keywordAssignments(state.Keywords, mutation.Keywords),
		CreatedAt:  engine.now().UTC().Format(time.RFC3339Nano),
	}
	pending := false
	record.DeletePending = &pending
	revision, claim, err := buildStateCreates(engine.target.RepoDID, record, digest)
	if err != nil {
		return Receipt{}, MessageState{}, err
	}
	creates := []officialspaces.Create{revision, claim}
	if !versionExists {
		folderIndex := slices.IndexFunc(current.Folders, func(folder FolderState) bool { return folder.FolderID == mutation.MailboxIDs[0] })
		imported := mailbox.ImportedMessage{
			RecipientDID: input.RecipientDID, SourceKey: input.SourceKey,
			Raw: bytes.Clone(input.Raw), Mailbox: current.Folders[folderIndex].Name,
			Keywords: append([]string(nil), mutation.Keywords...),
		}
		defer clear(imported.Raw)
		if selected.DeliveredAt != "" {
			imported.DeliveredAt, err = time.Parse(time.RFC3339Nano, selected.DeliveredAt)
			if err != nil {
				return Receipt{}, MessageState{}, mailbox.ErrIntegrity
			}
		}
		blob, err := engine.client.UploadMessageBlob(ctx, input.Raw)
		if err != nil {
			return Receipt{}, MessageState{}, err
		}
		pair, err := mailbox.NewMessagePair(imported, blob)
		if err != nil {
			return Receipt{}, MessageState{}, err
		}
		value, err := json.Marshal(pair.Message)
		if err != nil {
			return Receipt{}, MessageState{}, err
		}
		creates = append([]officialspaces.Create{{Collection: mailbox.MessageCollection, RKey: pair.RKey, Value: value}}, creates...)
	}
	if _, err = engine.client.CreateBatch(ctx, creates); err != nil {
		if !errors.Is(err, repository.ErrExists) {
			return Receipt{}, MessageState{}, err
		}
		exact, inspectErr := engine.stateAppendExists(ctx, record, digest)
		if inspectErr != nil {
			return Receipt{}, MessageState{}, inspectErr
		}
		if !exact {
			return Receipt{}, MessageState{}, ErrConflict
		}
	}
	verified, err := engine.snapshot(ctx, reader)
	if err != nil {
		return Receipt{}, MessageState{}, err
	}
	defer clearSnapshot(&verified)
	version, exists := findVersion(verified, mutation.Version)
	result, found := findState(verified, mutation.LogicalMessageID)
	if !exists || version.LogicalMessageID != mutation.LogicalMessageID || version.SourceKey != input.SourceKey ||
		!bytes.Equal(version.Raw, input.Raw) || !found || result.SnapshotID == mutation.SnapshotID ||
		result.Version != mutation.Version || !slices.Equal(result.MailboxIDs, mutation.MailboxIDs) ||
		!slices.Equal(result.Keywords, mutation.Keywords) || result.DeletePending || result.Tombstone ||
		result.Height != mutation.ExpectedHeight+1 || result.RevisionCount != mutation.ExpectedRevisionCount+1 ||
		len(result.Heads) != 1 || result.Heads[0] != revision.RKey {
		return Receipt{}, MessageState{}, ErrConflict
	}
	return engine.receipt(mutation.Version, input.Raw), result, nil
}
