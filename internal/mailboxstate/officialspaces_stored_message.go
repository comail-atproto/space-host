package mailboxstate

import (
	"context"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

type StoreMetadata struct {
	Target     officialspaces.Target
	Revision   string
	SnapshotID string
	Folders    []ReducedFolderState
	States     []ReducedState
	Messages   []MessageVersion
}

// StoreMetadata checks the seal once for all fields used by a message read.
func (state *ReducedSourceState) StoreMetadata() (StoreMetadata, error) {
	if err := state.ValidateSeal(); err != nil {
		return StoreMetadata{}, err
	}
	return StoreMetadata{
		Target: state.target, Revision: state.revision, SnapshotID: state.snapshotID,
		Folders:  cloneReducedFolders(state.folders),
		States:   cloneReducedStates(state.messageStates),
		Messages: cloneMessageVersions(state.messages),
	}, nil
}

// The source was obtained with a fresh commit check. Its reduction shares the
// verified snapshot entry and cannot be reused after that entry is removed.
func readStoredMessageState(ctx context.Context, client *officialspaces.Client, source *officialspaces.SourceAuthenticatedRepository) (*ReducedSourceState, error) {
	meta, err := source.Metadata()
	if err != nil {
		source.DiscardReduction()
		return nil, ErrSourceReduction
	}
	if meta.Target != client.Target() {
		return nil, ErrContentVerification
	}
	return ReduceOfficialSpacesSource(ctx, source)
}

// ReadOfficialSpacesStoredMessage verifies complete repository metadata and the
// requested message's bytes. Other blobs remain the recovery reader's job;
// this read does not provide a byte-complete recovery capability.
func ReadOfficialSpacesStoredMessage(ctx context.Context, client *officialspaces.Client, rkey string) (*ReducedSourceState, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if client == nil || !validSHA256Identifier(rkey) {
		return nil, nil, ErrContentVerification
	}
	return ReadOfficialSpacesSelectedMessage(ctx, client, func(*ReducedSourceState) (string, error) { return rkey, nil })
}

// ReadOfficialSpacesSelectedMessage chooses a message from the same signed
// state that brackets its download. An empty key requests metadata only.
func ReadOfficialSpacesSelectedMessage(ctx context.Context, client *officialspaces.Client, choose func(*ReducedSourceState) (string, error)) (*ReducedSourceState, []byte, error) {
	if client == nil || choose == nil {
		return nil, nil, ErrContentVerification
	}
	var state *ReducedSourceState
	var requested *MessageVersion
	var selectionErr error
	raw, err := client.ReadSourceMessageBlob(ctx, func(source *officialspaces.SourceAuthenticatedRepository) (string, error) {
		stop := messageread.Start(ctx, messageread.State)
		defer stop()
		var err error
		state, err = readStoredMessageState(ctx, client, source)
		if err != nil {
			return "", err
		}
		rkey, err := choose(state)
		if err != nil {
			selectionErr = err
			return "", err
		}
		if rkey == "" {
			return "", nil
		}
		if !validSHA256Identifier(rkey) {
			return "", ErrContentVerification
		}
		for _, message := range state.Messages() {
			if message.RKey == rkey {
				requested = &message
				return message.Record.Raw.Ref.Link, nil
			}
		}
		return "", nil
	})
	if selectionErr != nil {
		return nil, nil, selectionErr
	}
	if err != nil {
		return nil, nil, normalizeContentVerificationError(err)
	}
	stopValidation := messageread.Start(ctx, messageread.Validation)
	defer stopValidation()
	if requested != nil && mailbox.ValidateStoredMessage(state.target.RepoDID, requested.RKey, requested.Record, raw) != nil {
		clear(raw)
		return nil, nil, normalizeContentVerificationError(mailbox.ErrIntegrity)
	}
	if state.ValidateSeal() != nil {
		clear(raw)
		return nil, nil, ErrContentVerification
	}
	return state, raw, nil
}
