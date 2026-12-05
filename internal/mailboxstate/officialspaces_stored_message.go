package mailboxstate

import (
	"context"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	lru "github.com/hashicorp/golang-lru/v2"
)

const maxStoredMessageStates = 32

type storedMessageScope struct {
	target    officialspaces.Target
	readerDID string
}

type storedMessageState struct {
	busy  chan struct{}
	state *ReducedSourceState
}

var storedMessageStates = func() *lru.Cache[storedMessageScope, *storedMessageState] {
	cache, _ := lru.New[storedMessageScope, *storedMessageState](maxStoredMessageStates)
	return cache
}()

// The caller must first read the authenticated source with a fresh commit check.
// Only a fixed reader may share metadata. Each scope keeps its latest reduction;
// the gate shares reduction work without retaining credentials or message bytes.
func readStoredMessageState(ctx context.Context, client *officialspaces.Client, source *officialspaces.SourceAuthenticatedRepository) (*ReducedSourceState, error) {
	if client.SnapshotReaderDID() == "" {
		return ReduceOfficialSpacesSource(ctx, source)
	}
	if source.ValidateSeal() != nil {
		return nil, ErrSourceReduction
	}
	scope := storedMessageScope{source.Target(), client.SnapshotReaderDID()}
	if scope.target != client.Target() {
		return nil, ErrContentVerification
	}
	entry, found := storedMessageStates.Get(scope)
	if !found {
		entry = &storedMessageState{busy: make(chan struct{}, 1)}
		if previous, exists, _ := storedMessageStates.PeekOrAdd(scope, entry); exists {
			entry = previous
		}
	}
	select {
	case entry.busy <- struct{}{}:
		defer func() { <-entry.busy }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state := entry.state
	if state != nil && state.ValidateSeal() != nil {
		return nil, ErrSourceReduction
	}
	if state == nil || state.target != scope.target || state.snapshotID != source.SnapshotID() ||
		state.revision != source.Revision() || state.commitCID != source.CommitCID() || state.indexCID != source.IndexCID() {
		entry.state = nil
		var err error
		state, err = ReduceOfficialSpacesSource(ctx, source)
		if err != nil {
			return nil, err
		}
		entry.state = state
	}
	// Accessors copy the private backing data. Keep the handle private too.
	handle := *state
	return &handle, nil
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
	var state *ReducedSourceState
	var requested *MessageVersion
	raw, err := client.ReadSourceMessageBlob(ctx, func(source *officialspaces.SourceAuthenticatedRepository) (string, error) {
		stop := messageread.Start(ctx, messageread.State)
		defer stop()
		var err error
		state, err = readStoredMessageState(ctx, client, source)
		if err != nil {
			return "", err
		}
		for _, message := range state.Messages() {
			if message.RKey == rkey {
				requested = &message
				return message.Record.Raw.Ref.Link, nil
			}
		}
		return "", nil
	})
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
