package imapstore

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
)

var ErrMailboxNotFound = errors.New("imapstore: mailbox does not exist")

// MailboxView binds current message state to durable IMAP numbers in one
// authenticated PDS snapshot. Message bodies are fetched separately from PDS.
type MailboxView struct {
	SnapshotID  string                          `json:"snapshotId"`
	Folder      mailboxstate.ReducedFolderState `json:"folder"`
	UIDValidity uint32                          `json:"uidValidity"`
	UIDNext     uint32                          `json:"uidNext"`
	Messages    []Message                       `json:"messages"`
}

type Message struct {
	UID   uint32                    `json:"uid"`
	State mailboxstate.ReducedState `json:"state"`
}

// EnsureMailbox creates missing identities in PDS before exposing the view.
// An unchanged mailbox needs one complete source read and no writes.
func (store *Store) EnsureMailbox(ctx context.Context, folderID string) (MailboxView, error) {
	reduced, _, err := store.ReadState(ctx)
	if err != nil {
		return MailboxView{}, err
	}
	view, missing, err := store.mailboxView(reduced, folderID)
	if err != nil || view.UIDValidity != 0 && len(missing) == 0 {
		return view, err
	}
	allocator, err := imapuid.NewAllocator(store.client.Target().RepoDID, store)
	if err != nil {
		return MailboxView{}, err
	}
	if len(missing) == 0 {
		_, err = allocator.EnsureFolder(ctx, folderID)
	} else {
		_, err = allocator.EnsureMessages(ctx, missing)
	}
	if err != nil {
		return MailboxView{}, err
	}
	reduced, _, err = store.ReadState(ctx)
	if err != nil {
		return MailboxView{}, err
	}
	view, missing, err = store.mailboxView(reduced, folderID)
	if err != nil {
		return MailboxView{}, err
	}
	if view.UIDValidity == 0 || len(missing) != 0 {
		return MailboxView{}, imapuid.ErrCommitUnverified
	}
	return view, nil
}

func (store *Store) mailboxView(source *mailboxstate.ReducedSourceState, folderID string) (MailboxView, []imapuid.MessageBinding, error) {
	// Each accessor checks the seal again, and each check encodes and hashes
	// the whole mailbox, so take the fields together.
	meta, err := source.StoreMetadata()
	if err != nil {
		return MailboxView{}, nil, err
	}
	return buildMailboxView(store.client.Target().RepoDID, folderID, meta.SnapshotID, meta.Folders, meta.States, source.IMAPIdentities())
}

func buildMailboxView(actor, folderID, snapshotID string, folders []mailboxstate.ReducedFolderState, states []mailboxstate.ReducedState, records []imapuid.Record) (MailboxView, []imapuid.MessageBinding, error) {
	view := MailboxView{SnapshotID: snapshotID, Messages: []Message{}}
	for _, folder := range folders {
		if folder.FolderID == folderID && !folder.Tombstone {
			view.Folder = folder
			break
		}
	}
	if view.Folder.FolderID == "" {
		return MailboxView{}, nil, ErrMailboxNotFound
	}
	inventory, err := imapuid.ReduceInventory(actor, records)
	if err != nil {
		return MailboxView{}, nil, err
	}
	if identity, exists := inventory.Folder(folderID); exists {
		view.UIDValidity = identity.UIDValidity
		view.UIDNext, err = inventory.UIDNext(folderID)
		if err != nil {
			return MailboxView{}, nil, err
		}
	}
	var missing []imapuid.MessageBinding
	for _, state := range states {
		if state.Tombstone || !slices.Contains(state.MailboxIDs, folderID) {
			continue
		}
		epoch := state.MembershipEpochs[folderID]
		if epoch == "" {
			return MailboxView{}, nil, imapuid.ErrInvalidRecord
		}
		identity, exists := inventory.Message(folderID, state.LogicalMessageID, epoch)
		if !exists {
			missing = append(missing, imapuid.MessageBinding{FolderID: folderID,
				LogicalMessageID: state.LogicalMessageID, Version: state.Version, MembershipEpoch: epoch})
			continue
		}
		if identity.Version != state.Version {
			return MailboxView{}, nil, imapuid.ErrOperationReplay
		}
		// Older clients reject unknown fields.
		state.DeletedAt = ""
		view.Messages = append(view.Messages, Message{UID: identity.UID, State: state})
	}
	slices.SortFunc(view.Messages, func(a, b Message) int {
		return cmp.Compare(a.UID, b.UID)
	})
	return view, missing, nil
}
