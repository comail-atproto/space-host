// Package imapstore keeps IMAP identities in authenticated PDS records.
package imapstore

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type Store struct {
	client *officialspaces.Client
}

var ErrIMAPGrantMissing = errors.New("imapstore: exact IMAP identity grant is required")

func New(client *officialspaces.Client) (*Store, error) {
	if client == nil {
		return nil, imapuid.ErrInvalidRecord
	}
	if client.Target().Epoch != officialspaces.PinnedEpoch {
		return nil, repository.ErrUnsupported
	}
	return &Store{client: client}, nil
}

// ReadState returns one complete authenticated mailbox reduction and its total
// record count. It does not fetch message blobs or retain a local mailbox.
func (store *Store) ReadState(ctx context.Context) (*mailboxstate.ReducedSourceState, int, error) {
	if store == nil || store.client == nil {
		return nil, 0, imapuid.ErrInvalidRecord
	}
	source, err := store.client.ReadSourceAuthenticatedRepository(ctx)
	if err != nil {
		return nil, 0, err
	}
	if source.Target() != store.client.Target() {
		return nil, 0, repository.ErrTarget
	}
	reduced, err := mailboxstate.ReduceOfficialSpacesSource(ctx, source)
	if err != nil {
		return nil, 0, err
	}
	return reduced, len(source.Records()), nil
}

func (store *Store) Snapshot(ctx context.Context) (imapuid.StoreSnapshot, error) {
	reduced, count, err := store.ReadState(ctx)
	if err != nil {
		return imapuid.StoreSnapshot{}, err
	}
	return imapuid.StoreSnapshot{Records: reduced.IMAPIdentities(), TotalRecordCount: count}, nil
}

func (store *Store) Subscriptions(ctx context.Context) ([]imapuid.Subscription, error) {
	if err := store.requireIMAPGrant(ctx); err != nil {
		return nil, err
	}
	reduced, _, err := store.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	identities, err := imapuid.ReduceInventory(store.client.Target().RepoDID, reduced.IMAPIdentities())
	if err != nil {
		return nil, err
	}
	return identities.Subscriptions(), nil
}

func (store *Store) SetSubscription(ctx context.Context, operationID, mailboxName string, subscribed bool) (imapuid.SubscriptionOperation, error) {
	if err := store.requireIMAPGrant(ctx); err != nil {
		return imapuid.SubscriptionOperation{}, err
	}
	allocator, err := imapuid.NewAllocator(store.client.Target().RepoDID, store)
	if err != nil {
		return imapuid.SubscriptionOperation{}, err
	}
	return allocator.SetSubscription(ctx, operationID, mailboxName, subscribed)
}

func (store *Store) requireIMAPGrant(ctx context.Context) error {
	if store == nil || store.client == nil {
		return imapuid.ErrInvalidRecord
	}
	granted, err := store.client.IMAPCollectionsGranted(ctx)
	if err != nil {
		return err
	}
	if !granted {
		return ErrIMAPGrantMissing
	}
	return nil
}

func (store *Store) CreateOnly(ctx context.Context, records ...imapuid.Record) error {
	if store == nil || store.client == nil || len(records) == 0 || len(records) > imapuid.MaxCreateBatch {
		return imapuid.ErrInvalidRecord
	}
	creates := make([]officialspaces.Create, len(records))
	for index, record := range records {
		if !imapuid.ValidRecord(store.client.Target().RepoDID, record) {
			return imapuid.ErrInvalidRecord
		}
		value, err := json.Marshal(record.Value)
		if err != nil {
			return err
		}
		creates[index] = officialspaces.Create{Collection: imapuid.Collection, RKey: record.RKey, Value: value}
	}
	granted, err := store.client.IMAPCollectionsGranted(ctx)
	if err != nil {
		return err
	}
	if !granted {
		return ErrIMAPGrantMissing
	}
	_, err = store.client.CreateBatch(ctx, creates)
	if errors.Is(err, repository.ErrExists) {
		return errors.Join(imapuid.ErrCreateConflict, err)
	}
	return err
}
