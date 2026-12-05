package imapuid

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

const (
	MaxPDSRecords  = 100_000
	MaxCreateBatch = 200
	maxCreateTries = 16
)

var (
	ErrCreateConflict   = errors.New("imapuid: identity slot already exists")
	ErrResourceLimit    = errors.New("imapuid: repository record limit reached")
	ErrCommitUnverified = errors.New("imapuid: PDS identity write was not verified")
)

// Store reads complete authenticated PDS snapshots. CreateOnly must atomically
// create up to MaxCreateBatch records or reject the entire batch if a key exists.
type Store interface {
	Snapshot(context.Context) (StoreSnapshot, error)
	CreateOnly(context.Context, ...Record) error
}

// StoreSnapshot includes all current identity records and the count of every
// record in the signed repository, not only the IMAP collection.
type StoreSnapshot struct {
	Records          []Record
	TotalRecordCount int
}

type Allocator struct {
	actorDID string
	store    Store
}

func NewAllocator(actorDID string, store Store) (*Allocator, error) {
	if !validActor(actorDID) || store == nil {
		return nil, ErrInvalidRecord
	}
	return &Allocator{actorDID: actorDID, store: store}, nil
}

func (allocator *Allocator) EnsureFolder(ctx context.Context, folderID string) (FolderIdentity, error) {
	if allocator == nil || allocator.store == nil || !validFolderID(folderID) {
		return FolderIdentity{}, ErrInvalidRecord
	}
	for range maxCreateTries {
		snapshot, inventory, err := allocator.read(ctx)
		if err != nil {
			return FolderIdentity{}, err
		}
		if folder, ok := inventory.Folder(folderID); ok {
			return folder, nil
		}
		if snapshot.TotalRecordCount >= MaxPDSRecords {
			return FolderIdentity{}, ErrResourceLimit
		}
		slot, err := inventory.NextSlot()
		if err != nil {
			return FolderIdentity{}, err
		}
		record, err := NewFolderRecord(allocator.actorDID, folderID, uint64(slot))
		if err != nil {
			return FolderIdentity{}, err
		}
		writeErr := allocator.store.CreateOnly(ctx, record)
		fresh, freshInventory, readErr := allocator.read(ctx)
		if readErr != nil {
			if writeErr != nil {
				return FolderIdentity{}, errors.Join(writeErr, readErr)
			}
			return FolderIdentity{}, readErr
		}
		if folder, ok := freshInventory.Folder(folderID); ok {
			return folder, nil
		}
		if writeErr != nil && !errors.Is(writeErr, ErrCreateConflict) {
			return FolderIdentity{}, writeErr
		}
		if writeErr == nil && fresh.TotalRecordCount <= snapshot.TotalRecordCount {
			return FolderIdentity{}, ErrCommitUnverified
		}
	}
	return FolderIdentity{}, ErrCreateConflict
}

// Subscriptions reads the current, sorted names from one complete PDS identity snapshot.
func (allocator *Allocator) Subscriptions(ctx context.Context) ([]Subscription, error) {
	if allocator == nil || allocator.store == nil {
		return nil, ErrInvalidRecord
	}
	_, inventory, err := allocator.read(ctx)
	if err != nil {
		return nil, err
	}
	return inventory.Subscriptions(), nil
}

// SetSubscription appends one actor-bound create-only decision. Exact operation
// replay returns its original receipt and never reapplies the older decision.
func (allocator *Allocator) SetSubscription(ctx context.Context, operationID, mailboxName string, subscribed bool) (SubscriptionOperation, error) {
	if allocator == nil || allocator.store == nil || !validOperationID(operationID) || !validMailboxName(mailboxName) {
		return SubscriptionOperation{}, ErrInvalidRecord
	}
	mailboxName = canonicalMailboxName(mailboxName)
	for range maxCreateTries {
		snapshot, inventory, err := allocator.read(ctx)
		if err != nil {
			return SubscriptionOperation{}, err
		}
		if existing, ok := inventory.SubscriptionOperation(operationID); ok {
			if existing.MailboxName != mailboxName || existing.Subscribed != subscribed {
				return SubscriptionOperation{}, ErrOperationReplay
			}
			return existing, nil
		}
		if subscribed {
			active := inventory.Subscriptions()
			alreadyActive := false
			for _, current := range active {
				if current.MailboxName == mailboxName {
					alreadyActive = true
					break
				}
			}
			if !alreadyActive && len(active) >= MaxSubscriptions {
				return SubscriptionOperation{}, ErrResourceLimit
			}
		}
		slot, err := inventory.NextSlot()
		if err != nil {
			return SubscriptionOperation{}, err
		}
		record, err := NewSubscriptionRecord(allocator.actorDID, uint64(slot), operationID, mailboxName, subscribed)
		if err != nil {
			return SubscriptionOperation{}, err
		}
		writeErr := allocator.store.CreateOnly(ctx, record)
		fresh, freshInventory, readErr := allocator.read(ctx)
		if readErr != nil {
			return SubscriptionOperation{}, errors.Join(writeErr, readErr)
		}
		if existing, ok := freshInventory.SubscriptionOperation(operationID); ok {
			if existing.MailboxName != mailboxName || existing.Subscribed != subscribed {
				return SubscriptionOperation{}, ErrOperationReplay
			}
			return existing, nil
		}
		if writeErr != nil && !errors.Is(writeErr, ErrCreateConflict) {
			return SubscriptionOperation{}, writeErr
		}
		if writeErr == nil && fresh.TotalRecordCount <= snapshot.TotalRecordCount {
			return SubscriptionOperation{}, ErrCommitUnverified
		}
	}
	return SubscriptionOperation{}, ErrCreateConflict
}

func (allocator *Allocator) EnsureMessage(ctx context.Context, binding MessageBinding) (MessageIdentity, error) {
	identities, err := allocator.EnsureMessages(ctx, []MessageBinding{binding})
	if err != nil {
		return MessageIdentity{}, err
	}
	return identities[0], nil
}

func (allocator *Allocator) EnsureMessages(ctx context.Context, bindings []MessageBinding) ([]MessageIdentity, error) {
	if allocator == nil || allocator.store == nil {
		return nil, ErrInvalidRecord
	}
	if len(bindings) > MaxIdentityRecords {
		return nil, ErrResourceLimit
	}
	for _, binding := range bindings {
		if !validBinding(allocator.actorDID, binding) {
			return nil, ErrInvalidRecord
		}
	}
	folders := make(map[string]bool)
	for _, binding := range bindings {
		if !folders[binding.FolderID] {
			if _, err := allocator.EnsureFolder(ctx, binding.FolderID); err != nil {
				return nil, err
			}
			folders[binding.FolderID] = true
		}
	}
	for range maxCreateTries {
		snapshot, inventory, err := allocator.read(ctx)
		if err != nil {
			return nil, err
		}
		if identities, complete, err := resolveMessages(allocator.actorDID, inventory, bindings); err != nil || complete {
			return identities, err
		}
		plan, err := planMessages(allocator.actorDID, inventory, bindings)
		if err != nil {
			return nil, err
		}
		if snapshot.TotalRecordCount+len(plan) > MaxPDSRecords {
			return nil, ErrResourceLimit
		}
		var writeErr error
		for offset := 0; offset < len(plan); offset += MaxCreateBatch {
			if writeErr = allocator.store.CreateOnly(ctx, plan[offset:min(offset+MaxCreateBatch, len(plan))]...); writeErr != nil {
				break
			}
		}
		_, freshInventory, readErr := allocator.read(ctx)
		if readErr != nil {
			return nil, errors.Join(writeErr, readErr)
		}
		if identities, complete, err := resolveMessages(allocator.actorDID, freshInventory, bindings); err != nil || complete {
			return identities, err
		}
		if writeErr != nil && !errors.Is(writeErr, ErrCreateConflict) {
			return nil, writeErr
		}
		if writeErr == nil {
			return nil, ErrCommitUnverified
		}
	}
	return nil, ErrCreateConflict
}

func resolveMessages(actor string, inventory Inventory, bindings []MessageBinding) ([]MessageIdentity, bool, error) {
	identities := make([]MessageIdentity, len(bindings))
	complete := true
	for index, binding := range bindings {
		identity, ok := inventory.Operation(messageOperationID(actor, binding.FolderID, binding.MembershipEpoch))
		if !ok {
			complete = false
			continue
		}
		if !sameBinding(identity, binding) {
			return nil, false, ErrOperationReplay
		}
		identities[index] = identity
	}
	return identities, complete, nil
}

func planMessages(actor string, inventory Inventory, bindings []MessageBinding) ([]Record, error) {
	next, err := inventory.NextSlot()
	if err != nil {
		return nil, err
	}
	slot := uint64(next)
	nextUID := make(map[string]uint64)
	planned := make(map[string]MessageBinding)
	var records []Record
	for _, binding := range bindings {
		operation := messageOperationID(actor, binding.FolderID, binding.MembershipEpoch)
		if _, exists := inventory.Operation(operation); exists {
			continue
		}
		if previous, exists := planned[operation]; exists {
			if previous != binding {
				return nil, ErrOperationReplay
			}
			continue
		}
		uid, exists := nextUID[binding.FolderID]
		if !exists {
			value, err := inventory.UIDNext(binding.FolderID)
			if err != nil {
				return nil, err
			}
			uid = uint64(value)
		}
		if uid >= uint64(MaxUID) || slot > uint64(MaxUID) {
			return nil, ErrUIDExhausted
		}
		record, err := NewMessageRecord(actor, slot, binding, uint32(uid))
		if err != nil {
			return nil, err
		}
		records = append(records, record)
		planned[operation] = binding
		nextUID[binding.FolderID], slot = uid+1, slot+1
	}
	return records, nil
}

func (allocator *Allocator) read(ctx context.Context) (StoreSnapshot, Inventory, error) {
	snapshot, err := allocator.store.Snapshot(ctx)
	if err != nil {
		return StoreSnapshot{}, Inventory{}, err
	}
	if snapshot.TotalRecordCount < len(snapshot.Records) || snapshot.TotalRecordCount > MaxPDSRecords {
		return StoreSnapshot{}, Inventory{}, ErrResourceLimit
	}
	if len(snapshot.Records) > MaxIdentityRecords {
		return StoreSnapshot{}, Inventory{}, ErrResourceLimit
	}
	records := slices.Clone(snapshot.Records)
	inventory, err := ReduceInventory(allocator.actorDID, records)
	if err != nil {
		return StoreSnapshot{}, Inventory{}, fmt.Errorf("imapuid: reduce complete PDS identity snapshot: %w", err)
	}
	return snapshot, inventory, nil
}

func validBinding(actorDID string, binding MessageBinding) bool {
	return validActor(actorDID) && validFolderID(binding.FolderID) && validSHA256(binding.LogicalMessageID) &&
		validSHA256(binding.Version) && validStateRKey(binding.MembershipEpoch)
}

func sameBinding(identity MessageIdentity, binding MessageBinding) bool {
	return identity.FolderID == binding.FolderID && identity.LogicalMessageID == binding.LogicalMessageID &&
		identity.Version == binding.Version && identity.MembershipEpoch == binding.MembershipEpoch
}
