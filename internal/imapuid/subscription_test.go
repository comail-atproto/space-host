package imapuid

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestSubscriptionsShareSlotsWithoutChangingUIDsOrFollowingFolderNames(t *testing.T) {
	store := newMemoryStore()
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := allocator.EnsureFolder(t.Context(), testFolder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allocator.SetSubscription(t.Context(), "op-subscribe-a", "Projects", true); err != nil {
		t.Fatal(err)
	}
	messages, err := allocator.EnsureMessages(t.Context(), []MessageBinding{{
		FolderID: testFolder, LogicalMessageID: testMessage, Version: testVersion, MembershipEpoch: testEpoch,
	}})
	if err != nil {
		t.Fatal(err)
	}
	message := messages[0]
	if _, err := allocator.SetSubscription(t.Context(), "op-subscribe-inbox", "inbox", true); err != nil {
		t.Fatal(err)
	}
	if _, err := allocator.SetSubscription(t.Context(), "op-unsubscribe-a", "Projects", false); err != nil {
		t.Fatal(err)
	}

	snapshot, err := store.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	identities, err := ReduceInventory(testActor, snapshot.Records)
	if err != nil {
		t.Fatal(err)
	}
	gotFolder, ok := identities.Folder(testFolder)
	gotMessage, messageOK := identities.Message(testFolder, testMessage, testEpoch)
	if !ok || !messageOK || gotFolder != folder || gotMessage != message || gotMessage.UID != 1 {
		t.Fatalf("subscription records changed mailbox UID allocation: folder=%+v message=%+v", gotFolder, gotMessage)
	}
	subscriptions := identities.Subscriptions()
	if len(subscriptions) != 1 || subscriptions[0].MailboxName != "INBOX" || !subscriptions[0].Subscribed {
		t.Fatalf("current subscriptions=%+v, want only canonical INBOX", subscriptions)
	}
}

func TestSubscriptionLostReplyReplayAndLaterOppositeOperation(t *testing.T) {
	store := newMemoryStore()
	first, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	store.loseNextReply = true
	initial, err := first.SetSubscription(t.Context(), "op-subscribe", "Receipts", true)
	if err != nil || initial.Sequence != 1 {
		t.Fatalf("committed lost reply was not verified: result=%+v error=%v", initial, err)
	}
	restarted, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	result, err := restarted.SetSubscription(t.Context(), "op-subscribe", "Receipts", true)
	if err != nil || result != initial || result.Sequence != 1 || result.MailboxName != "Receipts" || !result.Subscribed {
		t.Fatalf("exact replay result=%+v error=%v", result, err)
	}
	if _, err := restarted.SetSubscription(t.Context(), "op-unsubscribe", "Receipts", false); err != nil {
		t.Fatal(err)
	}
	result, err = restarted.SetSubscription(t.Context(), "op-subscribe", "Receipts", true)
	current, readErr := restarted.Subscriptions(t.Context())
	if err != nil || readErr != nil || result.Sequence != 1 || len(current) != 0 || store.recordCount() != 2 {
		t.Fatalf("old lost-reply replay reapplied toggle: result=%+v current=%+v records=%d error=%v readError=%v", result, current, store.recordCount(), err, readErr)
	}
	if _, err := restarted.SetSubscription(t.Context(), "op-subscribe", "Receipts", false); !errors.Is(err, ErrOperationReplay) {
		t.Fatalf("changed operation replay error=%v", err)
	}
}

func TestSubscriptionsAreIndependentAndConcurrentCreateRetries(t *testing.T) {
	store := newMemoryStore()
	allocators := make([]*Allocator, 2)
	for index := range allocators {
		allocator, err := NewAllocator(testActor, store)
		if err != nil {
			t.Fatal(err)
		}
		allocators[index] = allocator
	}
	var wait sync.WaitGroup
	errorsFound := make([]error, 2)
	for index, name := range []string{"Archive", "Receipts"} {
		wait.Add(1)
		go func(index int, name string) {
			defer wait.Done()
			_, errorsFound[index] = allocators[index].SetSubscription(t.Context(), "subscribe-"+name, name, true)
		}(index, name)
	}
	wait.Wait()
	for _, err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	current, err := allocators[0].Subscriptions(t.Context())
	if err != nil || len(current) != 2 || current[0].MailboxName != "Archive" || current[1].MailboxName != "Receipts" {
		t.Fatalf("independent concurrent subscriptions=%+v error=%v", current, err)
	}
}

func TestSubscriptionRetriesAConflictingGlobalSlot(t *testing.T) {
	store := &subscriptionRaceStore{memoryStore: newMemoryStore(), t: t}
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	result, err := allocator.SetSubscription(t.Context(), "ours", "Receipts", true)
	if err != nil || result.Sequence != 2 || store.recordCount() != 2 {
		t.Fatalf("subscription after slot collision=%+v records=%d error=%v", result, store.recordCount(), err)
	}
	current, err := allocator.Subscriptions(t.Context())
	if err != nil || len(current) != 2 {
		t.Fatalf("subscription history after collision=%+v error=%v", current, err)
	}
}

func TestSubscriptionRecordBindsOperationToActorAndCanonicalizesOnlyInbox(t *testing.T) {
	inbox, err := NewSubscriptionRecord(testActor, 1, "inbox-op", "iNbOx", true)
	if err != nil || inbox.Value.MailboxName != "INBOX" || !ValidRecord(testActor, inbox) {
		t.Fatalf("INBOX record=%+v error=%v", inbox, err)
	}
	if ValidRecord("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", inbox) {
		t.Fatal("subscription record was valid for a different repository actor")
	}
	other, err := NewSubscriptionRecord(testActor, 2, "case-op", "archive", true)
	if err != nil || other.Value.MailboxName != "archive" {
		t.Fatalf("non-INBOX name changed case: %+v error=%v", other, err)
	}
	for _, invalid := range []string{"", "Bad\nName", "Bad\x00Name", strings.Repeat("x", 256)} {
		if _, err := NewSubscriptionRecord(testActor, 1, "bad-name-op", invalid, true); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("invalid mailbox name %q error=%v", invalid, err)
		}
	}
}

func TestAllocatorCapsCurrentSubscriptionsWithoutBlockingUnsubscribe(t *testing.T) {
	store := newMemoryStore()
	for start := 0; start < MaxSubscriptions; start += MaxCreateBatch {
		end := min(start+MaxCreateBatch, MaxSubscriptions)
		batch := make([]Record, 0, end-start)
		for index := start; index < end; index++ {
			record, err := NewSubscriptionRecord(testActor, uint64(index+1), fmt.Sprintf("subscribe-%04d", index), fmt.Sprintf("Folder-%04d", index), true)
			if err != nil {
				t.Fatal(err)
			}
			batch = append(batch, record)
		}
		if err := store.CreateOnly(t.Context(), batch...); err != nil {
			t.Fatal(err)
		}
	}
	allocator, err := NewAllocator(testActor, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allocator.SetSubscription(t.Context(), "subscribe-over-limit", "Extra", true); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("subscription over the active-name limit error=%v", err)
	}
	if _, err := allocator.SetSubscription(t.Context(), "unsubscribe-at-limit", "Folder-0000", false); err != nil {
		t.Fatalf("unsubscribe at the active-name limit: %v", err)
	}
}

type subscriptionRaceStore struct {
	*memoryStore
	once sync.Once
	t    *testing.T
}

func (store *subscriptionRaceStore) CreateOnly(ctx context.Context, records ...Record) error {
	store.once.Do(func() {
		competing, err := NewSubscriptionRecord(testActor, uint64(records[0].Value.Sequence), "other-writer", "Archive", true)
		if err != nil {
			store.t.Fatal(err)
		}
		if err := store.memoryStore.CreateOnly(ctx, competing); err != nil {
			store.t.Fatal(err)
		}
	})
	return store.memoryStore.CreateOnly(ctx, records...)
}
