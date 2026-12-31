package mailboxstate

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// withDecodedRecords runs fn with the shared decode cache swapped for one
// that holds maxBytes, then puts the old one back.
func withDecodedRecords(t *testing.T, maxBytes int, fn func()) {
	t.Helper()
	saved := decodedRecords
	decodedRecords = newDecodedRecordCache(maxBytes)
	defer func() { decodedRecords = saved }()
	fn()
}

func reduceBoth(t *testing.T, cache *decodedRecordCache, input officialSpacesInventory) (warm, cold *ReducedSourceState, warmErr, coldErr error) {
	t.Helper()
	decodedRecords = cache
	warm, warmErr = reduceOfficialSpacesInventory(context.Background(), input)
	decodedRecords = newDecodedRecordCache(0)
	cold, coldErr = reduceOfficialSpacesInventory(context.Background(), input)
	decodedRecords = cache
	return warm, cold, warmErr, coldErr
}

// A rebuild that reuses earlier decodes must give exactly what a rebuild
// from nothing gives, for every change a mailbox can go through, including
// changes that make the mailbox invalid.
func TestReduceOfficialInventoryWithReusedDecodesMatchesFullRebuild(t *testing.T) {
	withDecodedRecords(t, defaultDecodedRecordBytes, func() {
		cache := decodedRecords
		rng := rand.New(rand.NewPCG(7, 11))
		base := validOfficialInventory(t)
		repoDID := base.target.RepoDID
		inbox := mustStandardFolderID(t, repoDID, "inbox")
		archive := mustStandardFolderID(t, repoDID, "archive")
		records := append([]officialspaces.SourceRecord(nil), base.records...)

		type chain struct {
			logical string
			version string
			head    StateRevision
		}
		var chains []chain
		addMessage := func(seed string) {
			message := sourceMessageRecord(t, repoDID, "", seed)
			revision := StateRevision{Record: RevisionRecord{
				Type: MessageStateRevisionCollection, LogicalMessageID: message.LogicalMessageID,
				OperationID: "create-" + seed, Parents: []string{}, Revision: 1, Version: message.DeliveryFingerprint,
				MailboxIDs: []string{inbox}, CreatedAt: time.Unix(10, 0).UTC().Format(time.RFC3339Nano),
			}}
			var err error
			if revision.RKey, err = StateRevisionRKey(repoDID, revision.Record); err != nil {
				t.Fatal(err)
			}
			claim, err := NewOperationClaim(repoDID, revision, testRequestDigest())
			if err != nil {
				t.Fatal(err)
			}
			records = append(records,
				sourceRecord(t, mailbox.MessageCollection, message.DeliveryFingerprint, message),
				sourceRecord(t, MessageStateRevisionCollection, revision.RKey, revision.Record),
				sourceRecord(t, MessageStateOperationCollection, claim.RKey, claim.Record))
			chains = append(chains, chain{logical: message.LogicalMessageID, version: message.DeliveryFingerprint, head: revision})
		}
		editMessage := func(index, step int) {
			current := chains[index]
			mailboxes := []string{inbox}
			if rng.IntN(2) == 0 {
				mailboxes = []string{archive}
			}
			keywords := []KeywordAssignment{{Name: "$seen", Present: rng.IntN(2) == 0}}
			revision := StateRevision{Record: RevisionRecord{
				Type: MessageStateRevisionCollection, LogicalMessageID: current.logical,
				OperationID: fmt.Sprintf("edit-%d-%d", index, step), Parents: []string{current.head.RKey},
				Revision: current.head.Record.Revision + 1, Version: current.version,
				MailboxIDs: mailboxes, Keywords: keywords,
				CreatedAt: time.Unix(int64(100+step), 0).UTC().Format(time.RFC3339Nano),
			}}
			var err error
			if revision.RKey, err = StateRevisionRKey(repoDID, revision.Record); err != nil {
				t.Fatal(err)
			}
			claim, err := NewOperationClaim(repoDID, revision, testRequestDigest())
			if err != nil {
				t.Fatal(err)
			}
			records = append(records,
				sourceRecord(t, MessageStateRevisionCollection, revision.RKey, revision.Record),
				sourceRecord(t, MessageStateOperationCollection, claim.RKey, claim.Record))
			chains[index].head = revision
		}
		for i := range 12 {
			addMessage(fmt.Sprintf("seed-%d", i))
		}

		for step := range 120 {
			input := base
			switch choice := rng.IntN(10); {
			case choice < 5:
				editMessage(rng.IntN(len(chains)), step)
				input.records = append([]officialspaces.SourceRecord(nil), records...)
			case choice < 7:
				addMessage(fmt.Sprintf("step-%d", step))
				input.records = append([]officialspaces.SourceRecord(nil), records...)
			case choice < 8:
				// A snapshot missing one record: both rebuilds must refuse it.
				input.records = append([]officialspaces.SourceRecord(nil), records...)
				drop := rng.IntN(len(input.records))
				input.records = append(input.records[:drop], input.records[drop+1:]...)
			case choice < 9:
				// Bytes that no longer match their CID are refused before any
				// cached decode is used.
				input.records = append([]officialspaces.SourceRecord(nil), records...)
				pick := rng.IntN(len(input.records))
				changed := input.records[pick]
				changed.Value = append(append([]byte(nil), changed.Value...), 0)
				input.records[pick] = changed
			default:
				// Same records in another order.
				input.records = append([]officialspaces.SourceRecord(nil), records...)
				rng.Shuffle(len(input.records), func(i, j int) { input.records[i], input.records[j] = input.records[j], input.records[i] })
			}
			warm, cold, warmErr, coldErr := reduceBoth(t, cache, input)
			if (warmErr == nil) != (coldErr == nil) || (warmErr != nil && !errors.Is(warmErr, coldErr) && warmErr.Error() != coldErr.Error()) {
				t.Fatalf("step %d: reused decodes gave error %v, full rebuild gave %v", step, warmErr, coldErr)
			}
			if !reflect.DeepEqual(warm, cold) {
				t.Fatalf("step %d: reused decodes gave a different state than a full rebuild", step)
			}
		}
		if cache.values.Len() == 0 {
			t.Fatal("no decodes were kept")
		}
	})
}

func TestDecodedRecordsStayWithinTheirBudgetAndForget(t *testing.T) {
	cache := newDecodedRecordCache(1000)
	for i := range 50 {
		cache.put(decodedRecordKey{repoDID: fmt.Sprintf("did:plc:%d", i%2), collection: "c", cid: fmt.Sprint(i)}, i, 100)
		if cache.bytes > 1000 {
			t.Fatalf("cache holds %d bytes, over 1000", cache.bytes)
		}
	}
	if cache.values.Len() != 10 {
		t.Fatalf("kept %d decodes, want 10", cache.values.Len())
	}
	cache.put(decodedRecordKey{repoDID: "did:plc:big", cid: "big"}, 0, 1001)
	if _, ok := cache.get(decodedRecordKey{repoDID: "did:plc:big", cid: "big"}); ok {
		t.Fatal("kept a decode larger than the whole budget")
	}
	cache.forget("did:plc:0")
	for _, key := range cache.values.Keys() {
		if key.repoDID == "did:plc:0" {
			t.Fatal("forget left a decode for the forgotten member")
		}
	}
	if cache.bytes != 100*cache.values.Len() {
		t.Fatalf("byte count %d does not match %d kept decodes", cache.bytes, cache.values.Len())
	}
}

func TestDecodedRecordUsesGetTheirOwnCopy(t *testing.T) {
	withDecodedRecords(t, defaultDecodedRecordBytes, func() {
		input := validOfficialInventory(t)
		var source officialspaces.SourceRecord
		for _, record := range input.records {
			if record.Collection == MessageStateRevisionCollection {
				source = record
			}
		}
		first, err := decodeCached(input.target.RepoDID, source, decodeOfficialMessageRevision, cloneRevisionRecord)
		if err != nil {
			t.Fatal(err)
		}
		want := first.MailboxIDs[0]
		first.MailboxIDs[0] = "changed"
		second, err := decodeCached(input.target.RepoDID, source, decodeOfficialMessageRevision, cloneRevisionRecord)
		if err != nil {
			t.Fatal(err)
		}
		if second.MailboxIDs[0] != want {
			t.Fatalf("a change to one use's record reached the next use: %q", second.MailboxIDs[0])
		}
	})
}
