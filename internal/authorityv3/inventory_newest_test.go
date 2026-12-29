package authorityv3

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
)

func TestNewestInboxPage(t *testing.T) {
	target := testOfficialEngineTarget()
	inbox, archive := standardFolderID(target.RepoDID, "inbox"), standardFolderID(target.RepoDID, "archive")
	snapshot := Snapshot{SnapshotID: "snapshot", Folders: []FolderState{{FolderID: archive, Role: "archive"}, {FolderID: inbox, Role: "inbox"}}}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	add := func(name, folder string, delivered time.Time, change func(*MessageState)) {
		state := MessageState{LogicalMessageID: name, Version: "v-" + name, MailboxIDs: []string{folder}}
		if change != nil {
			change(&state)
		}
		version := MessageVersion{RKey: state.Version, LogicalMessageID: name}
		if !delivered.IsZero() {
			version.DeliveredAt = delivered.Format(time.RFC3339Nano)
		}
		snapshot.States, snapshot.Messages = append(snapshot.States, state), append(snapshot.Messages, version)
	}
	add("f", inbox, start.Add(3*time.Hour), nil)
	// These two sort the wrong way round as text.
	add("e", inbox, start.Add(4*time.Hour), nil)
	add("a", inbox, start.Add(4*time.Hour+time.Millisecond), nil)
	add("b", inbox, time.Time{}, nil)
	add("h", inbox, time.Time{}, nil)
	snapshot.inventory = &inventorySource{messages: []mailboxstate.MessageVersion{{RKey: "v-h", Record: mailbox.MessageRecord{MessageDate: start.Add(time.Hour).Format(time.RFC3339Nano)}}}}
	add("c", archive, start.Add(9*time.Hour), nil)
	add("d", inbox, start.Add(9*time.Hour), func(s *MessageState) { s.Tombstone = true })
	add("g", inbox, start.Add(9*time.Hour), func(s *MessageState) { s.DeletePending = true })
	for limit, want := range map[int][]string{1: {"a"}, 2: {"a", "e"}, 3: {"a", "e", "f"}, 4: {"a", "e", "f", "h"}, 50: {"a", "b", "e", "f", "h"}} {
		page, err := inventoryPage(snapshot, inventoryRequest{Limit: limit, NewestInbox: true})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, entry := range page.Entries {
			got = append(got, entry.State.LogicalMessageID)
		}
		if !slices.Equal(got, want) || page.Total != 5 || page.NextAfter != "" {
			t.Fatalf("limit %d: got %v, total %d, next %q; want %v", limit, got, page.Total, page.NextAfter, want)
		}
	}
}

func TestNewestInboxRequestBounds(t *testing.T) {
	id := fmt.Sprintf("sha256-%064x", 1)
	for name, request := range map[string]inventoryRequest{
		"too many": {Limit: maxNewestInboxEntries + 1},
		"cursor":   {Limit: 1, SnapshotID: id, After: id},
		"snapshot": {Limit: 1, SnapshotID: id},
		"lookup":   {Limit: 1, LogicalMessageID: id},
	} {
		request.NewestInbox = true
		if request.validQuery() {
			t.Errorf("accepted %s", name)
		}
	}
	if !(inventoryRequest{Limit: maxNewestInboxEntries, NewestInbox: true}).validQuery() {
		t.Error("refused the newest inbox mail")
	}
}

func TestNewestInboxReadsOnlyItsOwnMessagesLocalPDS(t *testing.T) {
	handler, timing := inventoryPDSHandler(t, startInventoryPDS(t))
	query := summaryInventoryQuery(handler.(*Handler).target)
	query.Limit, query.NewestInbox = warmNewestInboxEntries, true
	response := performRequest(t, handler, "/v3/inventory", query, "relay-secret")
	var output inventoryResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	if len(output.Result.Entries) != 50 || output.Result.Total != 200 || output.Result.NextAfter != "" || timing.Blobs != 50 {
		t.Fatalf("entries=%d total=%d next=%q blobs=%d", len(output.Result.Entries), output.Result.Total, output.Result.NextAfter, timing.Blobs)
	}
	for _, entry := range output.Result.Entries {
		if entry.EmailSummary == nil {
			t.Fatal("no summary for the first screen")
		}
	}
}

// The first screen must not wait behind a read of the whole mailbox.
func TestNewestInboxDoesNotWaitForFullRead(t *testing.T) {
	scope := inventorySummaryScope{reader: "did:plc:synthetic"}
	cache := newInventorySummaryCache(1 << 20)
	full, err := cache.acquire(t.Context(), inventorySummaryRead{scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	defer full()
	newest, err := cache.acquire(t.Context(), inventorySummaryRead{scope: scope, newestInbox: true})
	if err != nil {
		t.Fatal(err)
	}
	newest()
}

func TestNewestInboxKeepsPagingAndEarlierSummaries(t *testing.T) {
	handler, timing := inventoryPDSHandler(t, startInventoryPDS(t))
	engine := handler.(*Handler).engine.(*OfficialEngine)
	version := inventorySummaryVersion
	newest := inventoryRequest{Limit: warmNewestInboxEntries, EmailSummaryVersion: &version, NewestInbox: true}
	page, err := engine.Inventory(t.Context(), inventoryRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Inventory(t.Context(), newest); err != nil {
		t.Fatal(err)
	}
	heads := timing.Heads
	if _, err := engine.Inventory(t.Context(), inventoryRequest{Limit: 10, SnapshotID: page.SnapshotID, After: page.NextAfter}); err != nil || timing.Heads != heads {
		t.Fatalf("the next page read the mailbox again: heads %d, then %d, err=%v", heads, timing.Heads, err)
	}

	stopped, stop := context.WithCancel(t.Context())
	read := engine.readInventory
	engine.readInventory = func(ctx context.Context) (Snapshot, error) { stop(); return Snapshot{}, ctx.Err() }
	if _, err := engine.Inventory(stopped, inventoryRequest{Limit: 10, EmailSummaryVersion: &version}); err == nil {
		t.Fatal("a stopped read succeeded")
	}
	engine.readInventory = read
	blobs := timing.Blobs
	if _, err := engine.Inventory(t.Context(), newest); err != nil || timing.Blobs != blobs {
		t.Fatalf("a stopped read dropped verified summaries: blobs %d, then %d, err=%v", blobs, timing.Blobs, err)
	}
}

func TestWarmInventoryReadsAllMailAfterNewestInboxFails(t *testing.T) {
	handler, timing := inventoryPDSHandler(t, startInventoryPDS(t))
	engine := handler.(*Handler).engine.(*OfficialEngine)
	read, failure := engine.readInventory, errors.New("synthetic")
	engine.readInventory = func(ctx context.Context) (Snapshot, error) {
		engine.readInventory = read
		return Snapshot{}, failure
	}
	if err := engine.WarmInventory(t.Context()); !errors.Is(err, failure) {
		t.Fatalf("lost the failure: %v", err)
	}
	if timing.Blobs != 200 {
		t.Fatalf("read %d of 200 messages", timing.Blobs)
	}
}
