package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInventoryPaginationBindsSnapshot(t *testing.T) {
	target := testOfficialEngineTarget()
	snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	for _, digit := range []string{"4", "2", "3"} {
		id := "sha256-" + strings.Repeat(digit, 64)
		snapshot.States = append(snapshot.States, MessageState{LogicalMessageID: id, SnapshotID: snapshot.SnapshotID, Version: id})
		snapshot.Messages = append(snapshot.Messages, MessageVersion{RKey: id, LogicalMessageID: id})
	}
	snapshot.States[0].Tombstone = true
	snapshot.States[2].DeletePending = true
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) { t.Fatal("full snapshot read"); return Snapshot{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	engine.readInventory = func(context.Context) (Snapshot, error) { return snapshot, nil }
	page, err := engine.Inventory(t.Context(), inventoryRequest{Limit: 2})
	if err != nil || len(page.Entries) != 2 || page.Total != 3 || page.NextAfter != "sha256-"+strings.Repeat("3", 64) {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	if !page.Entries[1].State.DeletePending {
		t.Fatal("delete-pending state omitted")
	}
	next, err := engine.Inventory(t.Context(), inventoryRequest{SnapshotID: page.SnapshotID, After: page.NextAfter, Limit: 2})
	if err != nil || len(next.Entries) != 1 || next.NextAfter != "" {
		t.Fatalf("next=%+v err=%v", next, err)
	}
	if !next.Entries[0].State.Tombstone {
		t.Fatal("tombstone omitted")
	}
	if _, err := engine.Inventory(t.Context(), inventoryRequest{SnapshotID: page.SnapshotID, After: "sha256-" + strings.Repeat("a", 64), Limit: 2}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unknown continuation=%v", err)
	}
	if _, err := engine.Inventory(t.Context(), inventoryRequest{SnapshotID: "sha256-" + strings.Repeat("f", 64), After: page.NextAfter, Limit: 2}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale=%v", err)
	}
}

type inventoryHandlerEngine struct {
	*fakeEngine
	page InventoryPage
	err  error
}

func (e *inventoryHandlerEngine) Inventory(context.Context, inventoryRequest) (InventoryPage, error) {
	return e.page, e.err
}

func TestInventoryHandlerAndNegotiation(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	m := snapshot.Messages[0]
	state := snapshot.States[0]
	page := InventoryPage{SnapshotID: snapshot.SnapshotID, Folders: snapshot.Folders, Entries: []InventoryEntry{{Message: InventoryMessage{URI: m.URI, RKey: m.RKey, Fingerprint: m.Fingerprint, LogicalMessageID: m.LogicalMessageID, SourceKey: m.SourceKey, SHA256: m.SHA256, Size: m.Size}, State: state}}, Total: 1}
	caps := fullCapabilities(target)
	caps.NativeInventory = true
	caps.NativeInventoryLookup = true
	fake := &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, page: page}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: fake})
	body, _ := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	for _, enabled := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodPost, "/v3/capabilities", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer relay-secret")
		r.Header.Set("Content-Type", "application/json")
		if enabled {
			r.Header.Set("X-Comail-Native-Inventory", "1")
			r.Header.Set("X-Comail-Inventory-Lookup", "1")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var output struct {
			Capabilities map[string]any `json:"capabilities"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &output); err != nil {
			t.Fatal(err)
		}
		_, present := output.Capabilities["nativeInventory"]
		_, lookup := output.Capabilities["nativeInventoryLookup"]
		if w.Code != 200 || present != enabled || lookup != enabled {
			t.Fatalf("status=%d capabilities=%v", w.Code, output.Capabilities)
		}
	}
	input := inventoryRequest{Version: ProtocolVersion, Target: target, Limit: maxInventoryPageEntries}
	response := performRequest(t, handler, "/v3/inventory", input, "relay-secret")
	if response.Code != 200 || strings.Contains(response.Body.String(), "\"raw\"") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	for name, change := range map[string]func(*inventoryRequest){"zero": func(v *inventoryRequest) { v.Limit = 0 }, "too large": func(v *inventoryRequest) { v.Limit = maxInventoryPageEntries + 1 }, "after without snapshot": func(v *inventoryRequest) { v.After = state.LogicalMessageID }, "wrong target": func(v *inventoryRequest) { v.Target.Epoch = "other" }} {
		t.Run(name, func(t *testing.T) {
			bad := input
			change(&bad)
			w := performRequest(t, handler, "/v3/inventory", bad, "relay-secret")
			if w.Code != 400 {
				t.Fatalf("status=%d", w.Code)
			}
		})
	}
	lookup := inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1, LogicalMessageID: state.LogicalMessageID}
	if w := performRequest(t, handler, "/v3/inventory", lookup, "relay-secret"); w.Code != 200 {
		t.Fatalf("exact lookup: %d", w.Code)
	}
	lookup.LogicalMessageID = "sha256-" + strings.Repeat("f", 64)
	if w := performRequest(t, handler, "/v3/inventory", lookup, "relay-secret"); w.Code != 502 {
		t.Fatalf("accepted wrong message: %d", w.Code)
	}
	fake.err = ErrConflict
	if w := performRequest(t, handler, "/v3/inventory", input, "relay-secret"); w.Code != 409 {
		t.Fatalf("conflict=%d", w.Code)
	}
	if w := performRequest(t, handler, "/v3/inventory", input, "wrong"); w.Code != 401 {
		t.Fatalf("auth=%d", w.Code)
	}
}

func TestInventoryLookupInLargeMailbox(t *testing.T) {
	target := testOfficialEngineTarget()
	snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("a", 64))
	for i := 0; i < 20_000; i++ {
		id := fmt.Sprintf("sha256-%064x", i)
		snapshot.States = append(snapshot.States, MessageState{LogicalMessageID: id, SnapshotID: snapshot.SnapshotID, Version: id})
		snapshot.Messages = append(snapshot.Messages, MessageVersion{RKey: id, LogicalMessageID: id})
	}
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	engine.readInventory = func(context.Context) (Snapshot, error) { reads++; return snapshot, nil }
	id := snapshot.States[19_999].LogicalMessageID
	query := inventoryRequest{LogicalMessageID: id, Limit: 1, SnapshotID: snapshot.SnapshotID}
	page, err := engine.Inventory(t.Context(), query)
	if err != nil || reads != 1 || len(page.Entries) != 1 || page.Entries[0].State.LogicalMessageID != id || page.Total != 1 || page.NextAfter != "" {
		t.Fatalf("lookup: reads=%d total=%d err=%v", reads, page.Total, err)
	}
	query.LogicalMessageID = "sha256-" + strings.Repeat("f", 64)
	page, err = engine.Inventory(t.Context(), query)
	if err != nil || page.Total != 0 || len(page.Entries) != 0 {
		t.Fatalf("missing message: total=%d err=%v", page.Total, err)
	}
	query.SnapshotID = "sha256-" + strings.Repeat("b", 64)
	if _, err := engine.Inventory(t.Context(), query); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale lookup: %v", err)
	}
}

func TestInventoryContinuationReusesVerifiedSnapshot(t *testing.T) {
	target := testOfficialEngineTarget()
	snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	for _, digit := range []string{"4", "2", "3"} {
		id := "sha256-" + strings.Repeat(digit, 64)
		snapshot.States = append(snapshot.States, MessageState{LogicalMessageID: id, SnapshotID: snapshot.SnapshotID, Version: id})
		snapshot.Messages = append(snapshot.Messages, MessageVersion{RKey: id, LogicalMessageID: id})
	}
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) { t.Fatal("full snapshot read"); return Snapshot{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	engine.now = func() time.Time { return now }
	reads := 0
	engine.readInventory = func(context.Context) (Snapshot, error) { reads++; return snapshot, nil }
	page, err := engine.Inventory(t.Context(), inventoryRequest{Limit: 2})
	if err != nil || page.NextAfter == "" {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	next, err := engine.Inventory(t.Context(), inventoryRequest{SnapshotID: page.SnapshotID, After: page.NextAfter, Limit: 2})
	if err != nil || len(next.Entries) != 1 || reads != 1 {
		t.Fatalf("continuation reread the repository: reads=%d next=%+v err=%v", reads, next, err)
	}
	if _, err := engine.Inventory(t.Context(), inventoryRequest{Limit: 2}); err != nil || reads != 2 {
		t.Fatalf("a first page must verify the current commit: reads=%d err=%v", reads, err)
	}
	now = now.Add(31 * time.Second)
	if _, err := engine.Inventory(t.Context(), inventoryRequest{SnapshotID: page.SnapshotID, After: page.NextAfter, Limit: 2}); err != nil || reads != 3 {
		t.Fatalf("an old continuation must verify again: reads=%d err=%v", reads, err)
	}
}
