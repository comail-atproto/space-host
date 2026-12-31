package calendarstate

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func roomRecords(creates ...officialspaces.Create) []officialspaces.SourceAuthenticatedRecord {
	records := make([]officialspaces.SourceAuthenticatedRecord, 0, len(creates))
	for _, create := range creates {
		records = append(records, officialspaces.SourceAuthenticatedRecord{Collection: create.Collection, RKey: create.RKey, Value: create.Value})
	}
	return records
}

func roomEvent(t *testing.T, index int, description string) []officialspaces.Create {
	t.Helper()
	creates, err := InitializeAt(target(alice), alice, fmt.Sprintf("synthetic-room-%08d", index), map[string]any{
		"title": "Invented", "description": description, "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false,
	}, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return creates
}

// Releases before the storage check let a calendar grow past the 4,096
// records that they could read.
func TestCalendarOverTheFormerRecordLimitOpens(t *testing.T) {
	var records []officialspaces.SourceAuthenticatedRecord
	for index := range 2049 {
		records = append(records, roomRecords(roomEvent(t, index, "")...)...)
	}
	states, err := recoverAccountInventory(target(alice), records)
	if err != nil || len(states) != 2049 {
		t.Fatalf("events=%d err=%v", len(states), err)
	}
	if err := states[0].Room().Check(nil, roomEvent(t, 5000, "")...); err != nil {
		t.Fatalf("the calendar takes no further event: %v", err)
	}
}

// A member edits until the calendar is full. Every event must still be
// cancellable, and the result must stay within what one export can carry fast.
func TestFullCalendarKeepsRoomToCancelEveryEvent(t *testing.T) {
	const exportBytes = 16 << 20
	large := map[string]any{}
	for day := range 3 {
		large[fmt.Sprintf("2030-04-%02dT10:00:00", day+1)] = map[string]any{"description": strings.Repeat("d", 4000)}
	}
	var records []officialspaces.SourceAuthenticatedRecord
	for index := range 24 {
		records = append(records, roomRecords(roomEvent(t, index, "")...)...)
	}
	states, err := recoverAccountInventory(target(alice), records)
	if err != nil {
		t.Fatal(err)
	}
	room := states[0].Room()
	change := func(state *State, step int, patch map[string]any) error {
		id := fmt.Sprintf("proposal-%d", step)
		event, err := decodeObject(state.Event())
		if err != nil {
			t.Fatal(err)
		}
		proposal := raw(t, map[string]any{"$type": calendar.ProposalCollectionFor(space), "payload": map[string]any{
			"id": id, "eventId": event["id"], "base": state.Revision(), "policy": state.PolicyID(), "author": alice, "patch": patch}})
		revision, err := Preview(state, proposal, time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC), true)
		if err != nil {
			t.Fatal(err)
		}
		writes := []officialspaces.Create{{Collection: calendar.ProposalCollectionFor(space), RKey: id, Value: proposal}, revision}
		state.room = room
		if err := state.Room().Check(state, writes...); err != nil {
			return err
		}
		// Follow the accepted write without a full recovery for each step.
		before, _ := eventRoom(state.revisions[len(state.revisions)-1]["event"].(map[string]any))
		obj, _ := decodeObject(revision.Value)
		state.revisions = append(state.revisions, obj["payload"].(map[string]any))
		after, _ := eventRoom(obj["payload"].(map[string]any)["event"].(map[string]any))
		records = append(records, roomRecords(writes...)...)
		room.add(roomRecords(writes...)...)
		room.reserved += after - before
		return nil
	}
	step := 0
	for ; ; step++ {
		if err = change(states[step%len(states)], step, map[string]any{"title": fmt.Sprint("Edit ", step), "recurrenceOverrides": large}); err != nil {
			break
		}
		if step > 2000 {
			t.Fatal("the calendar never fills up")
		}
	}
	if !errors.Is(err, ErrFull) {
		t.Fatalf("full calendar: %v", err)
	}
	for _, state := range states {
		step++
		if err := change(state, step, map[string]any{"status": "cancelled"}); err != nil {
			t.Fatalf("no room to cancel an event of a full calendar: %v", err)
		}
	}
	total := 0
	for _, record := range records {
		total += len(record.Collection) + len(record.RKey) + len(record.Value) + framing
	}
	if total > exportBytes-1<<19 {
		t.Fatalf("the full calendar takes %d bytes, too many for one fast export", total)
	}
	states, err = recoverAccountInventory(target(alice), records)
	if err != nil || len(states) != 24 {
		t.Fatalf("the full calendar does not open: events=%d err=%v", len(states), err)
	}
}
