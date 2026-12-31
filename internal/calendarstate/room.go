package calendarstate

import (
	"encoding/json"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const (
	// Reading accepts all that one verified export of a repository can carry,
	// so no calendar is refused for its size alone.
	maxRecords     = 100_000
	maxRecordBytes = 64 << 20

	// Writing stops much earlier. An export above 16 MiB takes the slow SDK
	// verifier, which cannot finish within one request. The records and the
	// reserve for cancellations stay below that.
	storedBytes = 15 << 20
	// A cancellation may pass storedBytes by this much, for calendars that were
	// written without a reserve.
	cancelMargin = 512 << 10
	// cancelBytes covers what cancelling adds besides one copy of the event:
	// the proposal, its copy in the revision, and the IDs.
	cancelBytes = 2 << 10
	// Inbox reads the list of all events, cancelled ones included, and accepts
	// at most 2 MiB. listOverhead is what the list adds to an event.
	listBytes    = 2<<20 - 32<<10
	listOverhead = 512
	// framing bounds the length prefixes of one record in an export.
	framing = 8
)

// Room is what one calendar repository holds, what cancelling each of its
// events would add, and the size of the event list. JSON lengths are an upper
// bound for the exported CBOR.
type Room struct{ stored, reserved, listed int }

func (r *Room) add(records ...officialspaces.SourceAuthenticatedRecord) {
	for _, record := range records {
		r.stored += len(record.Collection) + len(record.RKey) + len(record.Value) + framing
	}
}

// RoomOf measures a repository without events of its own, such as the one a
// member's proposals are in.
func RoomOf(source *officialspaces.SourceAuthenticatedRepository) (Room, error) {
	if source == nil || source.ValidateSeal() != nil {
		return Room{}, ErrInvalid
	}
	records, err := source.LexRecords()
	if err != nil {
		return Room{}, ErrInvalid
	}
	var room Room
	room.add(records...)
	return room, nil
}

func eventRoom(event map[string]any) (reserve, listed int) {
	if event["status"] != "cancelled" {
		reserve = len(encode(event)) + cancelBytes
	}
	// The API escapes HTML characters, which the canonical form does not.
	encoded, _ := json.Marshal(event)
	return reserve, len(encoded) + listOverhead
}

// Check returns ErrFull if the creates would make the calendar too large to
// open, or would leave too little room to cancel every event. state is the
// event that the creates change, nil for a new one. A write that cancels its
// event only has to fit.
func (r Room) Check(state *State, creates ...officialspaces.Create) error {
	listed, cancels := r.listed, false
	for _, create := range creates {
		r.stored += len(create.Collection) + len(create.RKey) + len(create.Value) + framing
		if create.Collection != calendar.RevisionCollection && create.Collection != calendar.CanonicalSpaceType+".revision" {
			continue
		}
		obj, err := decodeObject(create.Value)
		if err != nil {
			return ErrInvalid
		}
		payload, _ := obj["payload"].(map[string]any)
		event, _ := payload["event"].(map[string]any)
		cancels = state.valid() && event["status"] == "cancelled"
		reserve, size := eventRoom(event)
		r.reserved, listed = r.reserved+reserve, listed+size
		if state.valid() {
			reserve, size = eventRoom(state.revisions[len(state.revisions)-1]["event"].(map[string]any))
			r.reserved, listed = r.reserved-reserve, listed-size
		}
	}
	if cancels {
		if r.stored > storedBytes+cancelMargin {
			return ErrFull
		}
		return nil
	}
	// An edit that shortens the list of a calendar that is too large may pass.
	if r.stored+r.reserved > storedBytes || listed > listBytes && listed > r.listed {
		return ErrFull
	}
	return nil
}
