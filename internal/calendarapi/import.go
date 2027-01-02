package calendarapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/writebudget"
)

// maxImportEvents keeps one import request short, so that the member can save
// a single event in between.
const maxImportEvents = 50

type ImportRequest struct {
	Events []CreateRequest `json:"events"`
}

// ImportedEvent says what happened to one event of an import:
//   - saved: it is in the calendar, from now or from before
//   - cancelled: it was saved before and then deleted
//   - waiting: the PDS takes no more writes for now
//   - invalid: the calendar cannot hold this event
//   - full: the calendar has no room for it
type ImportedEvent struct {
	RequestID  string `json:"requestId"`
	Status     string `json:"status"`
	RevisionID string `json:"revisionId,omitempty"`
}

// ImportResult has one entry for each event, in the order of the request.
type ImportResult struct {
	Events []ImportedEvent `json:"events"`
	// RetryAfter is set while events wait: the seconds until the PDS takes more.
	RetryAfter int `json:"retryAfter,omitempty"`
}

// Import saves many events with one read and one write. It is safe to repeat,
// as the request ID of an event decides its identity. It saves in the given
// order and stops before a PDS limit, so that mail can still come in.
func (b *AccountBackend) Import(ctx context.Context, actor Actor, request ImportRequest) (ImportResult, error) {
	if b == nil || b.owner == nil || !actor.Owner || actor.DID != b.ownerDID {
		return ImportResult{}, ErrAccess
	}
	if len(request.Events) == 0 || len(request.Events) > maxImportEvents {
		return ImportResult{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, event := range request.Events {
		if !validRequestID(event.RequestID) || seen[event.RequestID] {
			return ImportResult{}, ErrInvalid
		}
		seen[event.RequestID] = true
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	known, room, err := b.importStates(ctx, actor)
	if err != nil {
		return ImportResult{}, err
	}
	result := ImportResult{Events: make([]ImportedEvent, len(request.Events))}
	now := time.Now()
	var creates []officialspaces.Create
	var writing []int
	points := 0
	for index, event := range request.Events {
		entry := &result.Events[index]
		entry.RequestID = event.RequestID
		first, id, err := b.importCreates(event, now)
		if err != nil {
			entry.Status = "invalid"
			continue
		}
		if state := known[id]; state != nil {
			entry.Status = "saved"
			if calendarEventStatus(state) == "cancelled" && event.Event["status"] != "cancelled" {
				entry.Status, entry.RevisionID = "cancelled", state.Revision()
			}
			continue
		}
		// Later events wait too, so that the order of the file is kept.
		cost := points + len(first)*writebudget.CreatePoints
		if allowed, wait := writebudget.Bulk(actor.DID, cost, now); result.RetryAfter > 0 || allowed < cost {
			entry.Status = "waiting"
			result.RetryAfter = max(result.RetryAfter, waitSeconds(wait))
			continue
		}
		if err := room.Check(nil, append(creates[:len(creates):len(creates)], first...)...); err != nil {
			entry.Status = "invalid"
			if errors.Is(err, calendarstate.ErrFull) {
				entry.Status = "full"
			}
			continue
		}
		creates, writing, points = append(creates, first...), append(writing, index), cost
	}
	if len(creates) == 0 {
		return result, nil
	}
	_, writeErr := b.owner.CreateBatch(ctx, creates)
	if limited := repository.RateLimit(writeErr); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		result.RetryAfter = max(result.RetryAfter, seconds, 1)
		for _, index := range writing {
			result.Events[index].Status = "waiting"
		}
		return result, nil
	}
	// Only the calendar itself shows what was saved, also after a lost answer.
	known, _, err = b.importStates(ctx, actor)
	if err != nil {
		return ImportResult{}, err
	}
	for position, index := range writing {
		state := known[createdEventID(creates[2*position+1])]
		if !createdRequestMatches(state, creates[2*position:2*position+2]) {
			return ImportResult{}, ErrUnavailable
		}
		result.Events[index].Status = "saved"
	}
	return result, nil
}

func (b *AccountBackend) importStates(ctx context.Context, actor Actor) (map[string]*calendarstate.State, calendarstate.Room, error) {
	states, err := b.states(ctx, actor)
	if err != nil {
		return nil, calendarstate.Room{}, err
	}
	known := make(map[string]*calendarstate.State, len(states))
	var room calendarstate.Room
	for _, state := range states {
		event, err := decodeObject(state.Event())
		if err != nil {
			return nil, calendarstate.Room{}, ErrUnavailable
		}
		id, _ := event["id"].(string)
		known[id], room = state, state.Room()
	}
	return known, room, nil
}

func (b *AccountBackend) importCreates(request CreateRequest, now time.Time) ([]officialspaces.Create, string, error) {
	var creates []officialspaces.Create
	var err error
	if b.timestampedWrites {
		creates, err = calendarstate.InitializeAt(b.owner.Target(), b.ownerDID, request.RequestID, request.Event, now)
	} else {
		creates, err = calendarstate.Initialize(b.owner.Target(), b.ownerDID, request.RequestID, request.Event)
	}
	if err != nil || len(creates) != 2 {
		return nil, "", ErrInvalid
	}
	id := createdEventID(creates[1])
	if id == "" {
		return nil, "", ErrInvalid
	}
	return creates, id, nil
}

// createdEventID reads the event ID from a new revision record.
func createdEventID(revision officialspaces.Create) string {
	var record struct {
		Payload struct {
			Event struct {
				ID string `json:"id"`
			} `json:"event"`
		} `json:"payload"`
	}
	if json.Unmarshal(revision.Value, &record) != nil {
		return ""
	}
	return record.Payload.Event.ID
}

func calendarEventStatus(state *calendarstate.State) string {
	event, err := decodeObject(state.Event())
	if err != nil {
		return ""
	}
	status, _ := event["status"].(string)
	return status
}

func waitSeconds(wait time.Duration) int { return max(int(math.Ceil(wait.Seconds())), 1) }
