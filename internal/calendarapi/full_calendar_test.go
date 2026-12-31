package calendarapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarstate"
)

// The write that would make the calendar too large is refused before anything
// is stored. The calendar stays open and its events can still be cancelled.
func TestFullCalendarStaysOpenAndCancellable(t *testing.T) {
	// Inbox does not read a longer answer.
	const answerBytes = 2 << 20
	pds := newFaultyPDS(t)
	large := inventedEvent("Conference")
	overrides := map[string]any{}
	for day := range 14 {
		overrides[fmt.Sprintf("2030-04-%02dT10:00:00", day+1)] = map[string]any{"description": strings.Repeat("d", 4000)}
	}
	large["recurrenceOverrides"] = overrides
	for index := range 35 {
		creates, err := calendarstate.InitializeAt(pds.target, pds.actor, fmt.Sprintf("synthetic-seed-%08d", index), large, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		pds.save(creates...)
	}
	backend, owner := pds.calendar(t)
	var refused error
	stored := 0
	for index := 0; refused == nil && index < 10; index++ {
		stored = len(pds.records)
		_, refused = backend.CreateEvent(t.Context(), owner, CreateRequest{RequestID: fmt.Sprintf("synthetic-more-%08d", index), Event: large})
	}
	if !errors.Is(refused, ErrFull) || len(pds.records) != stored {
		t.Fatalf("err=%v records before=%d after=%d", refused, stored, len(pds.records))
	}
	recorder := httptest.NewRecorder()
	writeBackendError(recorder, refused)
	if recorder.Code != http.StatusRequestEntityTooLarge || !strings.Contains(recorder.Body.String(), `"storage_full"`) {
		t.Fatalf("answer: %d %s", recorder.Code, recorder.Body)
	}
	list, err := backend.Events(t.Context(), owner, time.Time{}, time.Time{})
	if err != nil || len(list.Events) != stored/2 {
		t.Fatalf("events=%d err=%v", len(list.Events), err)
	}
	if encoded, err := json.Marshal(list); err != nil || len(encoded) > answerBytes {
		t.Fatalf("answer bytes=%d err=%v", len(encoded), err)
	}
	event := list.Events[0]
	cancelled, err := backend.Cancel(t.Context(), owner, event.ID, CancelRequest{RequestID: "synthetic-cancel-one", BaseRevision: event.RevisionID})
	if err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("cancel in a full calendar: status=%q err=%v", cancelled.Status, err)
	}
}
