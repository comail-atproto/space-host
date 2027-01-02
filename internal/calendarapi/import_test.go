package calendarapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/writebudget"
)

func importOf(from, to int) ImportRequest {
	var request ImportRequest
	for index := from; index < to; index++ {
		request.Events = append(request.Events, CreateRequest{RequestID: fmt.Sprintf("synthetic-import-%06d", index), Event: inventedEvent(fmt.Sprint("Event ", index))})
	}
	return request
}

func statuses(result ImportResult) map[string]int {
	counts := map[string]int{}
	for _, event := range result.Events {
		counts[event.Status]++
	}
	return counts
}

// limitWrites makes the fake PDS count like the reference PDS: 3 points for a
// new record, also when it refuses. It reports what is left in the headers.
func limitWrites(pds *faultyPDS, limit int, reset *time.Time) *int {
	used, requests := 0, 0
	pds.onWrite = func(collections []string, save func()) (*http.Response, error) {
		requests++
		if !time.Now().Before(*reset) {
			used, *reset = 0, time.Now().Add(time.Hour)
		}
		used += 3 * len(collections)
		answer := http.Header{}
		answer.Set("RateLimit-Limit", strconv.Itoa(limit))
		answer.Set("RateLimit-Remaining", strconv.Itoa(max(limit-used, 0)))
		answer.Set("RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		// The OAuth session does this for every write in production.
		writebudget.Note(pds.actor, answer, time.Now())
		if used <= limit {
			return nil, nil
		}
		response := sourceAPIResponse(nil, http.StatusTooManyRequests, "application/json", []byte(`{"error":"RateLimitExceeded"}`))
		response.Header.Set("Retry-After", strconv.Itoa(int(time.Until(*reset).Seconds())))
		return response, nil
	}
	return &requests
}

func TestImportSavesManyEventsWithOneWriteAndNeverTwice(t *testing.T) {
	pds := newFaultyPDS(t)
	backend, owner := pds.calendar(t)
	t.Cleanup(func() { writebudget.Note(pds.actor, http.Header{}, time.Now()) })
	first, err := backend.Import(t.Context(), owner, importOf(0, 30))
	if err != nil || statuses(first)["saved"] != 30 || pds.writeCount != 1 || len(pds.records) != 60 {
		t.Fatalf("%v %v writes=%d records=%d", err, statuses(first), pds.writeCount, len(pds.records))
	}
	// The same file again, with ten more events: only those are new.
	again, err := backend.Import(t.Context(), owner, importOf(0, 40))
	if err != nil || statuses(again)["saved"] != 40 || pds.writeCount != 2 || len(pds.records) != 80 {
		t.Fatalf("%v %v writes=%d records=%d", err, statuses(again), pds.writeCount, len(pds.records))
	}
	// An event saved one at a time is the same event in an import.
	single := importOf(40, 41).Events[0]
	if _, err := backend.CreateEvent(t.Context(), owner, single); err != nil {
		t.Fatal(err)
	}
	if same, err := backend.Import(t.Context(), owner, importOf(40, 41)); err != nil || same.Events[0].Status != "saved" || len(pds.records) != 82 {
		t.Fatal(err, same, len(pds.records))
	}
}

func TestImportStopsBeforeTheLimitAndGoesOnLater(t *testing.T) {
	pds := newFaultyPDS(t)
	backend, owner := pds.calendar(t)
	t.Cleanup(func() { writebudget.Note(pds.actor, http.Header{}, time.Now()) })
	// 240 points are 40 events. A quarter stays free, so 30 may go in.
	reset := time.Now().Add(time.Hour)
	requests := limitWrites(pds, 240, &reset)
	if result, err := backend.Import(t.Context(), owner, importOf(0, 20)); err != nil || statuses(result)["saved"] != 20 {
		t.Fatal(err, statuses(result))
	}
	result, err := backend.Import(t.Context(), owner, importOf(20, 50))
	if err != nil || statuses(result)["saved"] != 10 || statuses(result)["waiting"] != 20 || result.RetryAfter < 3500 || result.RetryAfter > 3600 {
		t.Fatal(err, statuses(result), result.RetryAfter)
	}
	if !slices.IsSortedFunc(result.Events, func(a, b ImportedEvent) int { return strings.Compare(a.Status, b.Status) }) {
		t.Fatal("the order of the file was not kept")
	}
	// Asking again costs nothing, and the member can still save one event.
	before := *requests
	if result, err = backend.Import(t.Context(), owner, importOf(30, 50)); err != nil || statuses(result)["waiting"] != 20 || *requests != before {
		t.Fatal(err, statuses(result), *requests)
	}
	if _, err := backend.CreateEvent(t.Context(), owner, importOf(900, 901).Events[0]); err != nil {
		t.Fatal("no room was left for the member: ", err)
	}
	reset = time.Now().Add(-time.Second)
	writebudget.Note(pds.actor, http.Header{}, time.Now())
	if result, err = backend.Import(t.Context(), owner, importOf(30, 50)); err != nil || statuses(result)["saved"] != 20 || len(pds.records) != 102 {
		t.Fatal(err, statuses(result), len(pds.records))
	}
}

func TestImportWaitsWhenThePDSRefusesWithoutWarning(t *testing.T) {
	pds := newFaultyPDS(t)
	backend, owner := pds.calendar(t)
	pds.onWrite = func([]string, func()) (*http.Response, error) {
		response := sourceAPIResponse(nil, http.StatusTooManyRequests, "application/json", []byte(`{"error":"RateLimitExceeded"}`))
		response.Header.Set("Retry-After", "90")
		return response, nil
	}
	result, err := backend.Import(t.Context(), owner, importOf(0, 3))
	if err != nil || statuses(result)["waiting"] != 3 || result.RetryAfter != 90 {
		t.Fatal(err, result)
	}
}

func TestImportFindsItsEventsAfterALostAnswer(t *testing.T) {
	pds := newFaultyPDS(t)
	backend, owner := pds.calendar(t)
	pds.onWrite = func(_ []string, save func()) (*http.Response, error) {
		save()
		return nil, errors.New("the connection broke")
	}
	if result, err := backend.Import(t.Context(), owner, importOf(0, 3)); err != nil || statuses(result)["saved"] != 3 {
		t.Fatal(err, result)
	}
	pds.onWrite = func([]string, func()) (*http.Response, error) { return nil, errors.New("the connection broke") }
	if _, err := backend.Import(t.Context(), owner, importOf(3, 6)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("lost events were called saved", err)
	}
}

func TestImportNamesEventsItCannotSave(t *testing.T) {
	pds := newFaultyPDS(t)
	backend, owner := pds.calendar(t)
	request := importOf(0, 4)
	request.Events[1].Event["duration"] = "an hour"
	if result, err := backend.Import(t.Context(), owner, request); err != nil || statuses(result)["saved"] != 3 || result.Events[1].Status != "invalid" {
		t.Fatal(err, result)
	}
	// A deleted event is not silently brought back.
	list, err := backend.Events(t.Context(), owner, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	gone := list.Events[slices.IndexFunc(list.Events, func(event Event) bool { return event.Title == "Event 0" })]
	cancelled, err := backend.Cancel(t.Context(), owner, gone.ID, CancelRequest{RequestID: "synthetic-cancel-one", BaseRevision: gone.RevisionID})
	if err != nil {
		t.Fatal(err)
	}
	result, err := backend.Import(t.Context(), owner, importOf(0, 1))
	if err != nil || result.Events[0].Status != "cancelled" || result.Events[0].RevisionID != cancelled.RevisionID {
		t.Fatal(err, result)
	}
	twice := importOf(0, 1)
	twice.Events = append(twice.Events, twice.Events[0])
	for name, bad := range map[string]ImportRequest{"empty": {}, "too many": importOf(0, maxImportEvents+1), "twice": twice, "no ID": {Events: []CreateRequest{{Event: inventedEvent("x")}}}} {
		if _, err := backend.Import(t.Context(), owner, bad); !errors.Is(err, ErrInvalid) {
			t.Error(name, err)
		}
	}
	if _, err := backend.Import(t.Context(), Actor{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Owner: true}, importOf(0, 1)); !errors.Is(err, ErrAccess) {
		t.Fatal("another member could import", err)
	}
}

func TestImportRoute(t *testing.T) {
	if route, _, status := matchRoute(http.MethodPost, "/calendar/api/v1/imports"); route != "import" || status != 0 || !KnownPath("/calendar/api/v1/imports") {
		t.Fatal(route, status)
	}
	var _ interface {
		Import(context.Context, Actor, ImportRequest) (ImportResult, error)
	} = (*AccountBackend)(nil)
	// A full request of ordinary events fits the body limit.
	if body, _ := json.Marshal(importOf(0, maxImportEvents)); len(body) > MaxRequestBody {
		t.Fatal(len(body))
	}
}
