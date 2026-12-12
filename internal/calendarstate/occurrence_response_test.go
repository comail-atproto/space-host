package calendarstate

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const responseOccurrence = "2030-03-11T10:00:00"

func occurrenceResponseRoots(t *testing.T) []officialspaces.SourceAuthenticatedRecord {
	t.Helper()
	records := roots(t)
	e := event(t, recoverTest(t, records))
	e["participants"] = []any{map[string]any{"did": alice, "status": "accepted"}, map[string]any{"did": bob, "status": "accepted"}}
	e["recurrenceOverrides"] = map[string]any{
		responseOccurrence:    map[string]any{"title": "Moved", "start": "2030-03-12T12:00:00"},
		"2030-03-20T10:00:00": map[string]any{},
	}
	records[1] = entry(t, calendar.RevisionCollection, map[string]any{"id": "revision-one", "policy": "policy-one", "accepted": []any{}, "event": e})
	return records
}

func occurrenceResponse(t *testing.T, id, author, status, recurrenceID string) map[string]any {
	t.Helper()
	p := proposed(t, id, author, map[string]any{"participants": []any{map[string]any{"did": author, "status": status}}})
	p["recurrenceId"] = recurrenceID
	return p
}

func TestOccurrenceResponsesPreserveSeriesExceptionsAndRetry(t *testing.T) {
	records := occurrenceResponseRoots(t)
	initial := recoverTest(t, records)
	before := event(t, initial)
	viewer := entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-two", "parent": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}, map[string]any{"did": bob, "role": "viewer"}}})
	records = append(records, viewer)
	p := occurrenceResponse(t, "occurrence-response", bob, "declined", responseOccurrence)
	p["policy"] = "policy-two"
	first := acceptTest(t, recoverTest(t, records), p)
	records = appended(records, first)
	ownerReply := occurrenceResponse(t, "owner-occurrence-response", alice, "tentative", responseOccurrence)
	ownerReply["policy"] = "policy-two"
	second := acceptTest(t, recoverTest(t, records), ownerReply)
	state := recoverTest(t, appended(records, second))
	after := event(t, state)
	if !reflect.DeepEqual(before["participants"], after["participants"]) || before["start"] != after["start"] || before["title"] != after["title"] {
		t.Fatal("occurrence response changed the series")
	}
	overrides := after["recurrenceOverrides"].(map[string]any)
	selected := overrides[responseOccurrence].(map[string]any)
	if selected["title"] != "Moved" || selected["start"] != "2030-03-12T12:00:00" || !reflect.DeepEqual(overrides["2030-03-20T10:00:00"], map[string]any{}) {
		t.Fatal("response changed the exception or another date")
	}
	if !reflect.DeepEqual(selected["participants"], []any{map[string]any{"did": alice, "status": "tentative"}, map[string]any{"did": bob, "status": "declined"}}) {
		t.Fatal("concurrent responses lost another actor", selected)
	}
	if retry := acceptTest(t, state, p); string(retry.Value) != string(first.Value) {
		t.Fatal("accepted retry changed canonical revision")
	}
	p["recurrenceId"] = "2030-03-18T10:00:00"
	if _, err := accept(state, p); !errors.Is(err, ErrIdentity) {
		t.Fatalf("retry identity did not bind original date: %v", err)
	}
	if !reflect.DeepEqual(before, event(t, initial)) {
		t.Fatal("acceptance mutated its source snapshot")
	}
}

func TestOccurrenceResponsesRejectForeignStaleExcludedAndInventedDates(t *testing.T) {
	records := occurrenceResponseRoots(t)
	state := recoverTest(t, records)
	p := occurrenceResponse(t, "response-one", bob, "declined", responseOccurrence)
	first := acceptTest(t, state, p)
	latest := recoverTest(t, appended(records, first))
	stale := occurrenceResponse(t, "stale", bob, "tentative", responseOccurrence)
	if _, err := accept(latest, stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("same actor stale response: %v", err)
	}
	foreign := occurrenceResponse(t, "foreign", bob, "declined", responseOccurrence)
	foreign["patch"] = map[string]any{"participants": []any{map[string]any{"did": alice, "status": "declined"}}}
	if _, err := accept(state, foreign); !errors.Is(err, ErrAccess) {
		t.Fatalf("foreign response: %v", err)
	}
	for _, date := range []string{"", "2030-02-31T10:00:00", "2030-03-12T12:00:00", "2030-03-25T10:00:00"} {
		if _, err := accept(state, occurrenceResponse(t, "invented", bob, "declined", date)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invented original date %q: %v", date, err)
		}
	}
	if _, err := accept(recoverTest(t, roots(t)), p); !errors.Is(err, ErrCancelled) {
		t.Fatalf("excluded occurrence: %v", err)
	}
	mixed := occurrenceResponse(t, "mixed", bob, "declined", responseOccurrence)
	mixed["patch"] = map[string]any{"title": "Unauthorized response edit"}
	if _, err := accept(state, mixed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("occurrence identity on non-response: %v", err)
	}
}

func TestOccurrenceResponseFallbackAndExtraDates(t *testing.T) {
	records := occurrenceResponseRoots(t)
	first := acceptTest(t, recoverTest(t, records), proposed(t, "series-response", bob, map[string]any{"participants": []any{map[string]any{"did": bob, "status": "tentative"}}}))
	state := recoverTest(t, appended(records, first))
	if _, err := accept(state, occurrenceResponse(t, "stale-inherited", bob, "declined", responseOccurrence)); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed inherited response: %v", err)
	}
	p := occurrenceResponse(t, "fresh", bob, "declined", "2030-03-18T10:00:00")
	p["base"] = state.Revision()
	accepted := acceptTest(t, state, p)
	next := recoverTest(t, appended(appended(records, first), accepted))
	if event(t, next)["recurrenceOverrides"].(map[string]any)["2030-03-18T10:00:00"] == nil {
		t.Fatal("unmodified rule occurrence has no response override")
	}
	extra := occurrenceResponse(t, "extra-response", bob, "declined", "2030-03-20T10:00:00")
	if _, err := accept(recoverTest(t, records), extra); err != nil {
		t.Fatal("extra date response rejected", err)
	}
	e := event(t, recoverTest(t, records))
	delete(e, "recurrenceRules")
	records[1] = entry(t, calendar.RevisionCollection, map[string]any{"id": "revision-one", "policy": "policy-one", "accepted": []any{}, "event": e})
	acceptTest(t, recoverTest(t, records), extra)
}

func TestOrdinaryOverrideEditsCannotReplaceOrEraseResponses(t *testing.T) {
	records := occurrenceResponseRoots(t)
	first := acceptTest(t, recoverTest(t, records), occurrenceResponse(t, "response", bob, "declined", responseOccurrence))
	state := recoverTest(t, appended(records, first))
	for _, author := range []string{alice, bob} {
		for _, erase := range []bool{false, true} {
			overrides := event(t, state)["recurrenceOverrides"].(map[string]any)
			selected := overrides[responseOccurrence].(map[string]any)
			if erase {
				delete(selected, "participants")
			} else {
				selected["participants"] = []any{map[string]any{"did": bob, "status": "accepted"}}
			}
			p := proposed(t, "forged-override", author, map[string]any{"recurrenceOverrides": overrides})
			p["base"] = state.Revision()
			if _, err := accept(state, p); !errors.Is(err, ErrAccess) {
				t.Fatalf("ordinary edit replaced another response: %v", err)
			}
		}
	}
	overrides := event(t, state)["recurrenceOverrides"].(map[string]any)
	overrides[responseOccurrence].(map[string]any)["title"] = "Edited after response"
	p := proposed(t, "preserving-edit", alice, map[string]any{"recurrenceOverrides": overrides})
	p["base"] = state.Revision()
	acceptTest(t, state, p)
}

func TestOccurrenceResponsesKeepBoundsAndCannotBeSuppliedDuringCreation(t *testing.T) {
	e := event(t, recoverTest(t, occurrenceResponseRoots(t)))
	for _, key := range []string{"id", "status", "participants"} {
		delete(e, key)
	}
	e["recurrenceOverrides"].(map[string]any)[responseOccurrence].(map[string]any)["participants"] = []any{map[string]any{"did": bob, "status": "declined"}}
	if _, err := Initialize(target(alice), alice, "synthetic-create-request", e); !errors.Is(err, ErrAccess) {
		t.Fatalf("event creation supplied another actor's occurrence response: %v", err)
	}
	records := occurrenceResponseRoots(t)
	e = event(t, recoverTest(t, records))
	overrides := map[string]any{}
	for i := 0; i < 100; i++ {
		overrides[fmt.Sprintf("2031-%02d-%02dT10:00:00", i/28+1, i%28+1)] = map[string]any{}
	}
	e["recurrenceOverrides"] = overrides
	records[1] = entry(t, calendar.RevisionCollection, map[string]any{"id": "revision-one", "policy": "policy-one", "accepted": []any{}, "event": e})
	state := recoverTest(t, records)
	if _, err := accept(state, occurrenceResponse(t, "overflow", bob, "declined", responseOccurrence)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("response bypassed the exception bound: %v", err)
	}
	if !reflect.DeepEqual(event(t, state)["recurrenceOverrides"], overrides) {
		t.Fatal("failed response altered the source snapshot")
	}
}

func TestRecoverPreviouslyAcceptedReply(t *testing.T) {
	for _, tc := range []struct{ start, stamp, rule string }{
		{"2030-03-04T10:00:00", "2030-04-04T10:00:00", `{"frequency":"yearly","byMonthDay":[4]}`},
		{"2030-01-07T09:00:00", "2030-02-04T09:00:00", `{"frequency":"monthly","count":2,"byDay":[{"day":"mo"},{"day":"mo","nthOfPeriod":1}]}`},
		{"2030-01-07T09:00:00", "2030-01-08T09:00:00", `{"frequency":"daily","byHour":[9,9,10],"bySetPosition":[2]}`},
		{"2021-06-05T10:00:00", "2022-01-01T10:00:00", `{"frequency":"yearly","byWeekNo":[53],"byDay":[{"day":"sa"}]}`},
		{"2030-01-09T10:00:00", "2030-01-11T10:00:00", `{"frequency":"weekly","byDay":[{"day":"mo"},{"day":"fr"}],"bySetPosition":[1]}`},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			rule, err := decodeObject([]byte(tc.rule))
			if err != nil {
				t.Fatal(err)
			}
			stamp := tc.stamp
			records := roots(t)
			series := event(t, recoverTest(t, records))
			delete(series, "recurrenceOverrides")
			series["start"] = tc.start
			series["recurrenceRules"] = []any{rule}
			records[1] = entry(t, calendar.RevisionCollection, map[string]any{"id": "revision-one", "policy": "policy-one", "accepted": []any{}, "event": series})

			reply := occurrenceResponse(t, "old-response", bob, "declined", stamp)
			if _, err := accept(recoverTest(t, records), reply); !errors.Is(err, ErrInvalid) {
				t.Fatalf("new response outside schedule: %v", err)
			}
			series["recurrenceOverrides"] = map[string]any{stamp: reply["patch"]}
			id := revisionID("revision-one", "policy-one", reply, "")
			revision := entry(t, calendar.RevisionCollection, map[string]any{"id": id, "parent": "revision-one", "policy": "policy-one", "accepted": []any{reply}, "event": series})
			recovered := recoverTest(t, append(records, revision))
			if recovered.Revision() != id {
				t.Fatal("missing reply")
			}
		})
	}
}
