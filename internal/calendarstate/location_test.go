package calendarstate

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

var syntheticVenue = map[string]any{"name": "Synthetic Hall", "latitude": "47.6", "longitude": "-122.3", "source": "urn:atgeo:synthetic:node:42"}

func locationCreateInput(location any) map[string]any {
	input := map[string]any{"title": "Synthetic meetup", "description": "", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false}
	if location != nil {
		input["location"] = location
	}
	return input
}

func createdRecords(t *testing.T, creates []officialspaces.Create) []officialspaces.SourceAuthenticatedRecord {
	t.Helper()
	records := []officialspaces.SourceAuthenticatedRecord{}
	for _, create := range creates {
		records = append(records, officialspaces.SourceAuthenticatedRecord{Collection: create.Collection, RKey: create.RKey, Value: create.Value})
	}
	return records
}

func TestCreateStoresOptionalLocation(t *testing.T) {
	stamp := time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC)
	creates, err := InitializeAt(target(alice), alice, "create-with-location-1", locationCreateInput(syntheticVenue), stamp)
	if err != nil {
		t.Fatal(err)
	}
	state := recoverTest(t, createdRecords(t, creates))
	if !same(event(t, state)["location"], syntheticVenue) {
		t.Fatalf("location was not stored: %v", event(t, state))
	}
	creates, err = InitializeAt(target(alice), alice, "create-without-location-1", locationCreateInput(nil), stamp)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := event(t, recoverTest(t, createdRecords(t, creates)))["location"]; exists {
		t.Fatal("an event without a location gained one")
	}
	nameOnly := map[string]any{"name": "Somewhere typed"}
	if _, err := InitializeAt(target(alice), alice, "create-name-only-1", locationCreateInput(nameOnly), stamp); err != nil {
		t.Fatal("a typed name without coordinates was rejected", err)
	}
}

func TestCreateRejectsMalformedLocation(t *testing.T) {
	for name, location := range map[string]any{
		"extra key":          map[string]any{"name": "Hall", "address": "Somewhere"},
		"latitude alone":     map[string]any{"name": "Hall", "latitude": "1"},
		"bad number":         map[string]any{"name": "Hall", "latitude": "91", "longitude": "1"},
		"control character":  map[string]any{"name": "Hall\nRoom"},
		"too long":           map[string]any{"name": strings.Repeat("x", 501)},
		"bad source":         map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "https://example.test/place"},
		"source without geo": map[string]any{"name": "Hall", "source": "urn:atgeo:synthetic:node:42"},
		"string":             "Hall",
		"empty object":       map[string]any{},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Initialize(target(alice), alice, "create-bad-location-1", locationCreateInput(location)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %v: %v", location, err)
			}
		})
	}
	// Recovery applies the same check to a stored revision.
	records := roots(t)
	revision, _ := decodeObject(records[1].Value)
	revision["payload"].(map[string]any)["event"].(map[string]any)["location"] = map[string]any{"name": "Hall", "latitude": "1"}
	records[1] = entry(t, calendar.RevisionCollection, revision["payload"].(map[string]any))
	if _, err := recoverInventory(target(alice), records); err == nil {
		t.Fatal("recovered a revision with a malformed location")
	}
}

func TestPatchSetsChangesAndRemovesLocation(t *testing.T) {
	records := roots(t)
	set := acceptTest(t, recoverTest(t, records), proposed(t, "set-location", bob, map[string]any{"location": syntheticVenue}))
	records = appended(records, set)
	state := recoverTest(t, records)
	if !same(event(t, state)["location"], syntheticVenue) {
		t.Fatal("editor could not set a location", event(t, state))
	}
	changedVenue := map[string]any{"name": "Other synthetic room"}
	change := proposed(t, "change-location", alice, map[string]any{"location": changedVenue})
	change["base"] = state.Revision()
	changed := acceptTest(t, state, change)
	records = appended(records, changed)
	state = recoverTest(t, records)
	if !same(event(t, state)["location"], changedVenue) {
		t.Fatal("owner could not change the location", event(t, state))
	}
	remove := proposed(t, "remove-location", bob, map[string]any{"location": nil})
	remove["base"] = state.Revision()
	removed := acceptTest(t, state, remove)
	records = appended(records, removed)
	state = recoverTest(t, records)
	if _, exists := event(t, state)["location"]; exists {
		t.Fatal("null did not remove the location", event(t, state))
	}
	if event(t, state)["title"] != "Synthetic meeting" {
		t.Fatal("removing the location changed another field")
	}
	if retry := acceptTest(t, state, remove); string(retry.Value) != string(removed.Value) {
		t.Fatal("removal retry changed canonical bytes")
	}
}

func TestLocationConflictsLikeTitle(t *testing.T) {
	records := roots(t)
	first := acceptTest(t, recoverTest(t, records), proposed(t, "first-location", bob, map[string]any{"location": syntheticVenue}))
	state := recoverTest(t, appended(records, first))
	if _, err := accept(state, proposed(t, "stale-location", alice, map[string]any{"location": map[string]any{"name": "Elsewhere"}})); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale location edit: %v", err)
	}
	if _, err := accept(state, proposed(t, "stale-removal", alice, map[string]any{"location": nil})); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale location removal: %v", err)
	}
	// Location is not a schedule field, so a stale time edit still merges.
	merged := acceptTest(t, state, proposed(t, "stale-time", alice, map[string]any{"start": "2030-03-04T12:00:00"}))
	state = recoverTest(t, appended(appended(records, first), merged))
	if event(t, state)["start"] != "2030-03-04T12:00:00" || !same(event(t, state)["location"], syntheticVenue) {
		t.Fatal("independent location and time edits did not merge", event(t, state))
	}
}

func TestOnlyLocationCanBeRemovedWithNull(t *testing.T) {
	state := recoverTest(t, roots(t))
	// The root event has no location, so removing one would change nothing.
	if _, err := accept(state, proposed(t, "null-absent-location", alice, map[string]any{"location": nil})); !errors.Is(err, ErrInvalid) {
		t.Fatalf("removing an absent location: %v", err)
	}
	for _, field := range []string{"title", "description", "start", "duration", "recurrenceRules", "status"} {
		if _, err := accept(state, proposed(t, "null-"+field, alice, map[string]any{field: nil})); err == nil {
			t.Fatalf("null removed %s", field)
		}
	}
}

func TestViewerCannotChangeLocation(t *testing.T) {
	records := roots(t)
	policy, _ := decodeObject(records[0].Value)
	policy["payload"].(map[string]any)["members"].([]any)[1].(map[string]any)["role"] = "viewer"
	records[0] = entry(t, calendar.PolicyCollection, policy["payload"].(map[string]any))
	if _, err := accept(recoverTest(t, records), proposed(t, "viewer-location", bob, map[string]any{"location": syntheticVenue})); !errors.Is(err, ErrAccess) {
		t.Fatalf("viewer changed location: %v", err)
	}
}

func TestLinkedPublicEventRejectsLocation(t *testing.T) {
	stamp := time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC)
	linked := map[string]any{
		"uid": publicEventURI, "title": "Organizer title", "description": "", "start": "2030-03-04T15:00:00",
		"timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false, "status": "confirmed",
		"publicSource": map[string]any{"uri": publicEventURI, "cid": publicEventCID}, "location": syntheticVenue,
	}
	if _, err := InitializeLinkedAt(target(alice), alice, "linked-with-location-1", linked, stamp); err == nil {
		t.Fatal("linked create stored a location")
	}
	state, err := recoverInventory(target(alice), publicSourceRecords(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, patch := range []map[string]any{{"location": syntheticVenue}, {"location": nil}} {
		p := map[string]any{"id": "proposal-linked-location", "eventId": "event-one", "base": state.Revision(), "policy": "policy-one", "author": alice, "patch": patch}
		if _, err := acceptWithTimestamp(state, p, "2030-03-02T10:00:00Z"); !errors.Is(err, ErrAccess) {
			t.Fatalf("linked event accepted %v: %v", patch, err)
		}
	}
	delete(linked, "location")
	refresh := map[string]any{}
	for key, value := range linked {
		refresh[key] = value
	}
	refresh["uid"] = publicEventURI
	refresh["location"] = syntheticVenue
	if _, err := PrepareLinkedRefresh(state, alice, "refresh-with-location-1", refresh, stamp.Add(time.Hour)); err == nil {
		t.Fatal("linked refresh stored a location")
	}
	current := event(t, state)
	current["location"] = syntheticVenue
	if err := validateEvent(current); err == nil {
		t.Fatal("a linked event record with a location is valid")
	}
}

func TestRecurrenceOverrideRejectsLocation(t *testing.T) {
	p := proposed(t, "override-location", bob, map[string]any{"recurrenceOverrides": map[string]any{"2030-03-18T10:00:00": map[string]any{"location": syntheticVenue}}})
	if _, err := accept(recoverTest(t, roots(t)), p); err == nil {
		t.Fatal("an occurrence override stored a location")
	}
	input := locationCreateInput(nil)
	input["recurrenceRules"] = []any{map[string]any{"frequency": "weekly", "count": json.Number("3")}}
	input["recurrenceOverrides"] = map[string]any{"2030-03-11T10:00:00": map[string]any{"location": syntheticVenue}}
	if _, err := Initialize(target(alice), alice, "create-override-location-1", input); err == nil {
		t.Fatal("create stored a location in an occurrence override")
	}
}
