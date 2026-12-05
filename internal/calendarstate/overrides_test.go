package calendarstate

import (
	"reflect"
	"testing"
)

func TestOccurrenceOverridesSurviveAcceptanceRecoveryAndRetry(t *testing.T) {
	records := roots(t)
	overrides := map[string]any{
		"2030-03-11T10:00:00": map[string]any{"title": "Moved meeting", "description": "Only this date", "start": "2030-03-12T12:00:00", "timeZone": "Europe/London", "duration": "PT2H", "showWithoutTime": false},
		"2030-03-20T10:00:00": map[string]any{},
	}
	p := proposed(t, "override-edit", bob, map[string]any{"recurrenceOverrides": overrides})
	accepted := acceptTest(t, recoverTest(t, records), p)
	state := recoverTest(t, appended(records, accepted))
	decoded, err := decodeObject(raw(t, overrides))
	if err != nil || !reflect.DeepEqual(event(t, state)["recurrenceOverrides"], decoded) {
		t.Fatal("recovery changed canonical exceptions", err, event(t, state))
	}
	if event(t, state)["start"] != "2030-03-04T10:00:00" || event(t, state)["title"] != "Synthetic meeting" {
		t.Fatal("exception changed the base event")
	}
	if retry := acceptTest(t, state, p); string(retry.Value) != string(accepted.Value) {
		t.Fatal("accepted exception retry changed canonical bytes")
	}
	if state.EventMetadata().Sequence != 1 {
		t.Fatal(state.EventMetadata())
	}
}

func TestOccurrenceOverridesValidatePropertiesWithoutChangingIdentity(t *testing.T) {
	for _, invalid := range []map[string]any{
		{"id": "foreign"}, {"uid": "foreign"}, {"recurrenceRules": []any{}}, {"recurrenceOverrides": map[string]any{}},
		{"participants": []any{}}, {"privacy": "private"}, {"start": "2030-02-31T10:00:00"}, {"duration": "PT-1S"},
		{"title": nil}, {"timeZone": "Unknown/Zone"}, {"excluded": "true"}, {"showWithoutTime": "true"},
	} {
		t.Run(string(raw(t, invalid)), func(t *testing.T) {
			p := proposed(t, "invalid-override", bob, map[string]any{"recurrenceOverrides": map[string]any{"2030-03-11T10:00:00": invalid}})
			if _, err := accept(recoverTest(t, roots(t)), p); err == nil {
				t.Fatal("accepted an invalid or foreign exception", invalid)
			}
		})
	}
	// A calendar can contain extra dates without a recurrence rule.
	e := event(t, recoverTest(t, roots(t)))
	delete(e, "recurrenceRules")
	e["recurrenceOverrides"] = map[string]any{"2030-03-20T10:00:00": map[string]any{}}
	if err := validateEvent(e); err != nil {
		t.Fatal("extra date required a recurrence rule", err)
	}
}
