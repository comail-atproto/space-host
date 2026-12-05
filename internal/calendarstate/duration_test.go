package calendarstate

import "testing"

func TestZeroDurationSurvivesAcceptanceRecoveryAndRetry(t *testing.T) {
	for _, duration := range []string{"PT0S", "PT0M", "PT0H", "P0D", "P0DT0S"} {
		t.Run(duration, func(t *testing.T) {
			records := roots(t)
			patch := map[string]any{"duration": duration, "recurrenceOverrides": map[string]any{
				"2030-03-11T10:00:00": map[string]any{"duration": duration},
			}}
			proposal := proposed(t, "zero-duration", bob, patch)
			accepted := acceptTest(t, recoverTest(t, records), proposal)
			state := recoverTest(t, appended(records, accepted))
			if event(t, state)["duration"] != duration || event(t, state)["recurrenceOverrides"].(map[string]any)["2030-03-11T10:00:00"].(map[string]any)["duration"] != duration {
				t.Fatal("zero duration changed during source recovery")
			}
			if retry := acceptTest(t, state, proposal); string(retry.Value) != string(accepted.Value) {
				t.Fatal("zero-duration retry created different history")
			}
		})
	}
}

func TestDurationRejectsMalformedNegativeAndOversizedValues(t *testing.T) {
	for _, duration := range []string{"", "P", "PT", "P1DT", "P0DT", "PT-1S", "-PT1S", "P367D", "P366DT1S", "PT31622401S", "PT999999999999999999999S"} {
		t.Run(duration, func(t *testing.T) {
			proposal := proposed(t, "invalid-duration", bob, map[string]any{"duration": duration})
			if _, err := accept(recoverTest(t, roots(t)), proposal); err == nil {
				t.Fatal("accepted an invalid duration")
			}
		})
	}
}

func TestInitializeAcceptsExplicitZeroDuration(t *testing.T) {
	input := map[string]any{"title": "Synthetic reminder", "description": "", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT0S", "showWithoutTime": false}
	first, err := Initialize(target(alice), alice, "request-zero-duration", input)
	if err != nil {
		t.Fatal("zero-duration initialization failed", err)
	}
	second, err := Initialize(target(alice), alice, "request-zero-duration", input)
	if err != nil || string(first[1].Value) != string(second[1].Value) {
		t.Fatal("zero-duration initialization retry changed history", err)
	}
}
