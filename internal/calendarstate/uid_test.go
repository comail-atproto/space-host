package calendarstate

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCalendarCreationPreservesClientUID(t *testing.T) {
	input := map[string]any{"title": "Synthetic meeting", "description": "", "start": "2030-03-04T10:00:00", "timeZone": "America/New_York", "duration": "PT1H", "showWithoutTime": false, "uid": "client-event@example.test"}
	created, err := Initialize(target(alice), alice, "request-client-uid-0001", input)
	if err != nil {
		t.Fatal(err)
	}
	var revision struct {
		Payload struct {
			Event map[string]any `json:"event"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(created[1].Value, &revision); err != nil || revision.Payload.Event["uid"] != input["uid"] {
		t.Fatal("client UID was not preserved in canonical storage")
	}
	retried, err := Initialize(target(alice), alice, "request-client-uid-0001", input)
	if err != nil || retried[1].RKey != created[1].RKey {
		t.Fatal("client UID changed create retry identity")
	}
	input["uid"] = "different@example.test"
	changed, err := Initialize(target(alice), alice, "request-client-uid-0001", input)
	if err != nil || changed[1].RKey == created[1].RKey {
		t.Fatal("changed UID reused the same canonical revision")
	}
	for _, invalid := range []any{"", "event\r\nSUMMARY:injected", strings.Repeat("x", 256), false} {
		input["uid"] = invalid
		if _, err := Initialize(target(alice), alice, "request-client-uid-0001", input); err == nil {
			t.Fatal("invalid UID was accepted")
		}
	}
	proposal := map[string]any{"id": "proposal-client-uid", "eventId": "event-client-uid", "base": "revision-client-uid", "policy": "policy-client-uid", "author": alice, "patch": map[string]any{"uid": "different@example.test"}}
	if validateProposal(proposal) == nil {
		t.Fatal("an edit was allowed to change the immutable UID")
	}
}
