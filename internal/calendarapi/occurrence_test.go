package calendarapi

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestProposalRetryBindsOriginalOccurrenceIdentity(t *testing.T) {
	proposal := map[string]any{"id": "request-one", "eventId": "event-one", "base": "revision-one", "author": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "patch": map[string]any{"participants": []any{map[string]any{"did": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "status": "declined"}}}, "recurrenceId": "2030-03-11T10:00:00"}
	accepted, err := json.Marshal(proposal)
	if err != nil || !sameProposalRequest(accepted, proposal) {
		t.Fatal("original occurrence retry does not match", err)
	}
	proposal["recurrenceId"] = "2030-03-18T10:00:00"
	if sameProposalRequest(accepted, proposal) {
		t.Fatal("accepted retry can select another occurrence")
	}
	delete(proposal, "recurrenceId")
	if sameProposalRequest(accepted, proposal) {
		t.Fatal("occurrence retry can become a series response")
	}
}

func TestOccurrenceParticipantsRoundTripWithoutTrustingActorHints(t *testing.T) {
	actor := Actor{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}
	other := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	key := "2030-03-11T10:00:00"
	input := map[string]any{key: map[string]any{"title": "Moved", "start": "2030-03-12T12:00:00", "participants": []any{
		map[string]any{"did": other, "status": "tentative"}, map[string]any{"did": actor.DID, "status": "declined"},
	}}}
	mapped, err := apiOverrides(input, actor)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(map[string]any{"recurrenceOverrides": mapped})
	var wire map[string]any
	if json.Unmarshal(encoded, &wire) != nil {
		t.Fatal("invalid API projection")
	}
	selected := wire["recurrenceOverrides"].(map[string]any)[key].(map[string]any)
	participants := selected["participants"].(map[string]any)
	if participants[actor.DID].(map[string]any)["isCurrentUser"] != true || participants[other].(map[string]any)["isCurrentUser"] == true {
		t.Fatal("actor metadata is not server-bound", participants)
	}
	// These hints must never select the author or change canonical response data.
	participants[actor.DID].(map[string]any)["isCurrentUser"] = false
	participants[other].(map[string]any)["isCurrentUser"] = true
	patch, err := canonicalOverridePatch(wire)
	if err != nil || !reflect.DeepEqual(patch["recurrenceOverrides"], input) {
		t.Fatal("read/edit round trip changed occurrence responses", err, patch)
	}
	participants[actor.DID].(map[string]any)["did"] = other
	if _, err := canonicalOverridePatch(wire); err == nil {
		t.Fatal("participant key/address mismatch accepted")
	}
}
