package calendarstate

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const publicEventURI = "at://" + bob + "/community.lexicon.calendar.event/3m3z2a2b3c4d5"
const publicEventCID = "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func publicSourceRecords(t *testing.T) []officialspaces.SourceAuthenticatedRecord {
	t.Helper()
	records := roots(t)
	policy, _ := decodeObject(records[0].Value)
	policy["payload"].(map[string]any)["members"] = []any{map[string]any{"did": alice, "role": "owner"}}
	records[0].Value = encode(policy)
	revision, _ := decodeObject(records[1].Value)
	payload := revision["payload"].(map[string]any)
	event := payload["event"].(map[string]any)
	delete(event, "recurrenceRules")
	delete(event, "recurrenceOverrides")
	event["uid"] = publicEventURI
	event["publicSource"] = map[string]any{"uri": publicEventURI, "cid": publicEventCID}
	payload["committedAt"] = "2030-03-01T10:00:00Z"
	payload["id"] = initialRevisionID(space, "policy-one", event, payload["committedAt"].(string))
	records[1] = entry(t, calendar.RevisionCollection, payload)
	return records
}

func TestPublicSourceSurvivesPrivateCalendarRecovery(t *testing.T) {
	states, err := recoverAccountInventory(target(alice), publicSourceRecords(t))
	if err != nil || len(states) != 1 {
		t.Fatalf("linked public event could not be rebuilt: %v", err)
	}
	var event map[string]any
	if json.Unmarshal(states[0].Event(), &event) != nil || event["uid"] != publicEventURI || !same(event["publicSource"], map[string]any{"uri": publicEventURI, "cid": publicEventCID}) {
		t.Fatal("rebuild lost source identity or version")
	}
	source := states[0].PublicSource()
	if source == nil || source.URI != publicEventURI || source.CID != publicEventCID {
		t.Fatal("source metadata lost during recovery", source)
	}
	source.URI = "changed by caller"
	if states[0].PublicSource().URI != publicEventURI {
		t.Fatal("caller changed recovered source binding")
	}
}

func TestPublicSourceRequiresPrivateCommittedHistory(t *testing.T) {
	for _, change := range []string{"shared", "later sharing policy", "legacy", "wrong UID", "changed version"} {
		t.Run(change, func(t *testing.T) {
			records := publicSourceRecords(t)
			revision, _ := decodeObject(records[1].Value)
			payload := revision["payload"].(map[string]any)
			event := payload["event"].(map[string]any)
			switch change {
			case "shared":
				records[0] = roots(t)[0]
			case "later sharing policy":
				records = append(records, entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-two", "parent": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}, map[string]any{"did": bob, "role": "viewer"}}}))
			case "legacy":
				delete(payload, "committedAt")
				payload["id"] = "legacy-revision"
			case "wrong UID":
				event["uid"] = "unrelated@example.test"
				payload["id"] = initialRevisionID(space, "policy-one", event, payload["committedAt"].(string))
			case "changed version":
				event["publicSource"].(map[string]any)["cid"] = "bafyreih777777777777777777777777777777777777777777777777774"
			}
			records[1] = entry(t, calendar.RevisionCollection, payload)
			if _, err := recoverInventory(target(alice), records); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid source history returned %v, want ErrInvalid", err)
			}
		})
	}
}

func TestOrdinaryCalendarCreateCannotClaimAPublicSource(t *testing.T) {
	input := map[string]any{"title": "Synthetic", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "publicSource": map[string]any{"uri": publicEventURI, "cid": publicEventCID}}
	if _, err := InitializeAt(target(alice), alice, "request-forged-source", input, time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("ordinary creation claimed a public source")
	}
}

func TestVerifiedLinkedCreateAndRefreshRemainPrivateAndIdempotent(t *testing.T) {
	input := map[string]any{
		"uid": publicEventURI, "title": "Organizer title", "description": "Public description",
		"start": "2030-03-04T15:00:00", "timeZone": "UTC", "duration": "PT1H",
		"showWithoutTime": false, "status": "confirmed", "publicSource": map[string]any{"uri": publicEventURI, "cid": publicEventCID},
	}
	creates, err := InitializeLinkedAt(target(alice), alice, "subscribe-public-event-1", input, time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC))
	if err != nil || len(creates) != 2 {
		t.Fatalf("verified linked create failed: %v", err)
	}
	records := []officialspaces.SourceAuthenticatedRecord{
		{Collection: creates[0].Collection, RKey: creates[0].RKey, Value: creates[0].Value},
		{Collection: creates[1].Collection, RKey: creates[1].RKey, Value: creates[1].Value},
	}
	state, err := recoverInventory(target(alice), records)
	if err != nil || state.PublicSource() == nil || state.PublicSource().URI != publicEventURI {
		t.Fatalf("linked create did not recover: %v", err)
	}
	updated := map[string]any{
		"uid": publicEventURI, "title": "Rescheduled title", "description": "Changed by organizer",
		"start": "2030-03-04T16:00:00", "timeZone": "UTC", "duration": "PT2H",
		"showWithoutTime": false, "status": "confirmed", "publicSource": map[string]any{"uri": publicEventURI, "cid": "bafyreih777777777777777777777777777777777777777777777777774"},
	}
	refresh, err := PrepareLinkedRefresh(state, alice, "refresh-public-event-1", updated, time.Date(2030, 3, 2, 10, 0, 0, 0, time.UTC))
	if err != nil || refresh.RKey == "" {
		t.Fatalf("linked refresh failed: %v", err)
	}
	records = append(records, officialspaces.SourceAuthenticatedRecord{Collection: refresh.Collection, RKey: refresh.RKey, Value: refresh.Value})
	state, err = recoverInventory(target(alice), records)
	if err != nil || state.PublicSource().CID != updated["publicSource"].(map[string]any)["cid"] {
		t.Fatalf("linked refresh did not recover: %v", err)
	}
	var event map[string]any
	_ = json.Unmarshal(state.Event(), &event)
	if event["title"] != "Rescheduled title" || event["start"] != "2030-03-04T16:00:00" {
		t.Fatalf("organizer fields did not refresh: %#v", event)
	}
	if _, err := PrepareLinkedRefresh(state, alice, "refresh-public-event-2", map[string]any{"uid": "at://" + bob + "/community.lexicon.calendar.event/other"}, time.Now()); err == nil {
		t.Fatal("refresh retargeted the linked event")
	}
}

func TestPublicSourceRequiresDIDEventURIAndCID(t *testing.T) {
	for _, source := range []map[string]any{
		{"uri": "at://alice.example/community.lexicon.calendar.event/3m3z2a2b3c4d5", "cid": publicEventCID},
		{"uri": "at://" + bob + "/app.bsky.feed.post/3m3z2a2b3c4d5", "cid": publicEventCID},
		{"uri": publicEventURI + "?version=1", "cid": publicEventCID},
		{"uri": publicEventURI, "cid": "not-a-cid"},
		{"uri": publicEventURI, "cid": publicEventCID, "privateNotes": "must stay separate"},
	} {
		records := publicSourceRecords(t)
		revision, _ := decodeObject(records[1].Value)
		payload := revision["payload"].(map[string]any)
		payload["event"].(map[string]any)["publicSource"] = source
		payload["id"] = initialRevisionID(space, "policy-one", payload["event"], payload["committedAt"].(string))
		records[1] = entry(t, calendar.RevisionCollection, payload)
		if _, err := recoverAccountInventory(target(alice), records); err == nil {
			t.Fatalf("invalid source reference accepted: %v", source)
		}
	}
}

func TestPublicSourceCannotBeRetargetedByAnOrdinaryEdit(t *testing.T) {
	state, err := recoverInventory(target(alice), publicSourceRecords(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, patch := range []map[string]any{
		{"title": "Pretend the organizer changed this"},
		{"publicSource": map[string]any{"uri": "at://" + alice + "/community.lexicon.calendar.event/3m3z2a2b3c4d5", "cid": publicEventCID}},
		{"participants": []any{map[string]any{"did": alice, "status": "accepted"}}},
	} {
		p := map[string]any{"id": "proposal-private-copy", "eventId": "event-one", "base": state.Revision(), "policy": "policy-one", "author": alice, "patch": patch}
		if _, err := acceptWithTimestamp(state, p, "2030-03-02T10:00:00Z"); err == nil {
			t.Fatalf("ordinary edit changed source-owned data: %v", patch)
		}
	}
	// Removing a private copy is local; it must not become a public RSVP.
	p := map[string]any{"id": "proposal-hide-private-copy", "eventId": "event-one", "base": state.Revision(), "policy": "policy-one", "author": alice, "patch": map[string]any{"status": "cancelled"}}
	if _, err := acceptWithTimestamp(state, p, "2030-03-02T10:00:00Z"); err != nil {
		t.Fatalf("owner could not hide their private copy: %v", err)
	}
}
