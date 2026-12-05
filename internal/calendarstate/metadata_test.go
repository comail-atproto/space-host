package calendarstate

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestCalendarRevisionCommitTimestampShape(t *testing.T) {
	payload, err := decodeObject(roots(t)[1].Value)
	if err != nil {
		t.Fatal(err)
	}
	revision := payload["payload"].(map[string]any)
	if err := validateRevision(revision); err != nil {
		t.Fatal("legacy revision was rejected", err)
	}
	revision["id"] = "revision-v2-" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name  string
		value any
		valid bool
	}{
		{"UTC timestamp", "2026-10-09T03:00:00Z", true},
		{"offset", "2026-10-09T03:00:00+01:00", false},
		{"malformed", "2026-13-09T03:00:00Z", false},
		{"non-string", 42, false},
		{"null", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			revision["committedAt"] = tc.value
			if got := validateRevision(revision) == nil; got != tc.valid {
				t.Fatalf("timestamp accepted=%v want=%v", got, tc.valid)
			}
		})
	}
}

func TestCalendarMetadataSurvivesRecoveryAndAcceptedRetry(t *testing.T) {
	input := map[string]any{"title": "Synthetic meeting", "description": "", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false}
	created, err := InitializeAt(target(alice), alice, "request-metadata-0001", input, time.Date(2026, 10, 9, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	records := make([]officialspaces.SourceAuthenticatedRecord, 0, len(created))
	for _, record := range created {
		records = append(records, officialspaces.SourceAuthenticatedRecord{Collection: record.Collection, RKey: record.RKey, Value: record.Value})
	}
	state := recoverTest(t, records)
	if metadata := state.EventMetadata(); metadata.CreatedAt != "2026-10-09T03:00:00Z" || metadata.UpdatedAt != metadata.CreatedAt || metadata.Sequence != 0 {
		t.Fatalf("new event metadata incorrect: %+v", metadata)
	}
	p := map[string]any{"id": "proposal-metadata-edit", "eventId": event(t, state)["id"], "base": state.Revision(), "policy": state.PolicyID(), "author": alice, "patch": map[string]any{"title": "Edited meeting"}}
	accepted, err := acceptWithTimestamp(state, p, "2026-10-09T03:02:00Z")
	if err != nil {
		t.Fatal(err)
	}
	records = appended(records, accepted)
	rebuilt := recoverTest(t, records)
	if metadata := rebuilt.EventMetadata(); metadata.CreatedAt != "2026-10-09T03:00:00Z" || metadata.UpdatedAt != "2026-10-09T03:02:00Z" || metadata.Sequence != 1 {
		t.Fatalf("accepted metadata was not recovered: %+v", metadata)
	}
	retried, err := acceptWithTimestamp(rebuilt, p, "2026-10-09T04:00:00Z")
	if err != nil || retried.RKey != accepted.RKey || !bytes.Equal(retried.Value, accepted.Value) {
		t.Fatal("accepted retry changed the timestamp, sequence or revision bytes")
	}
	noop := map[string]any{"id": "proposal-metadata-noop", "eventId": event(t, rebuilt)["id"], "base": rebuilt.Revision(), "policy": rebuilt.PolicyID(), "author": alice, "patch": map[string]any{"title": "Edited meeting"}}
	unchanged, err := acceptWithTimestamp(rebuilt, noop, "2026-10-09T03:03:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if metadata := recoverTest(t, appended(records, unchanged)).EventMetadata(); metadata.Sequence != 1 || metadata.UpdatedAt != "2026-10-09T03:02:00Z" {
		t.Fatalf("no-op changed content sequence or lost commit time: %+v", metadata)
	}
	for _, changed := range []int{1, len(records) - 1} {
		t.Run(map[int]string{1: "root", len(records) - 1: "accepted"}[changed], func(t *testing.T) {
			for _, strip := range []bool{false, true} {
				copyRecords := append([]officialspaces.SourceAuthenticatedRecord{}, records...)
				value, err := decodeObject(copyRecords[changed].Value)
				if err != nil {
					t.Fatal(err)
				}
				revision := value["payload"].(map[string]any)
				if strip {
					delete(revision, "committedAt")
				} else {
					revision["committedAt"] = "2026-10-09T05:00:00Z"
				}
				copyRecords[changed].Value = raw(t, value)
				if _, err := recoverInventory(target(alice), copyRecords); err == nil {
					t.Fatalf("changed timestamp accepted under unchanged identity (strip=%v)", strip)
				}
			}
		})
	}
	legacy := recoverTest(t, roots(t)).EventMetadata()
	if legacy.CreatedAt != "" || legacy.UpdatedAt != "" {
		t.Fatal("legacy source acquired invented timestamps")
	}
}

func TestCalendarCommitTimesDoNotRegressAfterClockChanges(t *testing.T) {
	input := map[string]any{"title": "Synthetic meeting", "description": "", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false}
	created, err := InitializeAt(target(alice), alice, "request-clock-0001", input, time.Date(2026, 10, 9, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	records := []officialspaces.SourceAuthenticatedRecord{}
	for _, record := range created {
		records = append(records, officialspaces.SourceAuthenticatedRecord{Collection: record.Collection, RKey: record.RKey, Value: record.Value})
	}
	state := recoverTest(t, records)
	var last officialspaces.Create
	var proposed map[string]any
	for i, stamp := range []string{"2026-10-09T03:02:00Z", "2026-10-09T03:03:00Z", "2026-10-09T02:59:00Z"} {
		patch := map[string]any{"title": "Edited meeting"}
		if i == 2 {
			patch = map[string]any{"description": "Edited after the clock moved backward"}
		}
		proposed = map[string]any{"id": "proposal-clock-" + string(rune('a'+i)), "eventId": event(t, state)["id"], "base": state.Revision(), "policy": state.PolicyID(), "author": alice, "patch": patch}
		last, err = acceptWithTimestamp(state, proposed, stamp)
		if err != nil {
			t.Fatal(err)
		}
		records = appended(records, last)
		previous := state.EventMetadata()
		state = recoverTest(t, records)
		metadata := state.EventMetadata()
		if metadata.UpdatedAt < metadata.CreatedAt || metadata.UpdatedAt < previous.UpdatedAt {
			t.Fatal("clock rollback regressed recorded event metadata", metadata)
		}
	}
	if metadata := state.EventMetadata(); metadata.UpdatedAt != "2026-10-09T03:03:00Z" || metadata.Sequence != 2 {
		t.Fatal("new event change did not retain the latest owner time", metadata)
	}
	retried, err := acceptWithTimestamp(state, proposed, "2026-10-09T02:00:00Z")
	if err != nil || !bytes.Equal(retried.Value, last.Value) || retried.RKey != last.RKey {
		t.Fatal("clock rollback changed already accepted revision bytes")
	}
}
