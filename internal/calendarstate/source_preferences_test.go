package calendarstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const sourceTestActor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

func TestSourcePreferencesDefaultAndAuthenticatedRecovery(t *testing.T) {
	target := sourcePreferenceTarget(sourceTestActor)
	shared := recoverTest(t, roots(t))
	state, err := recoverSourcePreferenceInventory(target, sourceTestActor, nil)
	if err != nil || state.Enabled() != true || len(state.Records()) != 0 {
		t.Fatal("missing source preferences did not default to enabled", state, err)
	}
	creates, err := state.PrepareSourcePreference(sourceTestActor, "first-change-request", state.Revision(), false, time.Unix(1_800_000_000, 0))
	if err != nil || len(creates) != 2 {
		t.Fatal("source preference change not prepared", len(creates), err)
	}
	recovered, err := recoverSourcePreferenceInventory(target, sourceTestActor, sourceTestInventory(target, creates))
	if err != nil || recovered.Enabled() || recovered.Revision() == state.Revision() {
		t.Fatal("authenticated source preference did not recover", recovered, err)
	}
	oldReminder := privateWrite(t, privateState(t, sourceTestActor, shared, nil), shared, "source-test-reminder-0001", "", map[string]any{"color": "blue"}, nil, "2030-03-01T10:00:00Z")
	combined := append(append([]officialspaces.Create{}, creates...), oldReminder...)
	inventory := sourceTestInventory(target, combined)
	if _, err := recoverSourcePreferenceInventory(target, sourceTestActor, inventory); err != nil {
		t.Fatal("recognized reminder history prevented source recovery", err)
	}
	sharedBefore, manifestBefore := shared.Event(), shared.Manifest()
	reminders, err := recoverPersonalInventory(sourcePreferencePersonalTarget(sourceTestActor), inventory, shared, sourceTestActor)
	if err != nil {
		t.Fatal("source records rejected existing reminder history", err)
	}
	properties, err := reminders.Properties(shared, "")
	if err != nil || !strings.Contains(string(properties), `"color":"blue"`) {
		t.Fatal("existing private reminder projection changed", string(properties), err)
	}
	if !bytes.Equal(sharedBefore, shared.Event()) || manifestBefore != shared.Manifest() {
		t.Fatal("source preference changed shared calendar history")
	}
}

func TestSourcePreferencesRequireFixedActorAndRejectTamperedRecords(t *testing.T) {
	target := sourcePreferenceTarget(sourceTestActor)
	initial, err := recoverSourcePreferenceInventory(target, sourceTestActor, nil)
	if err != nil {
		t.Fatal(err)
	}
	creates, err := initial.PrepareSourcePreference(sourceTestActor, "request-cross-actor", initial.Revision(), false, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recoverSourcePreferenceInventory(target, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", nil); !errors.Is(err, ErrAccess) {
		t.Fatal("foreign actor initialized source preference state", err)
	}
	wrong := sourceTestInventory(target, creates)
	wrong[0].Collection = calendar.ProposalCollection
	if _, err := recoverSourcePreferenceInventory(target, sourceTestActor, wrong); err == nil {
		t.Fatal("shared source record was accepted as private preference")
	}
	wrong = sourceTestInventory(target, creates)
	value := map[string]any{}
	if json.Unmarshal(wrong[0].Value, &value) != nil {
		t.Fatal("test fixture invalid")
	}
	payload := value["payload"].(map[string]any)
	payload["actorDid"] = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	wrong[0].Value, _ = json.Marshal(value)
	if _, err := recoverSourcePreferenceInventory(target, sourceTestActor, wrong); err == nil {
		t.Fatal("record for a different source actor was accepted")
	}
}

func TestSourcePreferencesRetryIdentityAndStateConflict(t *testing.T) {
	target := sourcePreferenceTarget(sourceTestActor)
	state, err := recoverSourcePreferenceInventory(target, sourceTestActor, nil)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Unix(1_800_000_000, 0)
	first, err := state.PrepareSourcePreference(sourceTestActor, "request-retry-one", state.Revision(), false, when)
	if err != nil {
		t.Fatal(err)
	}
	afterFirst, err := recoverSourcePreferenceInventory(target, sourceTestActor, sourceTestInventory(target, first))
	if err != nil {
		t.Fatal(err)
	}
	retry, err := afterFirst.PrepareSourcePreference(sourceTestActor, "request-retry-one", state.Revision(), false, when.Add(time.Hour))
	if err != nil || len(retry) != 0 {
		t.Fatal("exact lost-response retry was not idempotent", len(retry), err)
	}
	if _, err := afterFirst.PrepareSourcePreference(sourceTestActor, "request-retry-one", state.Revision(), true, when.Add(time.Hour)); !errors.Is(err, ErrIdentity) {
		t.Fatal("same request ID with changed body was accepted", err)
	}
	second, err := afterFirst.PrepareSourcePreference(sourceTestActor, "request-retry-two", afterFirst.Revision(), true, when.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	combined := append(append([]officialspaces.Create{}, first...), second...)
	latest, err := recoverSourcePreferenceInventory(target, sourceTestActor, sourceTestInventory(target, combined))
	if err != nil || !latest.Enabled() {
		t.Fatal("second source preference revision failed", err)
	}
	oldRetry, err := latest.PrepareSourcePreference(sourceTestActor, "request-retry-one", state.Revision(), false, when.Add(4*time.Minute))
	if err != nil || len(oldRetry) != 0 || !latest.Enabled() {
		t.Fatal("exact retry after a later accepted revision was not acknowledged without reverting current state", len(oldRetry), err)
	}
	if _, err := latest.PrepareSourcePreference(sourceTestActor, "request-stale-request", state.Revision(), false, when.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatal("stale source state token was accepted", err)
	}
	if _, err := latest.PrepareSourcePreference(sourceTestActor, "request-retry-one", state.Revision(), true, when.Add(3*time.Minute)); !errors.Is(err, ErrIdentity) {
		t.Fatal("old request replay with changed input was accepted", err)
	}
}

func TestSourcePreferencesTimestampCannotPrecedeItsParent(t *testing.T) {
	target := sourcePreferenceTarget(sourceTestActor)
	state, err := recoverSourcePreferenceInventory(target, sourceTestActor, nil)
	if err != nil {
		t.Fatal(err)
	}
	parentTime := time.Date(2030, time.March, 1, 10, 0, 1, 0, time.UTC)
	first, err := state.PrepareSourcePreference(sourceTestActor, "timestamp-parent-request", state.Revision(), false, parentTime)
	if err != nil {
		t.Fatal(err)
	}
	state, err = recoverSourcePreferenceInventory(target, sourceTestActor, sourceTestInventory(target, first))
	if err != nil {
		t.Fatal(err)
	}
	second, err := state.PrepareSourcePreference(sourceTestActor, "timestamp-child-request", state.Revision(), true, parentTime.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	inventory := append(append([]officialspaces.Create{}, first...), second...)
	if _, err := recoverSourcePreferenceInventory(target, sourceTestActor, sourceTestInventory(target, inventory)); err != nil {
		t.Fatal("source preference write was not recoverable when local clock moved backwards", err)
	}
	invalidRevision := map[string]any{
		"personalSpace": target.SpaceURI, "actorDid": sourceTestActor, "sourceId": "atmo", "sourceType": sourcePreferenceType,
		"kind": "revision", "requestId": "fractional-stamp-request", "parent": "", "baseState": state.Revision(),
		"height": json.Number("1"), "committedAt": "2030-03-01T10:00:00.1Z", "enabled": true,
	}
	invalidRevision["id"] = "source-revision-" + digest(invalidRevision)
	invalid := sourcePreferenceCreate(invalidRevision)
	if ValidateSourcePreferenceCreate(sourceTestActor, invalid.Collection, invalid.RKey, invalid.Value) == nil {
		t.Fatal("source record accepted a timestamp outside the pinned UTC-seconds format")
	}
}

func sourcePreferenceTarget(actor string) officialspaces.Target {
	return officialspaces.Target{Origin: "https://spaces.example", SpaceURI: "at://" + actor + "/space/" + calendar.PersonalSpaceType + "/private", RepoDID: actor, Epoch: officialspaces.CalendarPersonalSourcesPinnedEpoch}
}

func sourcePreferencePersonalTarget(actor string) officialspaces.Target {
	target := sourcePreferenceTarget(actor)
	target.Epoch = officialspaces.CalendarPersonalPinnedEpoch
	return target
}

func sourceTestInventory(target officialspaces.Target, creates []officialspaces.Create) []officialspaces.SourceAuthenticatedRecord {
	result := make([]officialspaces.SourceAuthenticatedRecord, 0, len(creates))
	for _, create := range creates {
		result = append(result, officialspaces.SourceAuthenticatedRecord{Collection: create.Collection, RKey: create.RKey, Value: append(json.RawMessage(nil), create.Value...)})
	}
	return result
}
