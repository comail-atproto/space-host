package calendarstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func personalTarget(actor string) officialspaces.Target {
	return officialspaces.Target{Origin: "https://pds.example", SpaceURI: "at://" + actor + "/space/" + calendar.PersonalSpaceType + "/private", RepoDID: actor, Epoch: officialspaces.CalendarPersonalPinnedEpoch}
}

func privateState(t *testing.T, actor string, shared *State, records []officialspaces.SourceAuthenticatedRecord) *PersonalState {
	t.Helper()
	s, err := recoverPersonalInventory(personalTarget(actor), records, shared, actor)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func privateWrite(t *testing.T, state *PersonalState, shared *State, id, recurrence string, patch map[string]any, inherit []string, stamp string) []officialspaces.Create {
	t.Helper()
	now, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		t.Fatal(err)
	}
	c, err := PreparePersonal(state, shared, id, recurrence, raw(t, patch), inherit, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 2 {
		t.Fatal("Private edit must atomically create its revision and request claim")
	}
	for _, record := range c {
		if record.Collection != calendar.PersonalPropertiesCollection || ValidatePersonalCreate(state.target.RepoDID, record.Collection, record.RKey, record.Value) != nil {
			t.Fatal("Unvalidated private record")
		}
	}
	return c
}

func privateAppend(records []officialspaces.SourceAuthenticatedRecord, creates []officialspaces.Create) []officialspaces.SourceAuthenticatedRecord {
	result := append([]officialspaces.SourceAuthenticatedRecord{}, records...)
	for _, create := range creates {
		result = appended(result, create)
	}
	return result
}

func privateProperties(t *testing.T, state *PersonalState, shared *State, recurrence string) map[string]any {
	t.Helper()
	value, err := state.Properties(shared, recurrence)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := decodeObject(value)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestPersonalPropertiesRecoverConcurrentFieldsAndKeepActorDefaults(t *testing.T) {
	shared := recoverTest(t, roots(t))
	eventBefore, manifestBefore, metadataBefore := shared.Event(), shared.Manifest(), shared.EventMetadata()
	empty := privateState(t, alice, shared, nil)
	color := privateWrite(t, empty, shared, "private-color-0001", "", map[string]any{"color": "#112233"}, nil, "2030-03-01T10:00:00Z")
	busy := privateWrite(t, empty, shared, "private-freebusy-0001", "", map[string]any{"freeBusyStatus": "free", "keywords": map[string]any{"synthetic": true}}, nil, "2030-03-01T09:00:00Z")
	records := privateAppend(privateAppend(nil, color), busy)
	state := privateState(t, alice, shared, records)
	properties := privateProperties(t, state, shared, "")
	if properties["color"] != "#112233" || properties["freeBusyStatus"] != "free" || !same(properties["keywords"], map[string]any{"synthetic": true}) {
		t.Fatal("Concurrent private fields were lost")
	}
	slices.Reverse(records)
	if !same(privateProperties(t, privateState(t, alice, shared, records), shared, ""), properties) {
		t.Fatal("Recovery depended on CAR record order")
	}
	bobState := privateState(t, bob, shared, nil)
	defaults := privateProperties(t, bobState, shared, "")
	if defaults["color"] != nil || defaults["keywords"] != nil || defaults["freeBusyStatus"] != "busy" || defaults["useDefaultAlerts"] != false || defaults["alerts"] != nil {
		t.Fatal("Another actor inherited private settings")
	}
	if !bytes.Equal(eventBefore, shared.Event()) || manifestBefore != shared.Manifest() || metadataBefore != shared.EventMetadata() {
		t.Fatal("Private write mutated shared event history or sequence")
	}
	properties["color"] = "green"
	if privateProperties(t, state, shared, "")["color"] != "#112233" {
		t.Fatal("Private accessor exposed mutable state")
	}
}

func TestPersonalOccurrenceResetAndInheritanceSurviveBaseEdits(t *testing.T) {
	shared := recoverTest(t, roots(t))
	recurrence := "2030-03-18T10:00:00"
	records := privateAppend(nil, privateWrite(t, privateState(t, alice, shared, nil), shared, "private-base-0001", "", map[string]any{"color": "red", "useDefaultAlerts": true}, nil, "2030-03-01T10:00:00Z"))
	records = privateAppend(records, privateWrite(t, privateState(t, alice, shared, records), shared, "private-override-0001", recurrence, map[string]any{"color": nil, "useDefaultAlerts": false}, nil, "2030-03-01T10:01:00Z"))
	state := privateState(t, alice, shared, records)
	if p := privateProperties(t, state, shared, recurrence); p["color"] != nil || p["useDefaultAlerts"] != false {
		t.Fatal("Explicit occurrence reset inherited base settings")
	}
	records = privateAppend(records, privateWrite(t, state, shared, "private-base-0002", "", map[string]any{"color": "blue", "freeBusyStatus": "free"}, nil, "2030-03-01T10:02:00Z"))
	state = privateState(t, alice, shared, records)
	if p := privateProperties(t, state, shared, recurrence); p["color"] != nil || p["freeBusyStatus"] != "free" {
		t.Fatal("Occurrence reset or unspecified-field inheritance was lost")
	}
	records = privateAppend(records, privateWrite(t, state, shared, "private-inherit-0001", recurrence, map[string]any{}, []string{"color", "useDefaultAlerts"}, "2030-03-01T10:03:00Z"))
	state = privateState(t, alice, shared, records)
	if p := privateProperties(t, state, shared, recurrence); p["color"] != "blue" || p["useDefaultAlerts"] != true {
		t.Fatal("Removing an override did not restore current base values")
	}
	if !bytes.Equal(state.Overrides(shared), []byte(`{}`)) {
		t.Fatal("Empty occurrence override was retained")
	}
	if _, err := PreparePersonal(state, shared, "private-excluded-0001", "2030-03-11T10:00:00", raw(t, map[string]any{"color": "red"}), nil, time.Now()); !errors.Is(err, ErrCancelled) {
		t.Fatal("Excluded occurrence accepted a private edit", err)
	}
}

func TestPersonalRetryKeepsOriginalBytesAndRejectsChangedIdentity(t *testing.T) {
	shared := recoverTest(t, roots(t))
	initial := privateWrite(t, privateState(t, alice, shared, nil), shared, "private-retry-0001", "", map[string]any{"color": "red"}, nil, "2030-03-01T10:00:00Z")
	records := privateAppend(nil, initial)
	records = privateAppend(records, privateWrite(t, privateState(t, alice, shared, records), shared, "private-other-0001", "", map[string]any{"freeBusyStatus": "free"}, nil, "2030-03-01T10:01:00Z"))
	retry := privateWrite(t, privateState(t, alice, shared, records), shared, "private-retry-0001", "", map[string]any{"color": "red"}, nil, "2030-03-02T10:00:00Z")
	for i := range initial {
		if initial[i].RKey != retry[i].RKey || !bytes.Equal(initial[i].Value, retry[i].Value) {
			t.Fatal("Retry changed parents, record bytes or timestamp")
		}
	}
	if _, err := PreparePersonal(privateState(t, alice, shared, records), shared, "private-retry-0001", "", raw(t, map[string]any{"color": "blue"}), nil, time.Now()); !errors.Is(err, ErrIdentity) {
		t.Fatal("Changed retry reused a request claim", err)
	}
	if _, err := recoverPersonalInventory(personalTarget(alice), records[1:], shared, alice); err == nil {
		t.Fatal("Missing revision was accepted")
	}
	if _, err := recoverPersonalInventory(personalTarget(alice), records[:1], shared, alice); err == nil {
		t.Fatal("Missing operation claim was accepted")
	}
}

func TestPersonalSourceAndSharedAuthorityCannotBeSubstituted(t *testing.T) {
	shared := recoverTest(t, roots(t))
	records := privateAppend(nil, privateWrite(t, privateState(t, alice, shared, nil), shared, "private-boundary-0001", "", map[string]any{"color": "red"}, nil, "2030-03-01T10:00:00Z"))
	for _, actor := range []string{bob, outsider} {
		if _, err := recoverPersonalInventory(personalTarget(actor), records, shared, actor); err == nil {
			t.Fatal("Another actor adopted private history")
		}
	}
	if _, err := recoverPersonalInventory(target(alice), records, shared, alice); err == nil {
		t.Fatal("Shared audience adopted private history")
	}
	if _, err := RecoverPersonal(nil, shared, alice); err == nil {
		t.Fatal("Absent authenticated source granted private state")
	}
	if _, err := RecoverPersonal(&officialspaces.SourceAuthenticatedRepository{}, shared, alice); err == nil {
		t.Fatal("Forged source capability granted private state")
	}
	if _, err := BeginPersonal(nil, shared, alice); err == nil {
		t.Fatal("Missing empty-source capability accepted")
	}
	if _, err := BeginPersonal(&officialspaces.EmptyPersonalSource{}, shared, alice); err == nil {
		t.Fatal("Forged empty-source capability accepted")
	}
	removed := roots(t)
	payload, _ := decodeObject(removed[0].Value)
	payload["payload"].(map[string]any)["members"] = []any{map[string]any{"did": alice, "role": "owner"}}
	removed[0].Value = raw(t, payload)
	bobState := privateState(t, bob, shared, nil)
	if _, err := bobState.Properties(recoverTest(t, removed), ""); !errors.Is(err, ErrAccess) {
		t.Fatal("Removed member retained private application access")
	}
	if _, err := (&PersonalState{}).Properties(shared, ""); err == nil {
		t.Fatal("Empty state granted private access")
	}
}

func TestPersonalCausalMergeIgnoresClockForConflictOrder(t *testing.T) {
	shared := recoverTest(t, roots(t))
	empty := privateState(t, alice, shared, nil)
	a := privateWrite(t, empty, shared, "private-conflict-a", "", map[string]any{"color": "red"}, nil, "2030-03-01T12:00:00Z")
	b := privateWrite(t, empty, shared, "private-conflict-b", "", map[string]any{"color": "blue"}, nil, "2030-03-01T10:00:00Z")
	records := privateAppend(privateAppend(nil, a), b)
	state := privateState(t, alice, shared, records)
	if privateProperties(t, state, shared, "")["color"] != "blue" {
		t.Fatal("Concurrent tie did not use stable request identity")
	}
	for hour := 1; hour <= 5; hour++ {
		later, err := PreparePersonal(empty, shared, "private-conflict-a", "", raw(t, map[string]any{"color": "red"}), nil, time.Date(2030, 3, 2, hour, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		if privateProperties(t, privateState(t, alice, shared, privateAppend(privateAppend(nil, later), b)), shared, "")["color"] != "blue" {
			t.Fatal("Wall-clock metadata affected concurrent property choice")
		}
	}
	reversed := append([]officialspaces.SourceAuthenticatedRecord(nil), records...)
	slices.Reverse(reversed)
	if !same(privateProperties(t, state, shared, ""), privateProperties(t, privateState(t, alice, shared, reversed), shared, "")) {
		t.Fatal("Concurrent same-field conflict did not resolve deterministically")
	}
	c := privateWrite(t, state, shared, "private-conflict-observed", "", map[string]any{"color": "green"}, nil, "2030-03-01T09:00:00Z")
	state = privateState(t, alice, shared, privateAppend(records, c))
	if privateProperties(t, state, shared, "")["color"] != "green" {
		t.Fatal("Observed write lost to wall-clock ordering")
	}
	metadata, err := state.Metadata(shared)
	if err != nil || metadata.UpdatedAt != "2030-03-01T12:00:00Z" || metadata.Sequence != shared.EventMetadata().Sequence {
		t.Fatal("Private timestamp went backwards or changed shared sequence", err, metadata)
	}
	if len(state.heads) != 1 {
		t.Fatal("Observed edit did not join concurrent heads")
	}
}

func TestPersonalPatchRejectsSharedFieldsAndMalformedPrivateValues(t *testing.T) {
	shared := recoverTest(t, roots(t))
	state := privateState(t, alice, shared, nil)
	for _, patch := range []string{`{}`, `{"title":"leak"}`, `{"participants":[]}`, `{"color":"red","color":"blue"}`, `{"keywords":{"synthetic":false}}`, `{"freeBusyStatus":"secret"}`, `{"useDefaultAlerts":1}`, `{"alerts":{"one":{"trigger":{"@type":"AbsoluteTrigger","when":"invalid"}}}}`, `{"alerts":{"one":{"trigger":{"offset":"-PT0S"},"action":"invoke"}}}`, `{"alerts":{"one":{"trigger":{"@type":null,"offset":"-PT15M"}}}}`} {
		if _, err := PreparePersonal(state, shared, "private-invalid-0001", "", json.RawMessage(patch), nil, time.Now()); err == nil {
			t.Fatal("Malformed/shared property accepted", patch)
		}
	}
	valid := map[string]any{"alerts": map[string]any{"one": map[string]any{"@type": "Alert", "action": "display", "trigger": map[string]any{"@type": "OffsetTrigger", "offset": "-PT15M"}}}}
	privateWrite(t, state, shared, "private-alert-0001", "", valid, nil, "2030-03-01T10:00:00Z")
	for _, inheritance := range [][]string{{"color"}, {"title"}, {"color", "color"}} {
		if _, err := PreparePersonal(state, shared, "private-invalid-0002", "", raw(t, map[string]any{"color": "red"}), inheritance, time.Now()); err == nil {
			t.Fatal("Base/overlapping/duplicate inheritance accepted")
		}
	}
	for _, inheritance := range [][]string{{"title"}, {"color", "color"}, {"color"}} {
		if _, err := PreparePersonal(state, shared, "private-invalid-0003", "2030-03-18T10:00:00", raw(t, map[string]any{"color": "red"}), inheritance, time.Now()); err == nil {
			t.Fatal("Invalid occurrence inheritance accepted")
		}
	}
}

func TestPersonalContentCommitmentsAndCausalParentsRejectIncompleteHistory(t *testing.T) {
	shared := recoverTest(t, roots(t))
	first := privateWrite(t, privateState(t, alice, shared, nil), shared, "private-content-0001", "", map[string]any{"color": "red"}, nil, "2030-03-01T10:00:00Z")
	records := privateAppend(nil, first)
	second := privateWrite(t, privateState(t, alice, shared, records), shared, "private-content-0002", "", map[string]any{"color": "blue"}, nil, "2030-03-01T10:01:00Z")
	all := privateAppend(records, second)
	for _, changed := range []int{0, 1, 2, 3} {
		bad := append([]officialspaces.SourceAuthenticatedRecord(nil), all...)
		value, err := decodeObject(bad[changed].Value)
		if err != nil {
			t.Fatal(err)
		}
		p := value["payload"].(map[string]any)
		if p["kind"] == "revision" {
			p["committedAt"] = "2030-03-02T10:00:00Z"
		} else {
			p["requestDigest"] = digest("substitution")
		}
		bad[changed].Value = raw(t, value)
		if _, err := recoverPersonalInventory(personalTarget(alice), bad, shared, alice); err == nil {
			t.Fatal("Substituted history content accepted", changed)
		}
	}
	if _, err := recoverPersonalInventory(personalTarget(alice), all[2:], shared, alice); err == nil {
		t.Fatal("Missing causal ancestors accepted")
	}
	if _, err := recoverPersonalInventory(personalTarget(alice), append(all, all[0]), shared, alice); err == nil {
		t.Fatal("Duplicated record accepted")
	}
	metadata, err := privateState(t, alice, shared, all).Metadata(shared)
	if err != nil || metadata.UpdatedAt != "2030-03-01T10:01:00Z" {
		t.Fatal("Private timestamp not recovered")
	}
	current := recoverTest(t, roots(t))
	current.revisions[len(current.revisions)-1]["committedAt"] = "2030-03-03T10:00:00Z"
	metadata, err = privateState(t, alice, shared, all).Metadata(current)
	if err != nil || metadata.UpdatedAt != "2030-03-03T10:00:00Z" {
		t.Fatal("Later shared timestamp did not supersede private timestamp")
	}
}

func TestPersonalRevisionTracksPrivateHistoryWithoutChangingSharedState(t *testing.T) {
	shared := recoverTest(t, roots(t))
	empty := privateState(t, alice, shared, nil)
	first := empty.Revision()
	if first == "" || first != privateState(t, alice, shared, nil).Revision() || first == privateState(t, bob, shared, nil).Revision() {
		t.Fatal("private revision is unstable or crosses actors")
	}
	creates := privateWrite(t, empty, shared, "private-state-request", "", map[string]any{"color": "red"}, nil, "2030-03-01T10:00:00Z")
	records := privateAppend(nil, creates)
	updated := privateState(t, alice, shared, records)
	if updated.Revision() == first || updated.Revision() != privateState(t, alice, shared, records).Revision() {
		t.Fatal("private history did not change its stable revision")
	}
	var zero PersonalState
	if zero.Revision() != "" {
		t.Fatal("uninitialized private state has a revision")
	}
}

func TestPersonalOverridesFollowCurrentSharedScheduleWithoutErasingHistory(t *testing.T) {
	sharedRecords := roots(t)
	shared := recoverTest(t, sharedRecords)
	stamp := "2030-03-18T10:00:00"
	records := privateAppend(nil, privateWrite(t, privateState(t, alice, shared, nil), shared, "private-stale-0001", stamp, map[string]any{"color": "red"}, nil, "2030-03-01T10:00:00Z"))
	original := privateState(t, alice, shared, records)
	revision := original.Revision()
	for _, tc := range []struct {
		name  string
		patch map[string]any
	}{
		{"shorter rule", map[string]any{"recurrenceRules": []any{map[string]any{"frequency": "weekly", "count": 2}}}},
		{"shifted start", map[string]any{"start": "2030-03-04T11:00:00"}},
		{"excluded instance", map[string]any{"recurrenceOverrides": map[string]any{stamp: map[string]any{"excluded": true}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changedRecords := appended(sharedRecords, acceptTest(t, shared, proposed(t, "shared-schedule-change", alice, tc.patch)))
			changed := recoverTest(t, changedRecords)
			personal := privateState(t, alice, changed, records)
			if got := personal.Overrides(changed); !bytes.Equal(got, []byte(`{}`)) {
				t.Fatalf("stale private override became an extra occurrence: %s", got)
			}
			if personal.Revision() != revision {
				t.Fatal("Filtering changed accepted private history")
			}
			restored := privateState(t, alice, shared, records)
			if got := restored.Overrides(shared); !bytes.Contains(got, []byte(stamp)) {
				t.Fatal("Private override did not return with its original shared occurrence")
			}
		})
	}
}

func TestPersonalAlertAcknowledgementAndSnoozeRelationsSurviveRecovery(t *testing.T) {
	shared := recoverTest(t, roots(t))
	for _, stamp := range []string{"2030-03-01T10:00:00.123Z", "2030-03-01T10:00:00.123456789Z"} {
		t.Run(stamp, func(t *testing.T) {
			alerts := map[string]any{
				"original": map[string]any{"@type": "Alert", "trigger": map[string]any{"@type": "OffsetTrigger", "offset": "-PT15M"}, "acknowledged": stamp},
				"snoozed":  map[string]any{"@type": "Alert", "trigger": map[string]any{"@type": "AbsoluteTrigger", "when": stamp}, "relatedTo": map[string]any{"original": map[string]any{"@type": "Relation", "relation": map[string]any{"snooze": true}}}},
			}
			creates := privateWrite(t, privateState(t, alice, shared, nil), shared, "private-acknowledgement", "", map[string]any{"alerts": alerts}, nil, "2030-03-01T11:00:00Z")
			recovered := privateState(t, alice, shared, privateAppend(nil, creates))
			if !same(privateProperties(t, recovered, shared, "")["alerts"], alerts) {
				t.Fatal("Acknowledgement precision or snooze relation was lost")
			}
		})
	}
}

func TestPersonalAlertsRejectMalformedAcknowledgementsAndRelations(t *testing.T) {
	for _, stamp := range []string{"2030-02-30T10:00:00.123Z", "2030-03-01T10:00:00.123+00:00", "2030-03-01T10:00:00.Z", "2030-03-01T10:00:00.1234567890Z"} {
		alert := map[string]any{"trigger": map[string]any{"@type": "OffsetTrigger", "offset": "-PT10M"}, "acknowledged": stamp}
		if err := validatePersonalAlerts(map[string]any{"one": alert}); !errors.Is(err, ErrInvalid) {
			t.Fatal("malformed acknowledgement accepted", stamp)
		}
	}
	for _, relation := range []any{map[string]any{"@type": "Other"}, map[string]any{"relation": map[string]any{"snooze": false}}, map[string]any{"unknown": true}, "parent"} {
		alert := map[string]any{"trigger": map[string]any{"@type": "OffsetTrigger", "offset": "-PT10M"}, "relatedTo": map[string]any{"original": relation}}
		if err := validatePersonalAlerts(map[string]any{"one": alert}); !errors.Is(err, ErrInvalid) {
			t.Fatal("malformed relation accepted", relation)
		}
	}
}
