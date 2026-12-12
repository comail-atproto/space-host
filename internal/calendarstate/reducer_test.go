package calendarstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const alice = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
const bob = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
const outsider = "did:plc:cccccccccccccccccccccccc"
const space = "at://" + alice + "/space/" + calendar.SpaceType + "/shared"

func raw(t *testing.T, value any) json.RawMessage {
	t.Helper()
	b, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func entry(t *testing.T, collection string, payload map[string]any) officialspaces.SourceAuthenticatedRecord {
	t.Helper()
	return officialspaces.SourceAuthenticatedRecord{Collection: collection, RKey: payload["id"].(string), Value: raw(t, map[string]any{"$type": collection, "payload": payload})}
}
func roots(t *testing.T) []officialspaces.SourceAuthenticatedRecord {
	return []officialspaces.SourceAuthenticatedRecord{
		entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}, map[string]any{"did": bob, "role": "editor"}}}),
		entry(t, calendar.RevisionCollection, map[string]any{"id": "revision-one", "policy": "policy-one", "accepted": []any{}, "event": map[string]any{"id": "event-one", "uid": "event-one@example.test", "title": "Synthetic meeting", "description": "Invented", "start": "2030-03-04T10:00:00", "timeZone": "America/New_York", "duration": "PT1H", "showWithoutTime": false, "status": "confirmed", "recurrenceRules": []any{map[string]any{"frequency": "weekly", "count": 3}}, "recurrenceOverrides": map[string]any{"2030-03-11T10:00:00": map[string]any{"excluded": true}}}})}
}
func target(repo string) officialspaces.Target {
	return officialspaces.Target{Origin: "https://pds.example", SpaceURI: space, RepoDID: repo, Epoch: officialspaces.CalendarPinnedEpoch}
}
func recoverTest(t *testing.T, records []officialspaces.SourceAuthenticatedRecord) *State {
	t.Helper()
	s, e := recoverInventory(target(alice), records)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func proposed(t *testing.T, id, author string, patch map[string]any) map[string]any {
	t.Helper()
	v, e := decodeObject(raw(t, map[string]any{"id": id, "author": author, "eventId": "event-one", "base": "revision-one", "policy": "policy-one", "patch": patch}))
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func acceptTest(t *testing.T, s *State, p map[string]any) officialspaces.Create {
	t.Helper()
	c, e := accept(s, p)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func appended(records []officialspaces.SourceAuthenticatedRecord, c officialspaces.Create) []officialspaces.SourceAuthenticatedRecord {
	return append(append([]officialspaces.SourceAuthenticatedRecord{}, records...), officialspaces.SourceAuthenticatedRecord{Collection: c.Collection, RKey: c.RKey, Value: c.Value})
}
func event(t *testing.T, s *State) map[string]any {
	t.Helper()
	v, e := decodeObject(s.Event())
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func TestConcurrentMergeRebuildAndRetry(t *testing.T) {
	records := roots(t)
	firstProposal := proposed(t, "first", bob, map[string]any{"title": "Changed <synthetic> ☃\u2028 title"})
	first := acceptTest(t, recoverTest(t, records), firstProposal)
	records = appended(records, first)
	second := acceptTest(t, recoverTest(t, records), proposed(t, "second", alice, map[string]any{"description": "Concurrent description"}))
	records = appended(records, second)
	s := recoverTest(t, records)
	if event(t, s)["title"] != "Changed <synthetic> ☃\u2028 title" || event(t, s)["description"] != "Concurrent description" {
		t.Fatal("independent edits did not merge")
	}
	retry := acceptTest(t, s, firstProposal)
	if retry.RKey != first.RKey || string(retry.Value) != string(first.Value) {
		t.Fatal("retry changed revision")
	}
	firstProposal["patch"] = map[string]any{"title": "Different"}
	if _, e := accept(s, firstProposal); !errors.Is(e, ErrIdentity) {
		t.Fatalf("reused retry: %v", e)
	}
	for i, j := 0, len(records)-1; i < j; i, j = i+1, j-1 {
		records[i], records[j] = records[j], records[i]
	}
	if s.Manifest() != recoverTest(t, records).Manifest() {
		t.Fatal("record order changes state")
	}
	copy := s.Event()
	copy[0] = '!'
	if !json.Valid(s.Event()) {
		t.Fatal("mutable event escaped")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", s, s), "Synthetic") {
		t.Fatal("state formatting leaks event")
	}
}

func TestAcceptedProposalCanBeMatchedAfterMemberRecordChanges(t *testing.T) {
	records := roots(t)
	proposal := proposed(t, "request-one", bob, map[string]any{"title": "Accepted"})
	accepted := acceptTest(t, recoverTest(t, records), proposal)
	state := recoverTest(t, appended(records, accepted))
	if _, ok := state.AcceptedProposal("missing"); ok {
		t.Fatal("missing proposal reported accepted")
	}
	value, ok := state.AcceptedProposal("request-one")
	if !ok {
		t.Fatal("accepted proposal not recoverable from owner history")
	}
	var got map[string]any
	if json.Unmarshal(value, &got) != nil || got["author"] != bob || got["patch"].(map[string]any)["title"] != "Accepted" {
		t.Fatal("accepted proposal contents changed")
	}
	value[0] = '!'
	second, ok := state.AcceptedProposal("request-one")
	if !ok || !json.Valid(second) {
		t.Fatal("accepted proposal accessor returned mutable state")
	}
}

func TestInitializeCreatesDeterministicOwnerOnlyCalendarRoot(t *testing.T) {
	input := map[string]any{
		"title": "First synthetic meeting", "description": "",
		"start": "2030-03-04T10:00:00", "timeZone": "America/New_York",
		"duration": "PT1H", "showWithoutTime": false,
		"recurrenceRules": []any{map[string]any{"frequency": "weekly", "count": json.Number("4")}},
	}
	first, err := Initialize(target(alice), alice, "request-initial-event", input)
	if err != nil || len(first) != 2 || first[0].Collection != calendar.PolicyCollection || first[1].Collection != calendar.RevisionCollection {
		t.Fatalf("initial records = %#v, err=%v", first, err)
	}
	second, err := Initialize(target(alice), alice, "request-initial-event", input)
	if err != nil || first[0].RKey != second[0].RKey || first[1].RKey != second[1].RKey || string(first[0].Value) != string(second[0].Value) || string(first[1].Value) != string(second[1].Value) {
		t.Fatal("initial request retry was not deterministic")
	}
	records := []officialspaces.SourceAuthenticatedRecord{
		{Collection: first[0].Collection, RKey: first[0].RKey, Value: first[0].Value},
		{Collection: first[1].Collection, RKey: first[1].RKey, Value: first[1].Value},
	}
	state, err := recoverInventory(target(alice), records)
	if err != nil || state.Event() == nil || state.PolicyID() != first[0].RKey || len(state.Members()) != 1 || state.Members()[0] != (Member{DID: alice, Role: "owner"}) {
		t.Fatal("initialized root was not a valid owner-only state")
	}
	for _, invalid := range []map[string]any{
		{"title": "missing zone", "description": "", "start": "2030-03-04T10:00:00", "duration": "PT1H", "showWithoutTime": false},
		{"title": "forged participant", "description": "", "start": "2030-03-04T10:00:00", "timeZone": "America/New_York", "duration": "PT1H", "showWithoutTime": false, "participants": []any{map[string]any{"did": outsider, "status": "accepted"}}},
	} {
		if _, err := Initialize(target(alice), alice, "request-initial-event", invalid); err == nil {
			t.Fatal("invalid initial event accepted")
		}
	}
}

func TestInitialRevisionIdentityDistinguishesCreateRetryAcrossEdits(t *testing.T) {
	input := map[string]any{
		"title": "Initial synthetic meeting", "description": "",
		"start": "2030-03-04T10:00:00", "timeZone": "America/New_York",
		"duration": "PT1H", "showWithoutTime": false,
	}
	creates, err := Initialize(target(alice), alice, "request-create-retry-0001", input)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := Initialize(target(alice), alice, "request-create-retry-0001", input)
	if err != nil || retry[1].RKey != creates[1].RKey {
		t.Fatalf("same create request changed initial revision: retry=%#v err=%v", retry, err)
	}
	changed := map[string]any{
		"title": "Different synthetic meeting", "description": "",
		"start": "2030-03-04T10:00:00", "timeZone": "America/New_York",
		"duration": "PT1H", "showWithoutTime": false,
	}
	reused, err := Initialize(target(alice), alice, "request-create-retry-0001", changed)
	if err != nil || reused[1].RKey == creates[1].RKey {
		t.Fatalf("changed create body reused the initial revision: reused=%#v err=%v", reused, err)
	}

	records := []officialspaces.SourceAuthenticatedRecord{
		{Collection: creates[0].Collection, RKey: creates[0].RKey, Value: creates[0].Value},
		{Collection: creates[1].Collection, RKey: creates[1].RKey, Value: creates[1].Value},
	}
	state := recoverTest(t, records)
	if got := state.InitialRevision(); got != creates[1].RKey {
		t.Fatalf("initial revision = %q, want %q", got, creates[1].RKey)
	}
	initial, err := decodeObject(creates[1].Value)
	if err != nil {
		t.Fatal(err)
	}
	payload := initial["payload"].(map[string]any)
	event := payload["event"].(map[string]any)
	proposal, err := decodeObject(raw(t, map[string]any{
		"id": "owner-edit-create-retry-0001", "author": alice,
		"eventId": event["id"], "base": payload["id"], "policy": payload["policy"],
		"patch": map[string]any{"title": "Edited after creation"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	accepted := acceptTest(t, state, proposal)
	state = recoverTest(t, appended(records, accepted))
	if state.Revision() == creates[1].RKey {
		t.Fatal("test edit did not advance current revision")
	}
	if got := state.InitialRevision(); got != creates[1].RKey {
		t.Fatalf("edit changed initial revision identity: got=%q want=%q", got, creates[1].RKey)
	}
	if state.InitialRevision() == reused[1].RKey {
		t.Fatal("changed create body matched the authenticated initial revision")
	}
}

func TestPrepareRemovalCreatesDeterministicOwnerPolicy(t *testing.T) {
	state := recoverTest(t, roots(t))
	first, committed, err := PrepareRemoval(state, "policy-one", bob)
	if err != nil || committed || first.Collection != calendar.PolicyCollection {
		t.Fatalf("removal plan = %#v committed=%v err=%v", first, committed, err)
	}
	second, committed, err := PrepareRemoval(state, "policy-one", bob)
	if err != nil || committed || first.RKey != second.RKey || string(first.Value) != string(second.Value) {
		t.Fatal("same removal did not produce a deterministic policy")
	}
	next := recoverTest(t, appended(roots(t), first))
	if len(next.Members()) != 1 || next.Members()[0] != (Member{DID: alice, Role: "owner"}) {
		t.Fatal("removed member remained in current policy")
	}
	retry, committed, err := PrepareRemoval(next, "policy-one", bob)
	if err != nil || !committed || retry.RKey != first.RKey {
		t.Fatal("lost-response removal could not be confirmed")
	}
	if _, _, err := PrepareRemoval(next, "different-policy", bob); err == nil {
		t.Fatal("removal accepted unrelated policy history")
	}
}
func TestConflictsAndCancellation(t *testing.T) {
	records := roots(t)
	first := acceptTest(t, recoverTest(t, records), proposed(t, "first", bob, map[string]any{"title": "First", "start": "2030-03-04T11:00:00"}))
	s := recoverTest(t, appended(records, first))
	for _, patch := range []map[string]any{{"title": "Second"}, {"recurrenceRules": []any{map[string]any{"frequency": "daily", "count": 2}}}} {
		if _, e := accept(s, proposed(t, "stale", bob, patch)); !errors.Is(e, ErrConflict) {
			t.Fatalf("stale edit accepted: %v", e)
		}
	}
	cancelled := acceptTest(t, recoverTest(t, records), proposed(t, "cancel", alice, map[string]any{"status": "cancelled"}))
	s = recoverTest(t, appended(records, cancelled))
	if event(t, s)["status"] != "cancelled" {
		t.Fatal("cancellation lost")
	}
	if _, e := accept(s, proposed(t, "resurrect", alice, map[string]any{"status": "confirmed"})); !errors.Is(e, ErrCancelled) {
		t.Fatalf("resurrection: %v", e)
	}
	if _, e := accept(recoverTest(t, records), proposed(t, "cancel-member", bob, map[string]any{"status": "cancelled"})); !errors.Is(e, ErrAccess) {
		t.Fatalf("member cancellation: %v", e)
	}
}
func TestPolicyRolesAndSelfResponses(t *testing.T) {
	records := roots(t)
	viewer := entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-two", "parent": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}, map[string]any{"did": bob, "role": "viewer"}}})
	records = append(records, viewer)
	s := recoverTest(t, records)
	p := proposed(t, "response", bob, map[string]any{"participants": []any{map[string]any{"did": bob, "status": "accepted"}}})
	p["policy"] = "policy-two"
	first := acceptTest(t, s, p)
	s = recoverTest(t, appended(records, first))
	other := proposed(t, "owner-response", alice, map[string]any{"participants": []any{map[string]any{"did": alice, "status": "tentative"}}})
	other["policy"] = "policy-two"
	second := acceptTest(t, s, other)
	result := recoverTest(t, appended(appended(records, first), second))
	if len(event(t, result)["participants"].([]any)) != 2 {
		t.Fatal("responses overwrite others")
	}
	p["id"] = "stale-response"
	p["patch"] = map[string]any{"participants": []any{map[string]any{"did": bob, "status": "declined"}}}
	if _, e := accept(s, p); !errors.Is(e, ErrConflict) {
		t.Fatalf("stale response: %v", e)
	}
	p["patch"] = map[string]any{"participants": []any{map[string]any{"did": alice, "status": "declined"}}}
	if _, e := accept(s, p); !errors.Is(e, ErrAccess) {
		t.Fatalf("foreign response: %v", e)
	}
	p["patch"] = map[string]any{"title": "Forbidden"}
	if _, e := accept(s, p); !errors.Is(e, ErrAccess) {
		t.Fatalf("viewer edit: %v", e)
	}
	removed := entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-three", "parent": "policy-two", "members": []any{map[string]any{"did": alice, "role": "owner"}}})
	s = recoverTest(t, append(records, removed))
	if _, e := accept(s, p); !errors.Is(e, ErrAccess) {
		t.Fatalf("removed member: %v", e)
	}
	if _, e := accept(s, proposed(t, "foreign", outsider, map[string]any{"title": "Forbidden"})); !errors.Is(e, ErrAccess) {
		t.Fatalf("outsider: %v", e)
	}
}
func TestHostileHistoryFailsClosed(t *testing.T) {
	records := roots(t)
	first := acceptTest(t, recoverTest(t, records), proposed(t, "first", bob, map[string]any{"title": "First"}))
	fork := acceptTest(t, recoverTest(t, records), proposed(t, "fork", alice, map[string]any{"description": "Fork"}))
	for name, bad := range map[string][]officialspaces.SourceAuthenticatedRecord{"fork": appended(appended(records, first), fork), "missing": appended(records[:1], first), "duplicate": append(append([]officialspaces.SourceAuthenticatedRecord{}, records...), records[0])} {
		t.Run(name, func(t *testing.T) {
			if _, e := recoverInventory(target(alice), bad); e == nil {
				t.Fatal("hostile history accepted")
			}
		})
	}
	forged := first
	obj, e := decodeObject(forged.Value)
	if e != nil {
		t.Fatal(e)
	}
	obj["payload"].(map[string]any)["event"].(map[string]any)["title"] = "Forged"
	forged.Value = raw(t, obj)
	if _, e := recoverInventory(target(alice), appended(records, forged)); e == nil {
		t.Fatal("forged accepted event")
	}
	if _, e := recoverInventory(target(bob), records); e == nil {
		t.Fatal("foreign canonical owner")
	}
	wrong := target(alice)
	wrong.Epoch = officialspaces.PinnedEpoch
	if _, e := recoverInventory(wrong, records); e == nil {
		t.Fatal("mailbox evidence accepted")
	}
	if _, e := Recover(nil); e == nil {
		t.Fatal("nil source accepted")
	}
	if _, e := Accept(&State{}, nil, "first"); e == nil {
		t.Fatal("unverified proposal accepted")
	}
}
func TestStrictRecordValidation(t *testing.T) {
	for _, r := range roots(t) {
		if e := ValidateCreate(alice, r.Collection, r.RKey, r.Value); e != nil {
			t.Fatal(e)
		}
	}
	root := roots(t)[1]
	cases := []json.RawMessage{
		json.RawMessage(strings.Replace(string(root.Value), `"title":`, `"title":"duplicate","title":`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"title":`, `"Title":`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"PT1H"`, `"PT-1S"`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"2030-03-04T10:00:00"`, `"2030-02-31T10:00:00"`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"America/New_York"`, `"Unknown/Timezone"`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"count":3`, `"count":10001`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"title":"Synthetic meeting"`, `"title":null`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"title":"Synthetic meeting"`, `"title":"\ud800"`, 1)),
		json.RawMessage(strings.Replace(string(root.Value), `"event":{`, `"event":{"attachments":["https://public.example.test"],`, 1)),
	}
	for i, v := range cases {
		if e := ValidateCreate(alice, root.Collection, root.RKey, v); e == nil {
			t.Fatalf("invalid event accepted: %d", i)
		}
	}
	p := entry(t, calendar.ProposalCollection, map[string]any{"id": "proposal-one", "author": alice, "eventId": "event-one", "base": "revision-one", "policy": "policy-one", "patch": map[string]any{"title": "Changed"}})
	if e := ValidateCreate(bob, p.Collection, p.RKey, p.Value); e == nil {
		t.Fatal("spoofed proposal author")
	}
	if e := ValidateCreate(alice, p.Collection, "other", p.Value); e == nil {
		t.Fatal("substituted key")
	}
	if e := ValidateCreate(alice, "email.atmos.message", p.RKey, p.Value); e == nil {
		t.Fatal("mail record accepted")
	}
}

func TestCanonicalJSONPreservesLiteralEscapesAndUnicode(t *testing.T) {
	for _, title := range []string{"Unicode ☃\u2028\u2029 <title>", `Literal \u2028 and \u2029`, "Quote \" and backslash \\"} {
		obj, e := decodeObject(raw(t, map[string]any{"title": title}))
		if e != nil {
			t.Fatal(e)
		}
		roundTrip, e := decodeObject(encode(obj))
		if e != nil || roundTrip["title"] != title {
			t.Fatalf("canonical string changed: %v", e)
		}
	}
}
func TestAcceptedHistoryCannotReturnToEarlierPolicy(t *testing.T) {
	records := roots(t)
	records = append(records, entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-two", "parent": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}, map[string]any{"did": bob, "role": "editor"}}}))
	p := proposed(t, "first", bob, map[string]any{"title": "First"})
	p["policy"] = "policy-two"
	first := acceptTest(t, recoverTest(t, records), p)
	records = appended(records, first)
	s := recoverTest(t, records)
	stale := *s
	original := recoverTest(t, roots(t))
	stale.policy = original.policy
	rollback := acceptTest(t, &stale, proposed(t, "rollback", alice, map[string]any{"description": "Earlier policy"}))
	if _, e := recoverInventory(target(alice), appended(records, rollback)); e == nil {
		t.Fatal("policy rollback accepted")
	}
}

func FuzzCalendarRecordValidation(f *testing.F) {
	f.Add([]byte(`{"$type":"email.atmos.calendarPrototype.proposal","payload":{"id":"one","eventId":"event-one","base":"revision-one","policy":"policy-one","author":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","patch":{"title":"Synthetic"}}}`))
	f.Add([]byte(`{"$type":null,"payload":{"id":[]}}`))
	f.Fuzz(func(t *testing.T, value []byte) {
		if len(value) > 65536 {
			t.Skip()
		}
		_ = ValidateCreate(bob, calendar.ProposalCollection, "one", value)
	})
}

func TestCanonicalDigestMatchesJavaScriptVector(t *testing.T) {
	// Vector from the fixture's canonicalJSON/digest for supported Unicode and integers.
	obj, e := decodeObject(raw(t, map[string]any{"title": "Unicode ☃\u2028\u2029 <title> literal \\u2028", "count": 3}))
	if e != nil {
		t.Fatal(e)
	}
	if digest(obj) != "166fbcdb4867c1d3462a5b02e5544527f7a271d3e1f2739cf273e1a9ecbd1ed8" {
		t.Fatal("revision digest differs across runtimes")
	}
}
func TestParticipantOrderUsesDIDBytes(t *testing.T) {
	upper, lower := "did:web:Z.example", "did:web:a.example"
	records := roots(t)
	records = append(records, entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-two", "parent": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}, map[string]any{"did": upper, "role": "viewer"}, map[string]any{"did": lower, "role": "viewer"}}}))
	var result *State
	for i, did := range []string{upper, lower} {
		p := proposed(t, fmt.Sprintf("response-%d", i), did, map[string]any{"participants": []any{map[string]any{"did": did, "status": "accepted"}}})
		p["policy"] = "policy-two"
		accepted := acceptTest(t, recoverTest(t, records), p)
		records = appended(records, accepted)
		result = recoverTest(t, records)
	}
	participants := event(t, result)["participants"].([]any)
	if participants[0].(map[string]any)["did"] != upper || participants[1].(map[string]any)["did"] != lower {
		t.Fatal("participant order depends on locale")
	}
}

func TestMembersComeFromCurrentAuthenticatedOwnerPolicy(t *testing.T) {
	records := roots(t)
	removed := entry(t, calendar.PolicyCollection, map[string]any{"id": "policy-two", "parent": "policy-one", "members": []any{map[string]any{"did": alice, "role": "owner"}}})
	state := recoverTest(t, append(records, removed))
	members := state.Members()
	if len(members) != 1 || members[0].DID != alice || members[0].Role != "owner" {
		t.Fatal("removed member remains in current policy")
	}
	members[0].DID = bob
	members[0].Role = "editor"
	if state.Members()[0].DID != alice || state.Members()[0].Role != "owner" {
		t.Fatal("caller can modify policy membership")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", state.Members()[0], state.Members()[0]), alice) {
		t.Fatal("member formatting leaks identity")
	}
}

func TestRecoverImportedCalendarSchedules(t *testing.T) {
	for _, tc := range []struct {
		rule        map[string]any
		match, miss string
	}{
		{map[string]any{"frequency": "monthly", "byDay": []any{map[string]any{"day": "mo", "nthOfPeriod": json.Number("1")}}}, "2030-04-01", "2030-04-08"},
		{map[string]any{"frequency": "weekly", "byDay": []any{map[string]any{"day": "mo"}, map[string]any{"day": "we"}}, "until": "2030-03-06T10:00:00"}, "2030-03-06", "2030-03-11"},
		{map[string]any{"frequency": "yearly", "count": json.Number("2")}, "2031-03-04", "2032-03-04"},
		{map[string]any{"frequency": "daily"}, "2035-03-04", "2030-03-03"},
		{map[string]any{"frequency": "hourly", "count": json.Number("25")}, "2030-03-05", "2030-03-06"},
	} {
		input := map[string]any{"title": "Class", "description": "", "start": "2030-03-04T10:00:00", "timeZone": nil, "duration": "PT1H", "showWithoutTime": false, "recurrenceRules": []any{tc.rule}}
		creates, err := Initialize(target(alice), alice, "request-calendar-series", input)
		if err != nil {
			t.Errorf("create %v: %v", tc.rule, err)
			continue
		}
		state := recoverTest(t, appended(appended(nil, creates[0]), creates[1]))
		e := event(t, state)
		if _, err := occurrence(e, tc.match+"T10:00:00"); err != nil {
			t.Errorf("missing %s: %v", tc.match, err)
		}
		if _, err := occurrence(e, tc.miss+"T10:00:00"); err == nil {
			t.Errorf("unexpected %s", tc.miss)
		}
	}
}

func TestCreateCancelledEvent(t *testing.T) {
	input := map[string]any{"title": "Cancelled", "description": "", "start": "2030-03-04T00:00:00", "timeZone": "UTC", "duration": "P1D", "showWithoutTime": true, "status": "cancelled"}
	creates, err := Initialize(target(alice), alice, "request-cancelled-event", input)
	if err != nil {
		t.Fatal(err)
	}
	state := recoverTest(t, appended(appended(nil, creates[0]), creates[1]))
	if event(t, state)["status"] != "cancelled" {
		t.Fatal("revived a cancellation")
	}
}

func TestRejectInvalidRepeatRules(t *testing.T) {
	for _, rule := range []string{
		`{"frequency":"monthly","byDay":[{"day":"xx"}]}`,
		`{"frequency":"yearly","count":0}`,
		`{"frequency":"daily","count":1001}`,
		`{"frequency":"daily","count":2,"until":"2030-01-01T00:00:00"}`,
		`{"frequency":"weekly","byMonthDay":[0]}`,
		`{"frequency":"monthly","byHour":[24]}`,
		`{"frequency":"yearly","byDay":[{"day":"mo","nthOfPeriod":-54}]}`,
		`{"frequency":"secondly","count":5,"byHour":[1]}`,
		`{"frequency":"monthly","other":true}`,
	} {
		value, err := decodeObject([]byte(rule))
		if err != nil || validateField("recurrenceRules", []any{value}) == nil {
			t.Errorf("invalid rule %s", rule)
		}
	}
}

func TestImportedCalendarDateFilters(t *testing.T) {
	for _, tc := range []struct{ rule, include, exclude string }{
		{`{"frequency":"weekly","byDay":[{"day":"tu"}],"count":1}`, "2030-01-07", "2030-01-08"},
		{`{"frequency":"monthly","byDay":[{"day":"mo"},{"day":"fr","nthOfPeriod":1}]}`, "2030-02-01", "2030-02-08"},
		{`{"frequency":"yearly","byMonthDay":[7]}`, "2031-01-07", "2030-02-07"},
		{`{"frequency":"monthly","byDay":[{"day":"mo","nthOfPeriod":-5}]}`, "2030-04-01", "2030-02-04"},
		{`{"frequency":"daily","byMonth":["2"],"byMonthDay":[30]}`, "2030-01-07", "2030-02-28"},
		{`{"frequency":"monthly","byDay":[{"day":"mo","nthOfPeriod":-6}]}`, "2030-01-07", "2030-02-04"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			rule, err := decodeObject([]byte(tc.rule))
			if err != nil {
				t.Fatal(err)
			}
			input := map[string]any{"start": "2030-01-07T09:00:00", "recurrenceRules": []any{rule}}
			if _, err := occurrence(input, tc.include+"T09:00:00"); err != nil {
				t.Error("missing", tc.include)
			}
			if _, err := occurrence(input, tc.exclude+"T09:00:00"); err == nil {
				t.Error("extra", tc.exclude)
			}
		})
	}
}

func TestYearlyWeekStartAndOrdinal(t *testing.T) {
	for _, tc := range []struct{ start, rule, match, miss string }{
		{"2024-01-07", `{"frequency":"yearly","firstDayOfWeek":"su","byWeekNo":[2],"byDay":[{"day":"su"}]}`, "2025-01-05", "2025-01-12"},
		{"2030-03-04", `{"frequency":"yearly","byMonthDay":[4],"byDay":[{"day":"mo","nthOfPeriod":1}]}`, "2030-03-04", "2041-03-04"},
		{"2026-11-26", `{"frequency":"yearly","byMonth":["11"],"byDay":[{"day":"th","nthOfPeriod":4}]}`, "2027-11-25", "2027-01-28"},
		{"0001-01-01", `{"frequency":"daily","count":2}`, "0001-01-02", "0001-01-03"},
	} {
		rule, err := decodeObject([]byte(tc.rule))
		if err != nil {
			t.Fatal(err)
		}
		e := map[string]any{"start": tc.start + "T09:00:00", "recurrenceRules": []any{rule}}
		if _, err := occurrence(e, tc.match+"T09:00:00"); err != nil {
			t.Error("missing", tc.match)
		}
		if _, err := occurrence(e, tc.miss+"T09:00:00"); err == nil {
			t.Error("extra", tc.miss)
		}
	}
}

func TestCalendarStartAtMidnightInYearOne(t *testing.T) {
	e := map[string]any{"start": "0001-01-01T00:00:00", "recurrenceRules": []any{map[string]any{"frequency": "daily", "count": json.Number("2")}}}
	if _, err := occurrence(e, "0001-01-02T00:00:00"); err != nil {
		t.Fatal(err)
	}
}
