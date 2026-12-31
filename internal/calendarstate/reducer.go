// Package calendarstate reduces one experimental event from authenticated
// calendar repositories. It does not certify a provider or discover membership.
package calendarstate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// Initialize prepares the two immutable owner records for the first event in
// an empty configured calendar Space. The caller must first authenticate an
// empty source repository, write both records as one create batch, and verify
// their canonical readback before acknowledging the request.
func Initialize(target officialspaces.Target, owner, requestID string, input map[string]any) ([]officialspaces.Create, error) {
	return initialize(target, owner, requestID, input, "", false)
}

func initialize(target officialspaces.Target, owner, requestID string, input map[string]any, committedAt string, linked bool) ([]officialspaces.Create, error) {
	spaceOwner, err := calendar.ParseSpaceURI(target.SpaceURI)
	if err != nil || !officialspaces.ValidCalendarTarget(target) || target.RepoDID != owner || owner != spaceOwner || !validDID(owner) || len(requestID) < 16 || len(requestID) > 256 {
		return nil, ErrInvalid
	}
	for _, r := range requestID {
		if r < 0x21 || r > 0x7e {
			return nil, ErrInvalid
		}
	}
	if len(input) == 0 {
		return nil, ErrInvalid
	}
	for key, value := range input {
		if key != "uid" && key != "title" && key != "description" && key != "start" && key != "timeZone" && key != "duration" && key != "showWithoutTime" && key != "status" && key != "recurrenceRules" && key != "recurrenceOverrides" && !(!linked && key == "location") && !(linked && key == "publicSource") {
			return nil, ErrInvalid
		}
		if validateField(key, value) != nil {
			return nil, ErrInvalid
		}
		if key == "recurrenceOverrides" && len(occurrenceReplies(input)) != 0 {
			return nil, ErrAccess
		}
	}
	for _, required := range []string{"title", "description", "start", "timeZone", "duration", "showWithoutTime"} {
		if _, exists := input[required]; !exists {
			return nil, ErrInvalid
		}
	}
	requestDigest := digest(map[string]any{"space": target.SpaceURI, "owner": owner, "requestId": requestID})
	eventID := "event-" + requestDigest[:48]
	policyID := "policy-" + requestDigest
	uid := "atproto-space-calendar:" + requestDigest
	if supplied, ok := input["uid"].(string); ok {
		uid = supplied
	}
	event := map[string]any{
		"id": eventID, "uid": uid, "title": input["title"], "description": input["description"],
		"start": input["start"], "timeZone": input["timeZone"], "duration": input["duration"],
		"showWithoutTime": input["showWithoutTime"], "status": "confirmed",
	}
	if status, ok := input["status"]; ok {
		event["status"] = status
	}
	if linked {
		if committedAt == "" || input["status"] == nil || input["publicSource"] == nil {
			return nil, ErrInvalid
		}
		event["publicSource"] = input["publicSource"]
		if validateEvent(event) != nil {
			return nil, ErrInvalid
		}
	}
	for _, optional := range []string{"recurrenceRules", "recurrenceOverrides", "location"} {
		if value, exists := input[optional]; exists {
			event[optional] = value
		}
	}
	policy := map[string]any{"id": policyID, "members": []any{map[string]any{"did": owner, "role": "owner"}}}
	revisionID := initialRevisionID(target.SpaceURI, policyID, event, committedAt)
	revision := map[string]any{"id": revisionID, "policy": policyID, "accepted": []any{}, "event": event}
	if committedAt != "" {
		revision["committedAt"] = committedAt
	}
	creates := []officialspaces.Create{
		{Collection: calendar.PolicyCollectionFor(target.SpaceURI), RKey: policyID, Value: encode(map[string]any{"$type": calendar.PolicyCollectionFor(target.SpaceURI), "payload": policy})},
		{Collection: calendar.RevisionCollectionFor(target.SpaceURI), RKey: revisionID, Value: encode(map[string]any{"$type": calendar.RevisionCollectionFor(target.SpaceURI), "payload": revision})},
	}
	for _, create := range creates {
		if ValidateCreate(owner, create.Collection, create.RKey, create.Value) != nil {
			return nil, ErrInvalid
		}
	}
	return creates, nil
}

// PrepareLinkedRefresh appends one verified organizer snapshot. The caller is
// responsible for resolving the public record and matching its CID before this
// function is invoked.
func PrepareLinkedRefresh(state *State, owner, requestID string, input map[string]any, now time.Time) (officialspaces.Create, error) {
	stamp, valid := commitTimestamp(now)
	if !valid || !state.valid() || owner != state.target.RepoDID || len(requestID) < 16 || len(requestID) > 256 {
		return officialspaces.Create{}, ErrInvalid
	}
	current, err := decodeObject(state.Event())
	if err != nil || current["status"] == "cancelled" {
		return officialspaces.Create{}, ErrAccess
	}
	currentSource, err := publicSource(current["publicSource"])
	if err != nil {
		return officialspaces.Create{}, ErrAccess
	}
	next := map[string]any{"id": current["id"]}
	for key, value := range input {
		next[key] = value
	}
	if validateEvent(next) != nil {
		return officialspaces.Create{}, ErrInvalid
	}
	nextSource, err := publicSource(next["publicSource"])
	if err != nil || nextSource.URI != currentSource.URI || next["uid"] != current["uid"] {
		return officialspaces.Create{}, ErrAccess
	}
	patch := map[string]any{}
	for key, value := range next {
		if key != "id" && !same(current[key], value) {
			patch[key] = value
		}
	}
	if len(patch) == 0 {
		return officialspaces.Create{}, ErrConflict
	}
	proposal := map[string]any{
		"id":      "proposal-public-" + digest(map[string]any{"space": state.target.SpaceURI, "owner": owner, "requestId": requestID}),
		"eventId": current["id"], "base": state.Revision(), "policy": state.PolicyID(), "author": owner,
		"patch": patch, "publicRefresh": true,
	}
	return acceptWithTimestamp(state, proposal, stamp)
}

var (
	ErrInvalid   = errors.New("calendarstate: invalid or incomplete calendar")
	ErrAccess    = errors.New("calendarstate: access denied")
	ErrConflict  = errors.New("calendarstate: edit or policy conflict")
	ErrCancelled = errors.New("calendarstate: event is cancelled")
	ErrIdentity  = errors.New("calendarstate: request identity was reused")
	ErrFull      = errors.New("calendarstate: no room left")
)

// State retains private validated history. Accessors return copies. It proves
// reduction of a source read, not freshness, atomicity across hosts, or an
// admission to a deployed calendar service.
type State struct {
	target    officialspaces.Target
	policy    map[string]any
	policies  []map[string]any
	revisions []map[string]any
	room      Room
}

// Room describes the repository that this event was recovered from.
func (s *State) Room() Room {
	if !s.valid() {
		return Room{}
	}
	return s.room
}

func (s *State) valid() bool {
	return s != nil && officialspaces.ValidCalendarTarget(s.target) && s.policy != nil && len(s.policies) > 0 && len(s.revisions) > 0
}
func (s *State) String() string   { return "calendarstate.State(redacted)" }
func (s *State) GoString() string { return s.String() }

func (s *State) SpaceURI() string {
	if !s.valid() {
		return ""
	}
	return s.target.SpaceURI
}
func (s *State) Event() json.RawMessage {
	if !s.valid() {
		return nil
	}
	return encode(s.revisions[len(s.revisions)-1]["event"])
}
func (s *State) Revision() string {
	if !s.valid() {
		return ""
	}
	return stringValue(s.revisions[len(s.revisions)-1]["id"])
}

// InitialRevision returns the authenticated root revision identity for the
// initialized event. Later accepted revisions do not change this value.
func (s *State) InitialRevision() string {
	if !s.valid() {
		return ""
	}
	return stringValue(s.revisions[0]["id"])
}

// AcceptedProposal returns a defensive copy of the proposal retained in an
// accepted owner revision. This lets a caller verify a lost-response retry even
// if the member later deletes the proposal from their own repository.
func (s *State) AcceptedProposal(id string) (json.RawMessage, bool) {
	if !s.valid() || id == "" {
		return nil, false
	}
	for _, revision := range s.revisions {
		for _, value := range revision["accepted"].([]any) {
			proposal := value.(map[string]any)
			if stringValue(proposal["id"]) == id {
				return encode(proposal), true
			}
		}
	}
	return nil, false
}

// Member is an application role from the authenticated owner policy. It is not
// evidence of the provider's read/write ACL or persisted invitation consent.
type Member struct{ DID, Role string }

func (m Member) String() string   { return "calendarstate.Member(redacted)" }
func (m Member) GoString() string { return m.String() }
func (s *State) Members() []Member {
	if !s.valid() {
		return nil
	}
	result := make([]Member, 0, len(s.policy["members"].([]any)))
	for _, value := range s.policy["members"].([]any) {
		member := value.(map[string]any)
		result = append(result, Member{DID: stringValue(member["did"]), Role: stringValue(member["role"])})
	}
	return result
}
func (s *State) Manifest() string {
	if !s.valid() {
		return ""
	}
	return digest(map[string]any{"space": s.target.SpaceURI, "owner": s.target.RepoDID, "policy": s.policy, "event": s.revisions[len(s.revisions)-1]["event"], "revision": s.Revision()})
}
func digest(value any) string { sum := sha256.Sum256(encode(value)); return hex.EncodeToString(sum[:]) }

// Recover accepts only the complete authenticated owner repository. Pending
// member proposals are read separately when accepting a selected change.
func Recover(source *officialspaces.SourceAuthenticatedRepository) (*State, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, ErrInvalid
	}
	records, e := source.LexRecords()
	if e != nil {
		return nil, ErrInvalid
	}
	return recoverInventory(source.Target(), records)
}
func recoverInventory(target officialspaces.Target, records []officialspaces.SourceAuthenticatedRecord) (*State, error) {
	owner, e := calendar.ParseSpaceURI(target.SpaceURI)
	if e != nil || owner != target.RepoDID || !officialspaces.ValidCalendarTarget(target) || len(records) > maxRecords {
		return nil, ErrInvalid
	}
	policies, revisions := []map[string]any{}, []map[string]any{}
	seen := map[string]bool{}
	total := 0
	for _, r := range records {
		total += len(r.Value)
		path := r.Collection + "/" + r.RKey
		if total > maxRecordBytes || seen[path] || !calendar.AllowedCollectionFor(target.SpaceURI, r.Collection) || ValidateCreate(owner, r.Collection, r.RKey, r.Value) != nil {
			return nil, ErrInvalid
		}
		seen[path] = true
		obj, e := decodeObject(r.Value)
		if e != nil {
			return nil, ErrInvalid
		}
		p := obj["payload"].(map[string]any)
		switch r.Collection {
		case calendar.PolicyCollectionFor(target.SpaceURI):
			policies = append(policies, p)
		case calendar.RevisionCollectionFor(target.SpaceURI):
			revisions = append(revisions, p)
		}
	}
	policies, e = chain(policies)
	if e != nil {
		return nil, ErrInvalid
	}
	revisions, e = chain(revisions)
	if e != nil {
		return nil, ErrInvalid
	}
	byPolicy := map[string]map[string]any{}
	policyOrder := map[string]int{}
	for i, p := range policies {
		byPolicy[stringValue(p["id"])] = p
		policyOrder[stringValue(p["id"])] = i
	}
	history := []map[string]any{}
	events := map[string]map[string]any{}
	accepted := map[string]bool{}
	lastPolicy := -1
	linkedHistory := false
	for _, r := range revisions {
		policyID := stringValue(r["policy"])
		policy, exists := byPolicy[policyID]
		if !exists || policyOrder[policyID] < lastPolicy {
			return nil, ErrInvalid
		}
		lastPolicy = policyOrder[policyID]
		changes := r["accepted"].([]any)
		committedAt := stringValue(r["committedAt"])
		if _, linked := r["event"].(map[string]any)["publicSource"]; linked {
			linkedHistory = true
			if committedAt == "" {
				return nil, ErrInvalid
			}
		}
		if len(history) > 0 && stringValue(history[len(history)-1]["committedAt"]) != "" && committedAt == "" {
			return nil, ErrInvalid
		}
		if len(history) == 0 {
			if len(changes) != 0 {
				return nil, ErrInvalid
			}
			if committedAt != "" && r["id"] != initialRevisionID(target.SpaceURI, policyID, r["event"], committedAt) {
				return nil, ErrInvalid
			}
		} else {
			if len(changes) != 1 {
				return nil, ErrInvalid
			}
			p := changes[0].(map[string]any)
			if accepted[stringValue(p["id"])] {
				return nil, ErrInvalid
			}
			latest := history[len(history)-1]["event"].(map[string]any)
			expected, e := apply(events[stringValue(p["base"])], latest, policy, p, false)
			// Committed replies may predate the start and yearly filter fixes.
			// Recheck the same proposal, permissions and revision under the
			// previous date rules only when replaying authenticated history.
			if e == ErrInvalid && p["recurrenceId"] != nil {
				expected, e = apply(events[stringValue(p["base"])], latest, policy, p, true)
			}
			if e != nil || !same(expected, r["event"]) {
				return nil, ErrInvalid
			}
			expectedID := revisionID(stringValue(r["parent"]), policyID, p, committedAt)
			if r["id"] != expectedID {
				return nil, ErrInvalid
			}
			accepted[stringValue(p["id"])] = true
		}
		history = append(history, r)
		events[stringValue(r["id"])] = r["event"].(map[string]any)
	}
	if linkedHistory {
		for _, policy := range policies {
			if len(policy["members"].([]any)) != 1 {
				return nil, ErrInvalid
			}
		}
	}
	state := &State{target: target, policy: policies[len(policies)-1], policies: policies, revisions: history}
	state.room.add(records...)
	state.room.reserved, state.room.listed = eventRoom(history[len(history)-1]["event"].(map[string]any))
	return state, nil
}
func chain(values []map[string]any) ([]map[string]any, error) {
	if len(values) == 0 {
		return nil, ErrInvalid
	}
	ids := map[string]bool{}
	parents := map[string]map[string]any{}
	for _, v := range values {
		id := stringValue(v["id"])
		parent := stringValue(v["parent"])
		if ids[id] || parents[parent] != nil {
			return nil, ErrInvalid
		}
		ids[id] = true
		parents[parent] = v
	}
	ordered := []map[string]any{}
	parent := ""
	for len(ordered) < len(values) {
		v := parents[parent]
		if v == nil {
			break
		}
		ordered = append(ordered, v)
		parent = stringValue(v["id"])
	}
	if len(ordered) != len(values) {
		return nil, ErrInvalid
	}
	return ordered, nil
}

// Accept prepares an immutable owner revision from a proposal in its author's
// authenticated repository. The caller must persist it before acknowledging a
// change, serialize owner writes, and re-read current state before acceptance.
// This function performs no writes and the alpha has no compare-and-swap.
func Accept(state *State, source *officialspaces.SourceAuthenticatedRepository, rkey string) (officialspaces.Create, error) {
	return acceptSource(state, source, rkey, "")
}

func acceptSource(state *State, source *officialspaces.SourceAuthenticatedRepository, rkey, committedAt string) (officialspaces.Create, error) {
	if !state.valid() || source == nil || source.ValidateSeal() != nil {
		return officialspaces.Create{}, ErrInvalid
	}
	target := source.Target()
	if target.SpaceURI != state.target.SpaceURI || !officialspaces.ValidCalendarTarget(target) {
		return officialspaces.Create{}, ErrAccess
	}
	records, e := source.LexRecords()
	if e != nil || len(records) > maxRecords {
		return officialspaces.Create{}, ErrInvalid
	}
	var selected map[string]any
	total := 0
	for _, r := range records {
		total += len(r.Value)
		if total > maxRecordBytes || !calendar.AllowedCollectionFor(target.SpaceURI, r.Collection) || ValidateCreate(target.RepoDID, r.Collection, r.RKey, r.Value) != nil {
			return officialspaces.Create{}, ErrInvalid
		}
		if target.RepoDID != state.target.RepoDID && r.Collection != calendar.ProposalCollectionFor(target.SpaceURI) {
			return officialspaces.Create{}, ErrAccess
		}
		if r.Collection == calendar.ProposalCollectionFor(target.SpaceURI) && r.RKey == rkey {
			if selected != nil {
				return officialspaces.Create{}, ErrInvalid
			}
			obj, e := decodeObject(r.Value)
			if e != nil {
				return officialspaces.Create{}, ErrInvalid
			}
			selected = obj["payload"].(map[string]any)
		}
	}
	if selected == nil {
		return officialspaces.Create{}, ErrInvalid
	}
	return acceptWithTimestamp(state, selected, committedAt)
}

// Preview returns the revision that accepting a proposal record would create
// now. It lets a caller refuse a change before the proposal is stored.
func Preview(state *State, proposal json.RawMessage, now time.Time, timestamped bool) (officialspaces.Create, error) {
	obj, err := decodeObject(proposal)
	if err != nil || !state.valid() {
		return officialspaces.Create{}, ErrInvalid
	}
	payload, _ := obj["payload"].(map[string]any)
	stamp := ""
	if timestamped {
		var valid bool
		if stamp, valid = commitTimestamp(now); !valid {
			return officialspaces.Create{}, ErrInvalid
		}
	}
	return acceptWithTimestamp(state, payload, stamp)
}

func accept(state *State, p map[string]any) (officialspaces.Create, error) {
	return acceptWithTimestamp(state, p, "")
}

func acceptWithTimestamp(state *State, p map[string]any, committedAt string) (officialspaces.Create, error) {
	if !state.valid() || validateProposal(p) != nil || committedAt != "" && !validCommitTimestamp(committedAt) {
		return officialspaces.Create{}, ErrInvalid
	}
	latestTime := ""
	for _, r := range state.revisions {
		if stamp := stringValue(r["committedAt"]); stamp > latestTime {
			latestTime = stamp
		}
		for _, v := range r["accepted"].([]any) {
			previous := v.(map[string]any)
			if previous["id"] == p["id"] {
				if !same(previous, p) {
					return officialspaces.Create{}, ErrIdentity
				}
				return revisionCreate(state.target.SpaceURI, r), nil
			}
		}
	}
	if stringValue(state.revisions[len(state.revisions)-1]["committedAt"]) != "" && committedAt == "" {
		return officialspaces.Create{}, ErrInvalid
	}
	if committedAt != "" && committedAt < latestTime {
		// Clock adjustments must not make a new update older than its history.
		committedAt = latestTime
	}
	var baseline map[string]any
	for _, r := range state.revisions {
		if r["id"] == p["base"] {
			baseline = r["event"].(map[string]any)
		}
	}
	event, e := apply(baseline, state.revisions[len(state.revisions)-1]["event"].(map[string]any), state.policy, p, false)
	if e != nil {
		return officialspaces.Create{}, e
	}
	parent := state.Revision()
	policy := stringValue(state.policy["id"])
	r := map[string]any{"id": revisionID(parent, policy, p, committedAt), "parent": parent, "event": event, "accepted": []any{p}, "policy": policy}
	if committedAt != "" {
		r["committedAt"] = committedAt
	}
	return revisionCreate(state.target.SpaceURI, r), nil
}
func revisionID(parent, policy string, p map[string]any, committedAt string) string {
	value := map[string]any{"parent": parent, "policy": policy, "proposed": p}
	if committedAt != "" {
		value["committedAt"] = committedAt
		return "revision-v2-" + digest(value)
	}
	return "revision-" + digest(value)
}

func initialRevisionID(space, policy string, event any, committedAt string) string {
	value := map[string]any{"space": space, "policy": policy, "event": event}
	if committedAt != "" {
		value["committedAt"] = committedAt
		return "revision-v2-" + digest(value)
	}
	return "revision-" + digest(value)
}
func revisionCreate(space string, r map[string]any) officialspaces.Create {
	return officialspaces.Create{Collection: calendar.RevisionCollectionFor(space), RKey: stringValue(r["id"]), Value: encode(map[string]any{"$type": calendar.RevisionCollectionFor(space), "payload": r})}
}

// apply merges a proposal into the latest event. baseline is the event at the
// proposal's base revision, nil if the history does not have it.
func apply(baseline, latest, policy, p map[string]any, legacy bool) (map[string]any, error) {
	if validateProposal(p) != nil {
		return nil, ErrInvalid
	}
	role := ""
	for _, v := range policy["members"].([]any) {
		m := v.(map[string]any)
		if m["did"] == p["author"] {
			role = stringValue(m["role"])
		}
	}
	patch := p["patch"].(map[string]any)
	response := len(patch) == 1 && patch["participants"] != nil
	if role == "" || role == "viewer" && !response {
		return nil, ErrAccess
	}
	if p["policy"] != policy["id"] {
		return nil, ErrConflict
	}
	if baseline == nil || baseline["id"] != p["eventId"] || latest["id"] != p["eventId"] {
		return nil, ErrInvalid
	}
	if latest["status"] == "cancelled" {
		return nil, ErrCancelled
	}
	_, linked := latest["publicSource"]
	_, linking := patch["publicSource"]
	publicRefresh, _ := p["publicRefresh"].(bool)
	if publicRefresh {
		if role != "owner" || !linked || !linking {
			return nil, ErrAccess
		}
		before, beforeErr := publicSource(latest["publicSource"])
		after, afterErr := publicSource(patch["publicSource"])
		if beforeErr != nil || afterErr != nil || before.URI != after.URI || patch["uid"] != nil && patch["uid"] != latest["uid"] {
			return nil, ErrAccess
		}
		for key := range patch {
			if !slices.Contains([]string{"uid", "title", "description", "start", "timeZone", "duration", "showWithoutTime", "status", "publicSource"}, key) {
				return nil, ErrAccess
			}
		}
	} else if linking || linked && !(role == "owner" && len(patch) == 1 && patch["status"] == "cancelled") {
		return nil, ErrAccess
	}
	if _, exists := patch["status"]; exists && role != "owner" {
		return nil, ErrAccess
	}
	merged := map[string]any{}
	for key, value := range latest {
		merged[key] = value
	}
	if replies, exists := patch["participants"]; exists {
		participants, ok := replies.([]any)
		if !response || !ok || len(participants) != 1 {
			return nil, ErrAccess
		}
		participant := participants[0].(map[string]any)
		if participant["did"] != p["author"] {
			return nil, ErrAccess
		}
		before := findParticipant(baseline, p["author"])
		now := findParticipant(latest, p["author"])
		current := latest
		recurrenceID, occurrenceResponse := p["recurrenceId"].(string)
		if occurrenceResponse {
			previous, err := matchOccurrence(baseline, recurrenceID, legacy)
			if err != nil {
				return nil, err
			}
			current, err = matchOccurrence(latest, recurrenceID, legacy)
			if err != nil {
				return nil, err
			}
			before = occurrenceParticipant(baseline, previous, p["author"])
			now = occurrenceParticipant(latest, current, p["author"])
		}
		if !same(before, now) {
			return nil, ErrConflict
		}
		all := []any{}
		if participants, ok := current["participants"].([]any); ok {
			for _, v := range participants {
				if v.(map[string]any)["did"] != p["author"] {
					all = append(all, v)
				}
			}
		}
		all = append(all, participant)
		sort.Slice(all, func(i, j int) bool {
			return stringValue(all[i].(map[string]any)["did"]) < stringValue(all[j].(map[string]any)["did"])
		})
		if occurrenceResponse {
			overrides := map[string]any{}
			if existing, ok := latest["recurrenceOverrides"].(map[string]any); ok {
				for key, value := range existing {
					overrides[key] = value
				}
			}
			selected := map[string]any{}
			for key, value := range current {
				selected[key] = value
			}
			selected["participants"] = all
			overrides[recurrenceID] = selected
			merged["recurrenceOverrides"] = overrides
		} else {
			merged["participants"] = all
		}
	} else {
		if _, changesOverrides := patch["recurrenceOverrides"]; changesOverrides && !same(occurrenceReplies(latest), occurrenceReplies(patch)) {
			return nil, ErrAccess
		}
		fields := map[string]bool{}
		schedule := false
		for field := range patch {
			fields[field] = true
			if slices.Contains(scheduleFields, field) {
				schedule = true
			}
		}
		if schedule {
			for _, field := range scheduleFields {
				fields[field] = true
			}
		}
		for field := range fields {
			before, beforeOK := baseline[field]
			now, nowOK := latest[field]
			if beforeOK != nowOK || !same(before, now) {
				return nil, ErrConflict
			}
		}
		for field, value := range patch {
			if field == "location" && value == nil {
				// Removing a place the event does not have would commit a
				// revision that changes nothing.
				if _, exists := merged[field]; !exists {
					return nil, ErrInvalid
				}
				delete(merged, field)
				continue
			}
			merged[field] = value
		}
	}
	if validateEvent(merged) != nil {
		return nil, ErrInvalid
	}
	return merged, nil
}
func findParticipant(event map[string]any, did any) any {
	if participants, ok := event["participants"].([]any); ok {
		for _, v := range participants {
			if v.(map[string]any)["did"] == did {
				return v
			}
		}
	}
	return nil
}
