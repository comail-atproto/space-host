package calendarstate

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

var personalFields = []string{"keywords", "color", "freeBusyStatus", "useDefaultAlerts", "alerts"}
var personalBindingFields = []string{"personalSpace", "calendarSpace", "eventId", "eventRoot", "uid", "requestId"}

// PersonalState contains one actor's authenticated property history for one
// shared event. It supplies no provider ACL, OAuth, or Groupware admission.
type PersonalState struct {
	target    officialspaces.Target
	binding   map[string]any
	records   map[string]map[string]any
	requests  map[string]map[string]any
	base      map[string]any
	overrides map[string]map[string]any
	heads     []string
	height    int64
	updatedAt string
	stored    int
}

func (s *PersonalState) String() string   { return "calendarstate.PersonalState(redacted)" }
func (s *PersonalState) GoString() string { return s.String() }

// Revision identifies this actor's accepted private history independently of
// the shared event revision and sequence.
func (s *PersonalState) Revision() string {
	if s == nil || s.binding == nil || s.records == nil || s.requests == nil {
		return ""
	}
	return "personal-state-" + digest(map[string]any{"binding": s.binding, "heads": s.heads})
}

func personalBinding(target officialspaces.Target, shared *State, actor string) (map[string]any, error) {
	owner, err := calendar.ParsePersonalSpaceURI(target.SpaceURI)
	if err != nil || (!officialspaces.ValidPersonalTarget(target) || target.Epoch != officialspaces.PersonalEpochForSpace(target.SpaceURI, false)) || owner != actor || target.RepoDID != actor || !shared.valid() {
		return nil, ErrAccess
	}
	member := false
	for _, m := range shared.Members() {
		if m.DID == actor {
			member = true
		}
	}
	if !member {
		return nil, ErrAccess
	}
	event := shared.revisions[len(shared.revisions)-1]["event"].(map[string]any)
	return map[string]any{"personalSpace": target.SpaceURI, "calendarSpace": shared.target.SpaceURI,
		"eventId": event["id"], "eventRoot": shared.InitialRevision(), "uid": event["uid"]}, nil
}

func (s *PersonalState) authorize(shared *State) error {
	if s == nil || s.binding == nil || s.records == nil || s.requests == nil {
		return ErrAccess
	}
	binding, err := personalBinding(s.target, shared, s.target.RepoDID)
	if err != nil || !same(binding, s.binding) {
		return ErrAccess
	}
	return nil
}

// RecoverPersonal requires a live source capability, not caller-supplied
// records or a saved CAR. The configured personal Space serves one shared event.
func RecoverPersonal(source *officialspaces.SourceAuthenticatedRepository, shared *State, actor string) (*PersonalState, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, ErrInvalid
	}
	records, err := source.LexRecords()
	if err != nil {
		return nil, ErrInvalid
	}
	return recoverPersonalInventory(source.Target(), records, shared, actor)
}

// BeginPersonal accepts the separately verified empty-source capability used
// before the first private commit. A missing commit error alone is insufficient.
func BeginPersonal(source *officialspaces.EmptyPersonalSource, shared *State, actor string) (*PersonalState, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, ErrInvalid
	}
	return recoverPersonalInventory(source.Target(), nil, shared, actor)
}

func recoverPersonalInventory(target officialspaces.Target, records []officialspaces.SourceAuthenticatedRecord, shared *State, actor string) (*PersonalState, error) {
	binding, err := personalBinding(target, shared, actor)
	if err != nil {
		return nil, err
	}
	if len(records) > maxRecords {
		return nil, ErrInvalid
	}
	s := &PersonalState{target: target, binding: binding, records: map[string]map[string]any{}, requests: map[string]map[string]any{}, base: map[string]any{}, overrides: map[string]map[string]any{}, heads: []string{}}
	seen, total := map[string]bool{}, 0
	for _, record := range records {
		total += len(record.Value)
		identity := record.Collection + "/" + record.RKey
		if total > maxRecordBytes || seen[identity] {
			return nil, ErrInvalid
		}
		seen[identity] = true
		if record.Collection == calendar.SourcesCollectionFor(target.SpaceURI) {
			if ValidateSourcePreferenceCreate(actor, record.Collection, record.RKey, record.Value) != nil {
				return nil, ErrInvalid
			}
			obj, _ := decodeObject(record.Value)
			payload, _ := obj["payload"].(map[string]any)
			if payload["personalSpace"] != target.SpaceURI || payload["actorDid"] != actor {
				return nil, ErrAccess
			}
			continue
		}
		if ValidatePersonalCreate(actor, record.Collection, record.RKey, record.Value) != nil {
			return nil, ErrInvalid
		}
		obj, _ := decodeObject(record.Value)
		p := obj["payload"].(map[string]any)
		for key, value := range binding {
			if !same(p[key], value) {
				return nil, ErrAccess
			}
		}
		if p["kind"] == "revision" {
			s.records[record.RKey] = p
		} else {
			id := stringValue(p["requestId"])
			if s.requests[id] != nil {
				return nil, ErrIdentity
			}
			s.requests[id] = p
		}
	}
	if len(s.requests) != len(s.records) {
		return nil, ErrInvalid
	}
	s.stored = total
	ordered := make([]map[string]any, 0, len(s.records))
	parented := map[string]bool{}
	for id, record := range s.records {
		claim := s.requests[stringValue(record["requestId"])]
		if claim == nil || claim["revision"] != id || claim["requestDigest"] != personalRequestDigest(record) {
			return nil, ErrIdentity
		}
		height := personalHeight(record)
		maxParent := int64(0)
		for _, value := range record["parents"].([]any) {
			parentID := value.(string)
			parent := s.records[parentID]
			if parent == nil || personalHeight(parent) >= height || stringValue(parent["committedAt"]) > stringValue(record["committedAt"]) {
				return nil, ErrInvalid
			}
			maxParent = max(maxParent, personalHeight(parent))
			parented[parentID] = true
		}
		if height != maxParent+1 {
			return nil, ErrInvalid
		}
		s.height = max(s.height, height)
		s.updatedAt = max(s.updatedAt, stringValue(record["committedAt"]))
		ordered = append(ordered, record)
	}
	// Causal height wins; stable request identity breaks concurrent ties.
	// Audit timestamps do not choose property values.
	slices.SortFunc(ordered, func(a, b map[string]any) int {
		if personalHeight(a) < personalHeight(b) {
			return -1
		}
		if personalHeight(a) > personalHeight(b) {
			return 1
		}
		return strings.Compare(stringValue(a["requestId"]), stringValue(b["requestId"]))
	})
	for _, record := range ordered {
		recurrence := stringValue(record["recurrenceId"])
		properties := s.base
		if recurrence != "" {
			properties = s.overrides[recurrence]
			if properties == nil {
				properties = map[string]any{}
				s.overrides[recurrence] = properties
			}
		}
		for key, value := range record["patch"].(map[string]any) {
			properties[key] = value
		}
		for _, value := range record["inherit"].([]any) {
			delete(properties, value.(string))
		}
		id := stringValue(record["id"])
		if !parented[id] {
			s.heads = append(s.heads, id)
		}
	}
	slices.Sort(s.heads)
	for recurrence, properties := range s.overrides {
		if len(properties) == 0 {
			delete(s.overrides, recurrence)
		}
	}
	return s, nil
}

// Properties resolves an occurrence against this actor's base values. A null
// override means the property's default; removing the override means inherit.
func (s *PersonalState) Properties(shared *State, recurrenceID string) (json.RawMessage, error) {
	if err := s.authorize(shared); err != nil {
		return nil, err
	}
	if recurrenceID != "" {
		if !date(recurrenceID) {
			return nil, ErrInvalid
		}
		if _, err := occurrence(shared.revisions[len(shared.revisions)-1]["event"].(map[string]any), recurrenceID); err != nil {
			return nil, err
		}
	}
	result := map[string]any{"keywords": nil, "color": nil, "freeBusyStatus": "busy", "useDefaultAlerts": false, "alerts": nil}
	for _, properties := range []map[string]any{s.base, s.overrides[recurrenceID]} {
		for key, value := range properties {
			if value == nil && key == "freeBusyStatus" {
				value = "busy"
			}
			if value == nil && key == "useDefaultAlerts" {
				value = false
			}
			result[key] = value
		}
	}
	return encode(result), nil
}

// Overrides projects only current shared occurrences. Accepted private history
// remains intact if a shared rule, start or exclusion changes later.
func (s *PersonalState) Overrides(shared *State) json.RawMessage {
	if s.authorize(shared) != nil {
		return nil
	}
	event := shared.revisions[len(shared.revisions)-1]["event"].(map[string]any)
	active := map[string]map[string]any{}
	for stamp, properties := range s.overrides {
		if _, err := occurrence(event, stamp); err == nil {
			active[stamp] = properties
		}
	}
	return encode(active)
}

func (s *PersonalState) Metadata(shared *State) (EventMetadata, error) {
	if err := s.authorize(shared); err != nil {
		return EventMetadata{}, err
	}
	result := shared.EventMetadata()
	result.UpdatedAt = max(result.UpdatedAt, s.updatedAt)
	return result, nil
}

// PreparePersonal creates a revision and its operation claim in one provider
// batch. No write is acknowledged until both records appear in authenticated
// recovery. The claim prevents changed retries from appending conflicting history.
func PreparePersonal(s *PersonalState, shared *State, requestID, recurrenceID string, patch json.RawMessage, inherit []string, now time.Time) ([]officialspaces.Create, error) {
	if err := s.authorize(shared); err != nil {
		return nil, err
	}
	properties, inherit, err := decodePersonalUpdate(requestID, recurrenceID, patch, inherit)
	if err != nil {
		return nil, err
	}
	record := map[string]any{}
	for key, value := range s.binding {
		record[key] = value
	}
	record["kind"], record["requestId"], record["recurrenceId"] = "revision", requestID, recurrenceID
	record["patch"], record["inherit"] = properties, inherit
	requestDigest := personalRequestDigest(record)
	if previous := s.requests[requestID]; previous != nil {
		if previous["requestDigest"] != requestDigest {
			return nil, ErrIdentity
		}
		return personalCreates(s.records[stringValue(previous["revision"])], previous), nil
	}
	if recurrenceID != "" {
		if _, err := occurrence(shared.revisions[len(shared.revisions)-1]["event"].(map[string]any), recurrenceID); err != nil {
			return nil, err
		}
	}
	stamp, valid := commitTimestamp(now)
	if !valid || len(s.heads) > 64 {
		return nil, ErrInvalid
	}
	if len(s.records) >= 2048 || s.stored >= storedBytes {
		return nil, ErrFull
	}
	record["committedAt"] = max(stamp, s.updatedAt)
	record["parents"], record["height"] = append([]string{}, s.heads...), json.Number(strconv.FormatInt(s.height+1, 10))
	record["id"] = "personal-revision-" + digest(record)
	claim := map[string]any{}
	for _, key := range personalBindingFields {
		claim[key] = record[key]
	}
	claim["kind"], claim["revision"], claim["requestDigest"] = "operation", record["id"], requestDigest
	claim["id"] = personalClaimID(claim)
	creates := personalCreates(record, claim)
	for _, create := range creates {
		if ValidatePersonalCreate(s.target.RepoDID, create.Collection, create.RKey, create.Value) != nil {
			return nil, ErrInvalid
		}
	}
	return creates, nil
}

// ValidPersonalRevision checks the actor-private state token format.
func ValidPersonalRevision(value string) bool {
	return personalDigestKey(value, "personal-state-")
}

// ValidatePersonalUpdate checks the request contract before provider access.
// Membership, occurrence existence and retry identity still require recovery.
func ValidatePersonalUpdate(requestID, recurrenceID string, patch json.RawMessage, inherit []string) error {
	_, _, err := decodePersonalUpdate(requestID, recurrenceID, patch, inherit)
	return err
}

func decodePersonalUpdate(requestID, recurrenceID string, patch json.RawMessage, inherit []string) (map[string]any, []string, error) {
	properties, err := decodeObject(patch)
	if err != nil || !validPersonalRequestID(requestID) {
		return nil, nil, ErrInvalid
	}
	inherit = append([]string{}, inherit...)
	slices.Sort(inherit)
	if validatePersonalPatch(properties, inherit, recurrenceID) != nil {
		return nil, nil, ErrInvalid
	}
	return properties, inherit, nil
}

func personalCreates(revision, claim map[string]any) []officialspaces.Create {
	result := []officialspaces.Create{}
	for _, record := range []map[string]any{revision, claim} {
		result = append(result, officialspaces.Create{Collection: calendar.PropertiesCollectionFor(stringValue(record["personalSpace"])), RKey: stringValue(record["id"]), Value: encode(map[string]any{"$type": calendar.PropertiesCollectionFor(stringValue(record["personalSpace"])), "payload": record})})
	}
	return result
}

func personalRequestDigest(record map[string]any) string {
	value := map[string]any{}
	for _, key := range append(append([]string{}, personalBindingFields...), "recurrenceId", "patch", "inherit") {
		value[key] = record[key]
	}
	return digest(value)
}

func personalClaimID(record map[string]any) string {
	value := map[string]any{}
	for _, key := range personalBindingFields {
		value[key] = record[key]
	}
	return "personal-request-" + digest(value)
}

func personalHeight(record map[string]any) int64 {
	height, _ := record["height"].(json.Number).Int64()
	return height
}

func validPersonalRequestID(value string) bool {
	if len(value) < 16 || len(value) > 256 {
		return false
	}
	for _, c := range value {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
