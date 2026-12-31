package calendarstate

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const sourcePreferenceType = "atproto-community-calendar"

// SourcePreferences contains only actor-private inclusion preferences. It has
// no event records and cannot change the shared calendar revision.
type SourcePreferences struct {
	target  officialspaces.Target
	actor   string
	records map[string]map[string]any
	claims  map[string]map[string]any
	head    string
	height  int64
	enabled bool
}

func (s *SourcePreferences) String() string   { return "calendarstate.SourcePreferences(redacted)" }
func (s *SourcePreferences) GoString() string { return s.String() }

// Revision is a stable optimistic-concurrency token for this actor's source
// preference history. A missing accepted record has the enabled default.
func (s *SourcePreferences) Revision() string {
	if s == nil || s.actor == "" || s.records == nil || s.claims == nil {
		return ""
	}
	return sourcePreferenceStateToken(s.target.SpaceURI, s.actor, s.head)
}

func sourcePreferenceStateToken(space, actor, head string) string {
	return "source-state-" + digest(map[string]any{"space": space, "actorDid": actor, "head": head})
}

func (s *SourcePreferences) Enabled() bool { return s != nil && s.enabled }

// Records returns an immutable copy of the validated source record inventory.
func (s *SourcePreferences) Records() []officialspaces.SourceAuthenticatedRecord {
	if s == nil {
		return nil
	}
	result := make([]officialspaces.SourceAuthenticatedRecord, 0, len(s.records)+len(s.claims))
	for _, collection := range []string{calendar.SourcesCollectionFor(s.target.SpaceURI)} {
		for key, record := range s.records {
			result = append(result, officialspaces.SourceAuthenticatedRecord{Collection: collection, RKey: key, Value: encode(map[string]any{"$type": collection, "payload": record})})
		}
		for key, record := range s.claims {
			result = append(result, officialspaces.SourceAuthenticatedRecord{Collection: collection, RKey: key, Value: encode(map[string]any{"$type": collection, "payload": record})})
		}
	}
	return result
}

func sourcePreferenceBinding(target officialspaces.Target, actor string) error {
	owner, err := calendar.ParsePersonalSpaceURI(target.SpaceURI)
	if err != nil || target.RepoDID != actor || owner != actor || (!officialspaces.ValidPersonalTarget(target) || target.Epoch != officialspaces.PersonalEpochForSpace(target.SpaceURI, true)) || target.Origin == "" {
		return ErrAccess
	}
	return nil
}

// RecoverSourcePreferences requires a sealed authenticated repository. The
// caller must also have verified the actor-only ACL for the exact Space.
func RecoverSourcePreferences(source *officialspaces.SourceAuthenticatedRepository, actor string, shared *State) (*SourcePreferences, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, ErrInvalid
	}
	records, err := source.LexRecords()
	if err != nil {
		return nil, ErrInvalid
	}
	state, err := recoverSourcePreferenceInventory(source.Target(), actor, records)
	if err != nil {
		return nil, err
	}
	properties := make([]officialspaces.SourceAuthenticatedRecord, 0)
	for _, record := range records {
		if record.Collection == calendar.PropertiesCollectionFor(source.Target().SpaceURI) {
			properties = append(properties, record)
		}
	}
	if len(properties) > 0 {
		if shared == nil {
			return nil, ErrAccess
		}
		target := source.Target()
		target.Epoch = officialspaces.CalendarPersonalPinnedEpoch
		if calendar.Namespace(target.SpaceURI) == calendar.CanonicalPersonalSpaceType {
			target.Epoch = officialspaces.CalendarPersonalCanonicalEpoch
		}
		if _, err := recoverPersonalInventory(target, properties, shared, actor); err != nil {
			return nil, err
		}
	}
	return state, nil
}

func BeginSourcePreferences(source *officialspaces.EmptyPersonalSource, actor string) (*SourcePreferences, error) {
	if source == nil || source.ValidateSeal() != nil || sourcePreferenceBinding(source.Target(), actor) != nil {
		return nil, ErrInvalid
	}
	return recoverSourcePreferenceInventory(source.Target(), actor, nil)
}

// recoverSourcePreferenceInventory is kept internal so untrusted record slices
// cannot be mistaken for provider-authenticated state.
func recoverSourcePreferenceInventory(target officialspaces.Target, actor string, inventory []officialspaces.SourceAuthenticatedRecord) (*SourcePreferences, error) {
	if err := sourcePreferenceBinding(target, actor); err != nil {
		return nil, err
	}
	if len(inventory) > maxRecords {
		return nil, ErrInvalid
	}
	state := &SourcePreferences{target: target, actor: actor, records: map[string]map[string]any{}, claims: map[string]map[string]any{}, enabled: true}
	seen := map[string]bool{}
	total := 0
	for _, record := range inventory {
		total += len(record.Value)
		if total > maxRecordBytes {
			return nil, ErrInvalid
		}
		identity := record.Collection + "/" + record.RKey
		if seen[identity] {
			return nil, ErrInvalid
		}
		seen[identity] = true
		switch record.Collection {
		case calendar.PropertiesCollectionFor(target.SpaceURI):
			if ValidatePersonalCreate(actor, record.Collection, record.RKey, record.Value) != nil {
				return nil, ErrInvalid
			}
			obj, _ := decodeObject(record.Value)
			payload, _ := obj["payload"].(map[string]any)
			if payload["personalSpace"] != target.SpaceURI {
				return nil, ErrAccess
			}
			// These are old private reminder records. Their separate reducer owns
			// their history; source preference recovery only validates and ignores them.
		case calendar.SourcesCollectionFor(target.SpaceURI):
			if ValidateSourcePreferenceCreate(actor, record.Collection, record.RKey, record.Value) != nil {
				return nil, ErrInvalid
			}
			obj, _ := decodeObject(record.Value)
			payload, _ := obj["payload"].(map[string]any)
			if payload["personalSpace"] != target.SpaceURI || payload["actorDid"] != actor {
				return nil, ErrAccess
			}
			if payload["kind"] == "revision" {
				state.records[record.RKey] = payload
			} else {
				requestID := stringValue(payload["requestId"])
				if state.claims[requestID] != nil {
					return nil, ErrIdentity
				}
				state.claims[requestID] = payload
			}
		default:
			return nil, ErrInvalid
		}
	}
	if len(state.records) != len(state.claims) || len(state.records) > 2048 {
		return nil, ErrInvalid
	}
	var latest map[string]any
	for id, revision := range state.records {
		claim := state.claims[stringValue(revision["requestId"])]
		if claim == nil || claim["revision"] != id || claim["requestDigest"] != sourcePreferenceRequestDigest(revision) {
			return nil, ErrIdentity
		}
		height, ok := revision["height"].(json.Number)
		if !ok {
			return nil, ErrInvalid
		}
		value, err := height.Int64()
		if err != nil || value < 1 || value > 2048 {
			return nil, ErrInvalid
		}
		parent := stringValue(revision["parent"])
		if revision["baseState"] != sourcePreferenceStateToken(target.SpaceURI, actor, parent) {
			return nil, ErrIdentity
		}
		if value == 1 {
			if parent != "" {
				return nil, ErrInvalid
			}
		} else {
			parentRevision := state.records[parent]
			if parentRevision == nil || sourcePreferenceHeight(parentRevision) != value-1 {
				return nil, ErrInvalid
			}
			parentTime, parentErr := parseSourcePreferenceTimestamp(stringValue(parentRevision["committedAt"]))
			revisionTime, revisionErr := parseSourcePreferenceTimestamp(stringValue(revision["committedAt"]))
			if parentErr != nil || revisionErr != nil || parentTime.After(revisionTime) {
				return nil, ErrInvalid
			}
		}
		if latest == nil || value > sourcePreferenceHeight(latest) || value == sourcePreferenceHeight(latest) && id > stringValue(latest["id"]) {
			latest = revision
		}
	}
	if len(state.records) > 0 {
		// This profile serializes writes. Forks and orphan revisions are invalid.
		children := map[string]int{}
		for _, revision := range state.records {
			parent := stringValue(revision["parent"])
			if parent != "" {
				children[parent]++
				if children[parent] > 1 {
					return nil, ErrConflict
				}
			}
		}
		for id := range state.records {
			if id != stringValue(latest["id"]) && children[id] != 1 {
				return nil, ErrInvalid
			}
		}
		state.head = stringValue(latest["id"])
		state.height = sourcePreferenceHeight(latest)
		state.enabled = latest["enabled"].(bool)
	}
	return state, nil
}

// PrepareSourcePreference creates one immutable revision and request claim.
// The caller serializes the operation and reads the resulting full repository
// again before acknowledging success.
func (s *SourcePreferences) PrepareSourcePreference(actor, requestID, baseState string, enabled bool, now time.Time) ([]officialspaces.Create, error) {
	if s == nil || sourcePreferenceBinding(s.target, actor) != nil || actor != s.actor || !validPersonalRequestID(requestID) || !ValidSourcePreferenceRevision(baseState) {
		return nil, ErrInvalid
	}
	digestValue := digest(map[string]any{"personalSpace": s.target.SpaceURI, "actorDid": actor, "sourceId": "atmo", "baseState": baseState, "enabled": enabled})
	if previous := s.claims[requestID]; previous != nil {
		if previous["requestDigest"] != digestValue {
			return nil, ErrIdentity
		}
		return nil, nil
	}
	if baseState != s.Revision() {
		return nil, ErrConflict
	}
	stamp, valid := commitTimestamp(now)
	if !valid {
		return nil, ErrInvalid
	}
	if s.height >= 2048 || len(s.records) >= 2048 {
		return nil, ErrFull
	}
	if s.head != "" {
		parentTime, err := time.Parse(time.RFC3339Nano, stringValue(s.records[s.head]["committedAt"]))
		currentTime, errCurrent := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || errCurrent != nil {
			return nil, ErrInvalid
		}
		if currentTime.Before(parentTime) {
			stamp = parentTime.UTC().Format(time.RFC3339Nano)
		}
	}
	revision := map[string]any{"personalSpace": s.target.SpaceURI, "actorDid": actor, "sourceId": "atmo", "sourceType": sourcePreferenceType,
		"kind": "revision", "requestId": requestID, "parent": s.head, "baseState": baseState,
		"height": json.Number(strconv.FormatInt(s.height+1, 10)), "committedAt": stamp, "enabled": enabled}
	revision["id"] = "source-revision-" + digest(revision)
	claim := map[string]any{"personalSpace": s.target.SpaceURI, "actorDid": actor, "sourceId": "atmo", "sourceType": sourcePreferenceType,
		"kind": "operation", "id": "source-request-" + digest(map[string]any{"space": s.target.SpaceURI, "actorDid": actor, "requestId": requestID}),
		"requestId": requestID, "revision": revision["id"], "requestDigest": digestValue}
	creates := []officialspaces.Create{sourcePreferenceCreate(revision), sourcePreferenceCreate(claim)}
	for _, create := range creates {
		if ValidateSourcePreferenceCreate(actor, create.Collection, create.RKey, create.Value) != nil {
			return nil, ErrInvalid
		}
	}
	return creates, nil
}

func sourcePreferenceCreate(payload map[string]any) officialspaces.Create {
	return officialspaces.Create{Collection: calendar.SourcesCollectionFor(stringValue(payload["personalSpace"])), RKey: stringValue(payload["id"]), Value: encode(map[string]any{"$type": calendar.SourcesCollectionFor(stringValue(payload["personalSpace"])), "payload": payload})}
}

func sourcePreferenceRequestDigest(revision map[string]any) string {
	return digest(map[string]any{"personalSpace": revision["personalSpace"], "actorDid": revision["actorDid"], "sourceId": revision["sourceId"], "baseState": revision["baseState"], "enabled": revision["enabled"]})
}

func sourcePreferenceHeight(record map[string]any) int64 {
	value, _ := record["height"].(json.Number).Int64()
	return value
}

func ValidSourcePreferenceRevision(value string) bool {
	return personalDigestKey(value, "source-state-")
}

// ValidateSourcePreferenceCreate validates one exact append-only source record.
// Current membership and causal history are checked again during recovery.
func ValidateSourcePreferenceCreate(repo, collection, rkey string, value json.RawMessage) error {
	if collection != calendar.PersonalSourcesCollection && collection != calendar.CanonicalPersonalSpaceType+".sources" {
		return ErrInvalid
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return ErrInvalid
	}
	obj, err := decodeObject(value)
	if err != nil {
		return err
	}
	envelope, err := object(obj, []string{"$type", "payload"}, []string{"$type", "payload"})
	if err != nil || envelope["$type"] != collection {
		return ErrInvalid
	}
	payload, ok := envelope["payload"].(map[string]any)
	if !ok {
		return ErrInvalid
	}
	fields := []string{"personalSpace", "actorDid", "sourceId", "sourceType", "kind", "id", "requestId"}
	switch payload["kind"] {
	case "revision":
		fields = append(fields, "parent", "baseState", "height", "committedAt", "enabled")
	case "operation":
		fields = append(fields, "revision", "requestDigest")
	default:
		return ErrInvalid
	}
	if _, err := object(payload, fields, fields); err != nil || payload["id"] != rkey || payload["sourceId"] != "atmo" || payload["sourceType"] != sourcePreferenceType || !validPersonalRequestID(stringValue(payload["requestId"])) {
		return ErrInvalid
	}
	actor, ok := payload["actorDid"].(string)
	if !ok || actor != repo {
		return ErrAccess
	}
	space, ok := payload["personalSpace"].(string)
	if !ok {
		return ErrAccess
	}
	if _, err := calendar.PersonalSourceRecordURI(space, repo, collection, rkey); err != nil {
		return ErrAccess
	}
	if payload["kind"] == "operation" {
		if !personalDigestKey(stringValue(payload["revision"]), "source-revision-") || !personalDigestKey(stringValue(payload["requestDigest"]), "") {
			return ErrInvalid
		}
		want := "source-request-" + digest(map[string]any{"space": space, "actorDid": actor, "requestId": payload["requestId"]})
		if rkey != want {
			return ErrIdentity
		}
		return nil
	}
	if !validSourcePreferenceID(rkey) || !validPersonalRequestID(stringValue(payload["requestId"])) || !validCommitTimestamp(stringValue(payload["committedAt"])) {
		return ErrInvalid
	}
	if _, ok := payload["enabled"].(bool); !ok {
		return ErrInvalid
	}
	parent := stringValue(payload["parent"])
	baseState := stringValue(payload["baseState"])
	if !ValidSourcePreferenceRevision(baseState) || parent != "" && !personalDigestKey(parent, "source-revision-") {
		return ErrInvalid
	}
	if height, ok := payload["height"].(json.Number); !ok {
		return ErrInvalid
	} else if parsed, err := height.Int64(); err != nil || parsed < 1 || parsed > 2048 || (parsed == 1) != (parent == "") {
		return ErrInvalid
	}
	commitment := map[string]any{}
	for key, item := range payload {
		if key != "id" {
			commitment[key] = item
		}
	}
	if rkey != "source-revision-"+digest(commitment) {
		return ErrIdentity
	}
	return nil
}

func validSourcePreferenceID(value string) bool { return personalDigestKey(value, "source-revision-") }

func parseSourcePreferenceTimestamp(stamp string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, stamp)
}
