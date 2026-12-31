package contactstate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/canonicaljson"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

var (
	ErrInvalid   = errors.New("contactstate: invalid contact history")
	ErrAccess    = errors.New("contactstate: contact history access denied")
	ErrConflict  = errors.New("contactstate: contact history conflict")
	ErrIdentity  = errors.New("contactstate: request identity conflict")
	ErrNotFound  = errors.New("contactstate: contact not found")
	ErrTombstone = errors.New("contactstate: deleted contact cannot be restored")
	ErrFull      = errors.New("contactstate: no room left")
)

const (
	// Reading accepts all that one verified export of a repository can carry,
	// so no address book is refused for its size alone.
	maxHistoryRecords = 100_000
	maxHistoryBytes   = 64 << 20
	maxHistoryHeight  = maxHistoryRecords / 2

	// Writing stops much earlier. An export above 16 MiB takes the slow SDK
	// verifier, which cannot finish within one request. The history and the
	// reserve for deletions stay below that. A deletion may pass storedBytes by
	// deleteMargin, for books that were written without a reserve.
	storedBytes  = 15 << 20
	deleteMargin = 512 << 10
	// deleteBytes covers the two records of one deletion.
	deleteBytes = 2 << 10
	// framing bounds the length prefixes of one record in an export.
	framing = 8

	// The API and Inbox answer with the whole book and allow 8 MiB for it.
	maxBookBytes    = 8<<20 - 64<<10
	bookEntryBytes  = 80
	maxContactBytes = 64 << 10
	maxContactCount = 2048
)

var stableID = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var requestIDPattern = regexp.MustCompile(`^[!-~]{16,256}$`)

type Operation string

const (
	CreateContact Operation = "create"
	UpdateContact Operation = "update"
	DeleteContact Operation = "delete"
)

type ContactRequest struct {
	RequestID string          `json:"requestId"`
	BaseState string          `json:"baseState"`
	Operation Operation       `json:"operation"`
	ContactID string          `json:"contactId"`
	Card      json.RawMessage `json:"card,omitempty"`
}

type Contact struct {
	ID      string          `json:"id"`
	Card    json.RawMessage `json:"card,omitempty"`
	Deleted bool            `json:"deleted"`
}

type State struct {
	target    officialspaces.Target
	actor     string
	revisions map[string]map[string]any
	claims    map[string]map[string]any
	contacts  map[string]Contact
	inventory []officialspaces.SourceAuthenticatedRecord
	heads     []string
	height    int64
}

func (s *State) String() string   { return "contactstate.State(redacted)" }
func (s *State) GoString() string { return s.String() }

func Recover(source *officialspaces.SourceAuthenticatedRepository, actor string) (*State, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, ErrInvalid
	}
	records, err := source.LexRecords()
	if err != nil {
		return nil, ErrInvalid
	}
	return recoverRecords(source.Target(), records, actor)
}

func Begin(source *officialspaces.EmptyPersonalSource, actor string) (*State, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, ErrInvalid
	}
	return recoverRecords(source.Target(), nil, actor)
}

func recoverRecords(target officialspaces.Target, records []officialspaces.SourceAuthenticatedRecord, actor string) (*State, error) {
	owner, err := contacts.ParseSpaceURI(target.SpaceURI)
	if err != nil || owner != actor || target.RepoDID != actor || !contacts.ValidProfile(target.SpaceURI, target.Epoch) || actor == "" || target.Origin == "" {
		return nil, ErrAccess
	}
	if len(records) > maxHistoryRecords {
		return nil, ErrInvalid
	}
	state := &State{target: target, actor: actor, revisions: map[string]map[string]any{}, claims: map[string]map[string]any{}, contacts: map[string]Contact{}}
	seen := map[string]bool{}
	total := 0
	for _, record := range records {
		total += len(record.Value)
		identity := record.Collection + "/" + record.RKey
		if total > maxHistoryBytes || seen[identity] || !contacts.AllowedCollection(record.Collection) {
			return nil, ErrInvalid
		}
		seen[identity] = true
		state.inventory = append(state.inventory, officialspaces.SourceAuthenticatedRecord{Collection: record.Collection, RKey: record.RKey, Value: append(json.RawMessage(nil), record.Value...)})
		if err := ValidateCreate(actor, record.Collection, record.RKey, record.Value); err != nil {
			return nil, err
		}
		obj, err := decodeObject(record.Value)
		if err != nil {
			return nil, ErrInvalid
		}
		payload := obj["payload"].(map[string]any)
		if payload["personalSpace"] != target.SpaceURI || payload["actorDid"] != actor {
			return nil, ErrAccess
		}
		if record.Collection == contacts.ContactCollection {
			state.revisions[record.RKey] = payload
		} else {
			requestID := stringValue(payload["requestId"])
			if state.claims[requestID] != nil {
				return nil, ErrIdentity
			}
			state.claims[requestID] = payload
		}
	}
	if len(state.revisions) != len(state.claims) {
		return nil, ErrInvalid
	}
	ordered := make([]map[string]any, 0, len(state.revisions))
	children := map[string]int{}
	for id, revision := range state.revisions {
		claim := state.claims[stringValue(revision["requestId"])]
		if claim == nil || claim["revision"] != id || claim["requestDigest"] != requestDigest(revision) {
			return nil, ErrIdentity
		}
		parents, ok := revision["parents"].([]any)
		if !ok || len(parents) > 64 {
			return nil, ErrInvalid
		}
		parentHeight := int64(0)
		parentIDs := make([]string, 0, len(parents))
		for _, value := range parents {
			parentKey, ok := value.(string)
			parent := state.revisions[parentKey]
			if !ok || parent == nil || revisionHeight(parent) >= revisionHeight(revision) {
				return nil, ErrInvalid
			}
			parentTime, parentErr := time.Parse(time.RFC3339Nano, stringValue(parent["committedAt"]))
			revisionTime, revisionErr := time.Parse(time.RFC3339Nano, stringValue(revision["committedAt"]))
			if parentErr != nil || revisionErr != nil || revisionTime.Before(parentTime) {
				return nil, ErrInvalid
			}
			parentIDs = append(parentIDs, parentKey)
			parentHeight = max(parentHeight, revisionHeight(parent))
			children[parentKey]++
		}
		slices.Sort(parentIDs)
		if revision["baseState"] != stateRevision(target, actor, parentIDs) {
			return nil, ErrInvalid
		}
		if revisionHeight(revision) != parentHeight+1 {
			return nil, ErrInvalid
		}
		ordered = append(ordered, revision)
		state.height = max(state.height, revisionHeight(revision))
	}
	for id := range state.revisions {
		if children[id] == 0 {
			state.heads = append(state.heads, id)
		}
	}
	slices.Sort(state.heads)
	slices.SortFunc(ordered, func(left, right map[string]any) int {
		if revisionHeight(left) < revisionHeight(right) {
			return -1
		}
		if revisionHeight(left) > revisionHeight(right) {
			return 1
		}
		return strings.Compare(stringValue(left["id"]), stringValue(right["id"]))
	})
	heads := map[string]bool{}
	for _, revision := range ordered {
		contactID := stringValue(revision["contactId"])
		current, exists := state.contacts[contactID]
		parents, _ := revision["parents"].([]any)
		// A revision that follows every head has all earlier revisions behind it,
		// so the state so far is its causal state. Only a fork needs the walk
		// through its own history.
		followed := map[string]bool{}
		for _, parent := range parents {
			if id := stringValue(parent); heads[id] {
				followed[id] = true
			}
		}
		joined := len(followed) == len(heads)
		var err error
		if joined {
			err = checkCausalOperation(revision, exists, current.Deleted)
		} else {
			err = validateCausalOperation(revision, state.revisions)
		}
		if err != nil {
			return nil, err
		}
		for _, parent := range parents {
			delete(heads, stringValue(parent))
		}
		heads[stringValue(revision["id"])] = true
		switch Operation(stringValue(revision["operation"])) {
		case CreateContact:
			if exists {
				// Parent validation rejects a causal duplicate create. This create is
				// a concurrent sibling, so deterministic revision order keeps the
				// first accepted card while retaining both source records.
				continue
			}
			state.contacts[contactID] = Contact{ID: contactID, Card: encodeCard(revision["card"])}
		case UpdateContact:
			if !exists {
				return nil, ErrInvalid
			}
			if current.Deleted {
				// Parent validation rejects causal resurrection. This update is a
				// concurrent sibling of the delete already applied here, so delete wins.
				continue
			}
			current.Card = encodeCard(revision["card"])
			state.contacts[contactID] = current
		case DeleteContact:
			if !exists {
				return nil, ErrInvalid
			}
			if current.Deleted {
				// A causally later duplicate delete is rejected above. Concurrent
				// deletes are equivalent and leave the tombstone in place.
				continue
			}
			state.contacts[contactID] = Contact{ID: contactID, Deleted: true}
		default:
			return nil, ErrInvalid
		}
	}
	return state, nil
}

func (s *State) Revision() string {
	if s == nil {
		return ""
	}
	return stateRevision(s.target, s.actor, s.heads)
}

func stateRevision(target officialspaces.Target, actor string, heads []string) string {
	if len(heads) <= 1 {
		head := ""
		if len(heads) == 1 {
			head = heads[0]
		}
		return "contact-state-" + digest(map[string]any{"space": target.SpaceURI, "actorDid": actor, "head": head})
	}
	return "contact-state-" + digest(map[string]any{"space": target.SpaceURI, "actorDid": actor, "heads": heads})
}

func validateCausalOperation(revision map[string]any, revisions map[string]map[string]any) error {
	exists, deleted := false, false
	contactID := stringValue(revision["contactId"])
	parents, _ := revision["parents"].([]any)
	stack := append([]any(nil), parents...)
	seen := map[string]bool{}
	for len(stack) > 0 {
		last := len(stack) - 1
		id, _ := stack[last].(string)
		stack = stack[:last]
		if seen[id] {
			continue
		}
		seen[id] = true
		parent := revisions[id]
		if parent == nil {
			continue
		}
		if stringValue(parent["contactId"]) == contactID {
			exists = true
			if Operation(stringValue(parent["operation"])) == DeleteContact {
				deleted = true
			}
		}
		parents, _ = parent["parents"].([]any)
		stack = append(stack, parents...)
	}
	return checkCausalOperation(revision, exists, deleted)
}

func checkCausalOperation(revision map[string]any, exists, deleted bool) error {
	switch Operation(stringValue(revision["operation"])) {
	case CreateContact:
		if deleted {
			return ErrTombstone
		}
		if exists {
			return ErrIdentity
		}
	case UpdateContact:
		if !exists {
			return ErrInvalid
		}
		if deleted {
			return ErrTombstone
		}
	case DeleteContact:
		if !exists || deleted {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func (s *State) Get(id string) (Contact, bool) {
	if s == nil {
		return Contact{}, false
	}
	contact, ok := s.contacts[id]
	contact.Card = append(json.RawMessage(nil), contact.Card...)
	return contact, ok
}

func (s *State) List() []Contact {
	if s == nil {
		return nil
	}
	result := make([]Contact, 0, len(s.contacts))
	for _, contact := range s.contacts {
		if !contact.Deleted {
			contact.Card = append(json.RawMessage(nil), contact.Card...)
			result = append(result, contact)
		}
	}
	slices.SortFunc(result, func(a, b Contact) int { return strings.Compare(a.ID, b.ID) })
	return result
}

// Prepare builds the immutable revision and request claim. An exact
// retry returns the existing create records. The provider only supports
// create operations, so recover the complete source before acknowledging
// the write.
func (s *State) Prepare(actor string, request ContactRequest, now time.Time) ([]officialspaces.Create, error) {
	if s == nil || actor != s.actor || actor != s.target.RepoDID || !validRequestID(request.RequestID) || !ValidRevision(request.BaseState) || !stableID.MatchString(request.ContactID) {
		return nil, ErrAccess
	}
	if request.Operation != CreateContact && request.Operation != UpdateContact && request.Operation != DeleteContact {
		return nil, ErrInvalid
	}
	card, err := validateCard(request.ContactID, request.Card, request.Operation)
	if err != nil {
		return nil, err
	}
	digestValue := digest(map[string]any{"personalSpace": s.target.SpaceURI, "actorDid": actor, "requestId": request.RequestID,
		"baseState": request.BaseState, "operation": request.Operation, "contactId": request.ContactID, "card": card})
	if previous := s.claims[request.RequestID]; previous != nil {
		if previous["requestDigest"] != digestValue {
			return nil, ErrIdentity
		}
		return s.createsFor(s.revisions[stringValue(previous["revision"])], previous), nil
	}
	if request.BaseState != s.Revision() {
		return nil, ErrConflict
	}
	current, exists := s.contacts[request.ContactID]
	switch request.Operation {
	case CreateContact:
		if exists {
			if current.Deleted {
				return nil, ErrTombstone
			}
			return nil, ErrIdentity
		}
		if s.liveContactCount() >= maxContactCount {
			return nil, ErrFull
		}
	case UpdateContact, DeleteContact:
		if !exists {
			return nil, ErrNotFound
		}
		if current.Deleted {
			return nil, ErrTombstone
		}
	}
	stamp := now.UTC().Format(time.RFC3339Nano)
	if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
		return nil, ErrInvalid
	}
	for _, head := range s.heads {
		parentStamp := stringValue(s.revisions[head]["committedAt"])
		parentTime, e1 := time.Parse(time.RFC3339Nano, parentStamp)
		currentTime, e2 := time.Parse(time.RFC3339Nano, stamp)
		if e1 != nil || e2 != nil {
			return nil, ErrInvalid
		}
		if currentTime.Before(parentTime) {
			stamp = parentTime.UTC().Format(time.RFC3339Nano)
		}
	}
	if len(s.heads) > 64 {
		return nil, ErrInvalid
	}
	parents := append([]string{}, s.heads...)
	revision := map[string]any{"personalSpace": s.target.SpaceURI, "actorDid": actor, "jsContactVersion": contacts.JSContactVersion, "kind": "revision", "contactId": request.ContactID,
		"requestId": request.RequestID, "operation": string(request.Operation), "baseState": request.BaseState,
		"parents": parents, "height": s.height + 1, "committedAt": stamp}
	if request.Operation != DeleteContact {
		revision["card"] = card
	}
	revision["id"] = "contact-revision-" + digest(revision)
	claim := map[string]any{"personalSpace": s.target.SpaceURI, "actorDid": actor, "kind": "operation", "id": claimID(s.target.SpaceURI, actor, request.RequestID),
		"requestId": request.RequestID, "revision": revision["id"], "requestDigest": digestValue}
	creates := s.createsFor(revision, claim)
	for _, create := range creates {
		if ValidateCreate(actor, create.Collection, create.RKey, create.Value) != nil {
			return nil, ErrInvalid
		}
	}
	if !s.fits(request, card, creates) {
		return nil, ErrFull
	}
	return creates, nil
}

// fits reports that the book stays readable after the creates, with room left
// to delete each contact. A deletion itself only has to fit in the history.
func (s *State) fits(request ContactRequest, card json.RawMessage, creates []officialspaces.Create) bool {
	stored := 0
	for _, record := range s.inventory {
		stored += len(record.Collection) + len(record.RKey) + len(record.Value) + framing
	}
	for _, create := range creates {
		stored += len(create.Collection) + len(create.RKey) + len(create.Value) + framing
	}
	if request.Operation == DeleteContact {
		return stored <= storedBytes+deleteMargin
	}
	before, live := 0, 1
	for id, contact := range s.contacts {
		if contact.Deleted {
			continue
		}
		before += bookEntry(contact.Card)
		if id != request.ContactID {
			live++
		}
	}
	after := before + bookEntry(card)
	if request.Operation == UpdateContact {
		after -= bookEntry(s.contacts[request.ContactID].Card)
	}
	// An edit that shortens a book that is too large may pass.
	return stored+live*deleteBytes <= storedBytes && (after <= maxBookBytes || after <= before)
}

// bookEntry is the size of one contact in the API answer, which escapes HTML
// characters.
func bookEntry(card json.RawMessage) int {
	encoded, _ := json.Marshal(card)
	return len(encoded) + bookEntryBytes
}

func (s *State) createsFor(revision, claim map[string]any) []officialspaces.Create {
	result := make([]officialspaces.Create, 0, 2)
	for _, item := range []struct {
		collection string
		payload    map[string]any
	}{{contacts.ContactCollection, revision}, {contacts.OperationCollection, claim}} {
		value := canonicaljson.Encode(map[string]any{"$type": item.collection, "payload": item.payload})
		result = append(result, officialspaces.Create{Collection: item.collection, RKey: stringValue(item.payload["id"]), Value: value})
	}
	return result
}

func ValidateCreate(repo, collection, rkey string, value json.RawMessage) error {
	if !contacts.AllowedCollection(collection) || len(value) == 0 || len(value) > maxContactBytes {
		return ErrInvalid
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return ErrInvalid
	}
	obj, err := decodeObject(value)
	if err != nil || len(obj) != 2 || obj["$type"] != collection {
		return ErrInvalid
	}
	payload, ok := obj["payload"].(map[string]any)
	if !ok {
		return ErrInvalid
	}
	if payload["actorDid"] != repo {
		return ErrAccess
	}
	space := stringValue(payload["personalSpace"])
	if owner, err := contacts.ParseSpaceURI(space); err != nil || owner != repo || !contacts.AllowedCollection(collection) {
		return ErrAccess
	}
	if collection == contacts.OperationCollection {
		fields := []string{"personalSpace", "actorDid", "kind", "id", "requestId", "revision", "requestDigest"}
		if !exactKeys(payload, fields) || payload["kind"] != "operation" || payload["id"] != rkey || !validRequestID(stringValue(payload["requestId"])) || !validDigestKey(stringValue(payload["revision"]), "contact-revision-") || !validDigestKey(stringValue(payload["requestDigest"]), "") || rkey != claimID(space, repo, stringValue(payload["requestId"])) {
			return ErrInvalid
		}
		return nil
	}
	fields := []string{"personalSpace", "actorDid", "jsContactVersion", "kind", "id", "contactId", "requestId", "operation", "baseState", "parents", "height", "committedAt"}
	operation := Operation(stringValue(payload["operation"]))
	if operation == DeleteContact {
		if !exactKeys(payload, fields) {
			return ErrInvalid
		}
	} else {
		fields = append(fields, "card")
		if !exactKeys(payload, fields) {
			return ErrInvalid
		}
		card, err := json.Marshal(payload["card"])
		_, cardErr := validateCard(stringValue(payload["contactId"]), card, operation)
		if err != nil || cardErr != nil {
			return ErrInvalid
		}
	}
	if payload["kind"] != "revision" || payload["jsContactVersion"] != contacts.JSContactVersion || payload["id"] != rkey || !stableID.MatchString(stringValue(payload["contactId"])) || !validRequestID(stringValue(payload["requestId"])) || !ValidRevision(stringValue(payload["baseState"])) {
		return ErrInvalid
	}
	if operation != CreateContact && operation != UpdateContact && operation != DeleteContact {
		return ErrInvalid
	}
	parents, ok := payload["parents"].([]any)
	height := integer(payload["height"])
	if !ok || len(parents) > 64 || height < 1 || height > maxHistoryHeight || !validTimestamp(stringValue(payload["committedAt"])) {
		return ErrInvalid
	}
	if (height == 1) != (len(parents) == 0) {
		return ErrInvalid
	}
	for _, parent := range parents {
		if !validDigestKey(stringValue(parent), "contact-revision-") || parent == rkey {
			return ErrInvalid
		}
	}
	commitment := cloneMap(payload)
	delete(commitment, "id")
	if rkey != "contact-revision-"+digest(commitment) {
		return ErrIdentity
	}
	return nil
}

func validateCard(id string, card json.RawMessage, operation Operation) (json.RawMessage, error) {
	if operation == DeleteContact {
		if len(card) != 0 && !bytes.Equal(card, []byte("null")) {
			return nil, ErrInvalid
		}
		return nil, nil
	}
	if len(card) == 0 || len(card) > maxContactBytes {
		return nil, ErrInvalid
	}
	obj, err := decodeObject(card)
	if err != nil || obj["@type"] != "Card" || obj["version"] != "1.0" || obj["uid"] != id || containsUnsupportedMedia(obj, 0) {
		return nil, ErrInvalid
	}
	return canonicaljson.Encode(obj), nil
}

func containsUnsupportedMedia(value any, depth int) bool {
	if depth > 16 {
		return true
	}
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			lower := strings.ToLower(key)
			if lower == "photo" || lower == "photos" || lower == "media" || lower == "sharedwith" || lower == "sharing" {
				return true
			}
			if containsUnsupportedMedia(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, child := range item {
			if containsUnsupportedMedia(child, depth+1) {
				return true
			}
		}
	}
	return false
}

func exactKeys(value map[string]any, fields []string) bool {
	if len(value) != len(fields) {
		return false
	}
	for _, field := range fields {
		if _, ok := value[field]; !ok {
			return false
		}
	}
	return true
}

func validRequestID(value string) bool { return requestIDPattern.MatchString(value) }

func ValidRevision(value string) bool { return validDigestKey(value, "contact-state-") }

func claimID(space, actor, requestID string) string {
	return "contact-request-" + digest(map[string]any{"personalSpace": space, "actorDid": actor, "requestId": requestID})
}

func requestDigest(revision map[string]any) string {
	return digest(map[string]any{"personalSpace": revision["personalSpace"], "actorDid": revision["actorDid"], "requestId": revision["requestId"],
		"baseState": revision["baseState"], "operation": revision["operation"], "contactId": revision["contactId"], "card": revision["card"]})
}

func revisionHeight(revision map[string]any) int64 { return integer(revision["height"]) }

func validDigestKey(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+64 {
		return false
	}
	_, err := hex.DecodeString(value[len(prefix):])
	return err == nil && strings.ToLower(value[len(prefix):]) == value[len(prefix):]
}

func validTimestamp(value string) bool {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && parsed.UTC().Format(time.RFC3339Nano) == value
}

func digest(value any) string { return canonicaljson.Digest(value) }

func integer(value any) int64 {
	switch number := value.(type) {
	case json.Number:
		parsed, _ := number.Int64()
		return parsed
	case int64:
		return number
	case int:
		return int64(number)
	default:
		return -1
	}
}

func stringValue(value any) string {
	result, _ := value.(string)
	return result
}

func cloneMap(value map[string]any) map[string]any {
	result := make(map[string]any, len(value))
	for key, item := range value {
		result[key] = item
	}
	return result
}

func encodeCard(value any) json.RawMessage {
	return canonicaljson.Encode(value)
}

func decodeObject(value []byte) (map[string]any, error) {
	object, err := canonicaljson.DecodeObject(value, maxContactBytes)
	if err != nil {
		return nil, ErrInvalid
	}
	return object, nil
}

func (s *State) liveContactCount() int {
	count := 0
	for _, contact := range s.contacts {
		if !contact.Deleted {
			count++
		}
	}
	return count
}
