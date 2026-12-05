package oauthclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

// CalendarPersonalScopes authorizes only the actor's append-only properties
// repository, separately from shared calendar and membership grants.
func CalendarPersonalScopes(actorDID, spaceKey string, namespace ...string) ([]string, error) {
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil {
		return nil, err
	}
	ns, err := calendarNamespace(true, namespace...)
	if err != nil {
		return nil, err
	}
	grant := spaceGrant{spaceType: ns, authority: did.String(), skey: key.String(), collection: []string{ns + ".properties"}, action: []string{"read", "create"}}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}

func ValidateCalendarPersonalGrant(scopes []string, actorDID, spaceKey string, namespace ...string) error {
	ns, err := calendarNamespace(true, namespace...)
	if err != nil {
		return err
	}
	return validateCalendarPersonalGrant(scopes, actorDID, spaceKey, ns+".properties", ns)
}

func CalendarPersonalSourcesScopes(actorDID, spaceKey string, namespace ...string) ([]string, error) {
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil {
		return nil, err
	}
	ns, err := calendarNamespace(true, namespace...)
	if err != nil {
		return nil, err
	}
	grant := spaceGrant{spaceType: ns, authority: did.String(), skey: key.String(), collection: []string{ns + ".sources"}, action: []string{"read", "create"}}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}

func ValidateCalendarPersonalSourcesGrant(scopes []string, actorDID, spaceKey string, namespace ...string) error {
	ns, err := calendarNamespace(true, namespace...)
	if err != nil {
		return err
	}
	return validateCalendarPersonalGrant(scopes, actorDID, spaceKey, ns+".sources", ns)
}

func validateCalendarPersonalGrant(scopes []string, actorDID, spaceKey, collection, namespace string) error {
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil {
		return err
	}
	if len(scopes) != 2 {
		return errors.New("oauthclient: invalid personal calendar grant")
	}
	identity, spaces := 0, 0
	for _, scope := range scopes {
		if scope == "atproto" {
			identity++
			continue
		}
		spaces++
		grant, err := parseSpaceGrant(scope)
		if err != nil || grant.spaceType != namespace || grant.authority != did.String() || grant.skey != key.String() || !sameStringSet(grant.collection, []string{collection}) || !sameStringSet(grant.action, []string{"read", "create"}) || len(grant.manage) != 0 {
			return errors.New("oauthclient: invalid personal calendar grant")
		}
	}
	if identity != 1 || spaces != 1 {
		return errors.New("oauthclient: invalid personal calendar grant")
	}
	return nil
}

func NewCalendarPersonal(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantCalendarPersonal)
}

func NewCalendarPersonalSources(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantCalendarPersonalSources)
}

func validCalendarPersonalRequest(req *http.Request, endpoint, actor, key string, namespace ...string) bool {
	ns, err := calendarNamespace(true, namespace...)
	if err != nil {
		return false
	}
	return validPersonalSpaceRequest(req, endpoint, actor, key, ns, []string{ns + ".properties"}, false)
}

func validCalendarPersonalSourcesRequest(req *http.Request, endpoint, actor, key string, namespace ...string) bool {
	ns, err := calendarNamespace(true, namespace...)
	if err != nil {
		return false
	}
	return validPersonalSpaceRequest(req, endpoint, actor, key, ns, []string{ns + ".sources"}, false)
}

func validPersonalSpaceRequest(req *http.Request, endpoint, actor, key, spaceType string, collections []string, singleCollectionBatch bool) bool {
	return validSpaceRequest(req, endpoint, actor, key, spaceType, collections, singleCollectionBatch, true)
}

func validSpaceRequest(req *http.Request, endpoint, actor, key, spaceType string, collections []string, singleCollectionBatch, requireAllCollections bool) bool {
	if req.URL.User != nil || req.URL.RawPath != "" || req.URL.Fragment != "" || req.URL.Opaque != "" || req.URL.ForceQuery {
		return false
	}
	space := spaceuri.Wire("at://" + actor + "/space/" + spaceType + "/" + key)
	if endpoint == "com.atproto.space.getSpace" || endpoint == "com.atproto.memberspace.listMembers" {
		q, err := url.ParseQuery(req.URL.RawQuery)
		if err != nil || req.Method != http.MethodGet || (req.Body != nil && req.Body != http.NoBody) || len(q["space"]) != 1 || q.Get("space") != space {
			return false
		}
		if endpoint == "com.atproto.space.getSpace" {
			return len(q) == 1
		}
		if len(q["limit"]) != 1 || q.Get("limit") != "100" {
			return false
		}
		if cursor, present := q["cursor"]; present {
			if len(q) != 3 || len(cursor) != 1 || len(cursor[0]) > 256 {
				return false
			}
			_, err := syntax.ParseDID(cursor[0])
			return err == nil
		}
		return len(q) == 2
	}
	if endpoint == delegationEndpoint {
		q, err := url.ParseQuery(req.URL.RawQuery)
		return err == nil && req.Method == http.MethodGet && (req.Body == nil || req.Body == http.NoBody) && len(q) == 1 && len(q["space"]) == 1 && q.Get("space") == space
	}
	if endpoint != "com.atproto.space.applyWrites" || req.Method != http.MethodPost || req.URL.RawQuery != "" || req.URL.ForceQuery || req.Body == nil {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, 1_000_001))
	_ = req.Body.Close()
	if err != nil || len(data) > 1_000_000 {
		return false
	}
	// Bind retries to the checked bytes, including callers with a custom GetBody.
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	req.Body, _ = req.GetBody()
	req.ContentLength = int64(len(data))
	req.TransferEncoding = nil
	fields, ok := personalRequestFields(data)
	if !ok || len(fields) != 4 || !personalStringField(fields, "space", space) || !personalStringField(fields, "repo", actor) || !bytes.Equal(fields["validate"], []byte("false")) {
		return false
	}
	var writes []json.RawMessage
	if json.Unmarshal(fields["writes"], &writes) != nil || len(writes) == 0 || len(writes) > 200 {
		return false
	}
	batchCollection := ""
	seenCollections := make(map[string]bool)
	for _, write := range writes {
		fields, ok := personalRequestFields(write)
		if !ok || len(fields) != 4 || !personalStringField(fields, "$type", endpoint+"#create") {
			return false
		}
		var collection string
		if json.Unmarshal(fields["collection"], &collection) != nil || !slices.Contains(collections, collection) || singleCollectionBatch && batchCollection != "" && batchCollection != collection {
			return false
		}
		if requireAllCollections && !singleCollectionBatch && len(collections) > 1 && seenCollections[collection] {
			return false
		}
		batchCollection = collection
		seenCollections[collection] = true
		var rkey string
		if json.Unmarshal(fields["rkey"], &rkey) != nil || rkey == "*" {
			return false
		}
		if _, err := syntax.ParseRecordKey(rkey); err != nil {
			return false
		}
		value, ok := personalRequestFields(fields["value"])
		if !ok || !personalStringField(value, "$type", collection) {
			return false
		}
	}
	// Contacts must append one revision and its operation claim atomically.
	if requireAllCollections && !singleCollectionBatch && len(collections) > 1 {
		return len(seenCollections) == len(collections)
	}
	return true
}

func personalStringField(fields map[string]json.RawMessage, name, want string) bool {
	var value string
	return json.Unmarshal(fields[name], &value) == nil && value == want
}

func personalRequestFields(data []byte) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		fields[name] = value
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, false
	}
	return fields, true
}
