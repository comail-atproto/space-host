package oauthclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

// CalendarMembershipScopes separates owner management from ordinary calendar
// data access. The provider's manage=update permission also covers Space config;
// this profile's HTTP doer permits only member inspection and mutation.
func CalendarMembershipScopes(authorityDID, spaceKey string, namespace ...string) ([]string, error) {
	did, key, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return nil, err
	}
	ns, err := calendarNamespace(false, namespace...)
	if err != nil {
		return nil, err
	}
	grant := spaceGrant{spaceType: ns, authority: did.String(), skey: key.String(), collection: calendarCollections(true, namespace...), action: []string{"read_self"}, manage: []string{"update"}}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}
func ValidateCalendarMembershipGrant(scopes []string, authorityDID, spaceKey string, namespace ...string) error {
	did, key, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return err
	}
	ns, err := calendarNamespace(false, namespace...)
	if err != nil {
		return err
	}
	if len(scopes) != 2 {
		return errors.New("oauthclient: invalid calendar membership grant")
	}
	identity, spaces := 0, 0
	for _, scope := range scopes {
		if scope == "atproto" {
			identity++
			continue
		}
		if !strings.HasPrefix(scope, "space:") {
			return errors.New("oauthclient: invalid calendar membership grant")
		}
		spaces++
		grant, err := parseSpaceGrant(scope)
		if err != nil || grant.spaceType != ns || grant.authority != did.String() || grant.skey != key.String() || !sameStringSet(grant.collection, calendarCollections(true, namespace...)) || !sameStringSet(grant.action, []string{"read_self"}) || !sameStringSet(grant.manage, []string{"update"}) {
			return errors.New("oauthclient: invalid calendar membership grant")
		}
	}
	if identity != 1 || spaces != 1 {
		return errors.New("oauthclient: invalid calendar membership grant")
	}
	return nil
}

// NewCalendarMembership accepts only the authority owner's DID/PDS. It grants
// no record writes, blobs, Space creation/deletion, or whole-Space delegation.
func NewCalendarMembership(cfg CalendarConfig, store oauth.ClientAuthStore) (*Manager, error) {
	if cfg.DID != cfg.AuthorityDID {
		return nil, errors.New("oauthclient: calendar membership requires the exact owner")
	}
	return newManagerForAuthority(cfg.Config, store, grantCalendarMembership, cfg.AuthorityDID)
}
func validCalendarMembershipRequest(req *http.Request, endpoint, authority, key string, namespace ...string) bool {
	if req.URL.User != nil || req.URL.RawPath != "" || req.URL.Fragment != "" || req.URL.Opaque != "" {
		return false
	}
	ns, err := calendarNamespace(false, namespace...)
	if err != nil {
		return false
	}
	space := spaceuri.Wire("at://" + authority + "/space/" + ns + "/" + key)
	switch endpoint {
	case "com.atproto.space.getSpace", "com.atproto.memberspace.listMembers":
		if req.Method != http.MethodGet || req.Body != nil && req.Body != http.NoBody {
			return false
		}
		query, err := url.ParseQuery(req.URL.RawQuery)
		if err != nil || len(query["space"]) != 1 || query.Get("space") != space {
			return false
		}
		for name, values := range query {
			if len(values) != 1 {
				return false
			}
			switch name {
			case "space":
			case "cursor":
				if endpoint != "com.atproto.memberspace.listMembers" || len(values[0]) > 256 {
					return false
				}
				if _, err := syntax.ParseDID(values[0]); err != nil {
					return false
				}
			case "limit":
				n, err := strconv.Atoi(values[0])
				if endpoint != "com.atproto.memberspace.listMembers" || err != nil || n < 1 || n > 1000 || strconv.Itoa(n) != values[0] {
					return false
				}
			default:
				return false
			}
		}
		return true
	case "com.atproto.memberspace.putMembers", "com.atproto.memberspace.removeMembers":
		if req.Method != http.MethodPost || req.URL.RawQuery != "" || req.URL.ForceQuery || req.Body == nil {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(req.Body, 4097))
		_ = req.Body.Close()
		if err != nil || len(data) > 4096 {
			return false
		}
		// Bind retries to the body that was validated.
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
		req.Body, _ = req.GetBody()
		req.ContentLength = int64(len(data))
		req.TransferEncoding = nil
		fields, ok := membershipRequestFields(data)
		if !ok || len(fields) != 2 {
			return false
		}
		var target string
		if json.Unmarshal(fields["space"], &target) != nil || target != space {
			return false
		}
		validMember := func(member string) bool {
			if member == authority || len(member) > 256 {
				return false
			}
			_, err := syntax.ParseDID(member)
			return err == nil
		}
		if endpoint == "com.atproto.memberspace.removeMembers" {
			var dids []string
			return json.Unmarshal(fields["dids"], &dids) == nil && len(dids) == 1 && validMember(dids[0])
		}
		var members []json.RawMessage
		if json.Unmarshal(fields["members"], &members) != nil || len(members) != 1 {
			return false
		}
		member, ok := membershipRequestFields(members[0])
		if !ok || len(member) != 3 {
			return false
		}
		var did string
		if json.Unmarshal(member["did"], &did) != nil || !validMember(did) {
			return false
		}
		for _, name := range []string{"read", "write"} {
			if string(member[name]) != "true" && string(member[name]) != "false" {
				return false
			}
		}
		return true
	default:
		return false
	}
}
func membershipRequestFields(data []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] != nil || (name != "space" && name != "members" && name != "dids" && name != "did" && name != "read" && name != "write") {
			return nil, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, false
		}
		fields[name] = value
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return fields, true
}
