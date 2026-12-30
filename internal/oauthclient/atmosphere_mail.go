package oauthclient

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	// AtmosphereMailScope is everything that a member allows when they join
	// Atmosphere Mail. The published permission set gives the consent screen its
	// words. No Comail sign-in asks for it.
	AtmosphereMailScope = "include:" + incoming.PermissionSet
	// AtmosphereMailCallbackPath is a page of Inbox, which knows who is signed in.
	AtmosphereMailCallbackPath = "/account/atmosphere-mail/callback"

	atmosphereMailDeclarationScope = "repo:" + incoming.DeclarationCollection
	maxAtmosphereMailRequest       = 64 << 10
)

// NewAtmosphereMail creates the manager for the separate permission of a member
// who joined. It has its own session, which ends when they leave.
func NewAtmosphereMail(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	cfg.SpaceKey = incoming.SpaceKey
	return newManager(cfg, store, grantAtmosphereMail)
}

func atmosphereMailRequestScopes() []string { return []string{"atproto", AtmosphereMailScope} }

// atmosphereMailGrants are the member's own incoming Spaces, and what they left
// in the Spaces of other people. Writes always go to the member's own repository.
func atmosphereMailGrants(actor string) (own, others spaceGrant) {
	own = spaceGrant{spaceType: incoming.SpaceType, authority: actor, skey: "*", collection: []string{incoming.DeliveryCollection},
		action: []string{"read"}, manage: []string{"create", "update"}}
	others = spaceGrant{spaceType: incoming.SpaceType, authority: "*", skey: "*", collection: []string{incoming.DeliveryCollection},
		action: []string{"read_self", "create", "delete"}}
	return own, others
}

func atmosphereMailScopes(actor string) []string {
	own, others := atmosphereMailGrants(actor)
	return []string{"atproto", formatSpaceGrant(own), formatSpaceGrant(others), atmosphereMailDeclarationScope}
}

// normalizeAtmosphereMailGrant writes what the published permission set allows
// in one form. Hosts leave out defaults, write the member's own authority as
// self, split a Space grant, or only repeat the name of the set. Anything else
// stays as it is, so that the exact check refuses it.
func normalizeAtmosphereMailGrant(scopes []string, actor string) []string {
	own, others := atmosphereMailGrants(actor)
	named := false
	var spaces []spaceGrant
	var result []string
	for _, scope := range scopes {
		switch {
		case scope == AtmosphereMailScope:
			named = true
		case namesSpace(scope, incoming.SpaceType):
			grant, err := parseSpaceGrantAuthority(bindSpaceGrant(scope, incoming.SpaceType, actor), true)
			if err != nil {
				return scopes
			}
			spaces = append(spaces, grant)
		case isAtmosphereMailDeclarationScope(scope):
			result = append(result, atmosphereMailDeclarationScope)
		default:
			result = append(result, scope)
		}
	}
	if named && len(spaces) == 0 && slices.Equal(result, []string{"atproto"}) {
		return atmosphereMailScopes(actor)
	}
	for _, grant := range joinDropbatGrants(spaces) {
		for _, want := range []spaceGrant{own, others} {
			if sameDropbatGrant(grant, want) {
				grant = want
			}
		}
		result = append(result, formatSpaceGrant(grant))
	}
	return result
}

func isAtmosphereMailDeclarationScope(scope string) bool {
	position, query, asked := strings.Cut(scope, "?")
	if position != atmosphereMailDeclarationScope {
		return false
	}
	actions, err := url.ParseQuery(query)
	// Without actions, a record scope means all of them.
	return !asked || err == nil && len(actions) == 1 && sameStringSet(actions["action"], []string{"create", "update", "delete"})
}

// ValidateAtmosphereMailGrant accepts exactly what the published permission set
// allows for this member.
func ValidateAtmosphereMailGrant(scopes []string, actor string) error {
	if !sameStringSet(normalizeAtmosphereMailGrant(scopes, actor), atmosphereMailScopes(actor)) {
		return repository.ErrUnauthorized
	}
	return nil
}

// validAtmosphereMailRequest accepts only requests for the member's own incoming
// Space, their own deliveries, and their one public record.
func validAtmosphereMailRequest(request *http.Request, endpoint, actor string) bool {
	switch endpoint {
	case delegationEndpoint, "com.atproto.space.getSpace", "com.atproto.memberspace.listMembers":
		return validSpaceRequest(request, endpoint, actor, incoming.SpaceKey, incoming.SpaceType, nil, false, false)
	}
	if request.URL.User != nil || request.URL.RawPath != "" || request.URL.Fragment != "" || request.URL.Opaque != "" || request.URL.ForceQuery {
		return false
	}
	if endpoint == "com.atproto.space.getRecord" {
		query, err := url.ParseQuery(request.URL.RawQuery)
		if err != nil || request.Method != http.MethodGet || request.Body != nil && request.Body != http.NoBody || len(query) != 4 {
			return false
		}
		for _, name := range []string{"space", "repo", "collection", "rkey"} {
			if len(query[name]) != 1 {
				return false
			}
		}
		return query.Get("repo") == actor && query.Get("collection") == incoming.DeliveryCollection && validRecordKey(query.Get("rkey")) && validIncomingWireSpace(query.Get("space"))
	}
	if request.Method != http.MethodPost || request.URL.RawQuery != "" || request.Body == nil || request.Header.Get("Content-Type") != "application/json" {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(request.Body, maxAtmosphereMailRequest+1))
	_ = request.Body.Close()
	if err != nil || len(data) > maxAtmosphereMailRequest {
		return false
	}
	// Send exactly the bytes that this check read.
	request.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	request.Body, _ = request.GetBody()
	request.ContentLength = int64(len(data))
	request.TransferEncoding = nil
	fields, ok := personalRequestFields(data)
	return ok && validAtmosphereMailWrite(fields, endpoint, actor)
}

func validAtmosphereMailWrite(fields map[string]json.RawMessage, endpoint, actor string) bool {
	declaration := personalStringField(fields, "repo", actor) && personalStringField(fields, "collection", incoming.DeclarationCollection) && personalStringField(fields, "rkey", "self")
	switch endpoint {
	case "com.atproto.space.createSpace":
		return len(fields) == 3 && personalStringField(fields, "spaceType", incoming.SpaceType) && personalStringField(fields, "skey", incoming.SpaceKey) &&
			validIncomingPolicy(fields["policy"], true)
	case "com.atproto.space.updateSpace":
		return len(fields) == 2 && personalStringField(fields, "space", spaceuri.Wire(incoming.SpaceURI(actor))) &&
			(validIncomingPolicy(fields["policy"], true) || validIncomingPolicy(fields["policy"], false))
	case "com.atproto.repo.putRecord":
		return len(fields) == 4 && declaration && json.Valid(fields["record"])
	case "com.atproto.repo.deleteRecord":
		return len(fields) == 3 && declaration
	case "com.atproto.space.createRecord":
		var space, key string
		return len(fields) == 6 && json.Unmarshal(fields["space"], &space) == nil && json.Unmarshal(fields["rkey"], &key) == nil &&
			validIncomingWireSpace(space) && validRecordKey(key) && personalStringField(fields, "repo", actor) &&
			personalStringField(fields, "collection", incoming.DeliveryCollection) && bytes.Equal(fields["validate"], []byte("false")) && json.Valid(fields["record"])
	}
	return false
}

// validIncomingPolicy accepts a Space that only its owner can read.
func validIncomingPolicy(raw json.RawMessage, open bool) bool {
	policy, ok := personalRequestFields(raw)
	want := []byte("false")
	if open {
		want = []byte("true")
	}
	return ok && len(policy) == 3 && personalStringField(policy, "$type", "com.atproto.memberspace.policy") &&
		bytes.Equal(policy["publicRead"], []byte("false")) && bytes.Equal(policy["publicWrite"], want)
}

func validIncomingWireSpace(space string) bool {
	parts := strings.Split(space, "/")
	if len(parts) != 4 || parts[0] != "at:space" || parts[2] != incoming.SpaceType || spaceuri.Wire(spaceuri.Internal(space)) != space {
		return false
	}
	_, err := syntax.ParseDID(parts[1])
	return err == nil && validRecordKey(parts[3])
}
