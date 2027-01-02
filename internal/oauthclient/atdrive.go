package oauthclient

import (
	"net/http"
	"net/url"
	"slices"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atdrive"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// AtdriveScopes only lets Comail read the member's own list of AT Drive
// documents. A read_self grant cannot create, change, delete or share anything,
// and it cannot mint a credential for the Space.
func AtdriveScopes(actor string) ([]string, error) {
	did, key, err := parseSteadyTarget(actor, atdrive.SpaceKey)
	if err != nil {
		return nil, err
	}
	return []string{"atproto", formatSpaceGrant(atdriveGrant(did.String(), key.String()))}, nil
}

func atdriveGrant(actor, key string) spaceGrant {
	return spaceGrant{spaceType: atdrive.SpaceType, authority: actor, skey: key, collection: atdrive.Collections, action: []string{"read_self"}}
}

// ValidateAtdriveGrant accepts AtdriveScopes and nothing wider.
func ValidateAtdriveGrant(scopes []string, actor string) error {
	if _, _, err := parseSteadyTarget(actor, atdrive.SpaceKey); err != nil {
		return err
	}
	grants := slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool { return scope == "atproto" })
	if len(scopes) != 2 || len(grants) != 1 {
		return repository.ErrUnauthorized
	}
	grant, err := parseOwnSpaceGrant(grants[0], actor)
	if err != nil || !sameDropbatGrant(grant, atdriveGrant(actor, atdrive.SpaceKey)) {
		return repository.ErrUnauthorized
	}
	return nil
}

// NewAtdrive creates the manager for the separate AT Drive permission. The
// member's Comail sign-in never includes it.
func NewAtdrive(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	cfg.SpaceKey = atdrive.SpaceKey
	return newManager(cfg, store, grantAtdrive)
}

// validAtdriveRequest accepts only reads of the member's own AT Drive list.
func validAtdriveRequest(request *http.Request, endpoint, actor string) bool {
	if request.URL.User != nil || request.URL.RawPath != "" || request.URL.Fragment != "" || request.URL.Opaque != "" || request.URL.ForceQuery ||
		request.Method != http.MethodGet || request.Body != nil && request.Body != http.NoBody {
		return false
	}
	allowed := map[string][]string{
		"com.atproto.space.listRecords": {"space", "repo", "collection", "excludeValues", "limit", "cursor"},
		"com.atproto.space.getRecord":   {"space", "repo", "collection", "rkey"},
	}[endpoint]
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return false
	}
	for name, values := range query {
		if len(values) != 1 || !slices.Contains(allowed, name) {
			return false
		}
	}
	if query.Get("repo") != actor || query.Get("space") != spaceuri.Wire(atdrive.SpaceURI(actor)) || !slices.Contains(atdrive.Collections, query.Get("collection")) {
		return false
	}
	if endpoint == "com.atproto.space.listRecords" {
		return validDropbatLimit(query)
	}
	_, err = syntax.ParseRecordKey(query.Get("rkey"))
	return err == nil
}
