package oauthclient

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/dropbat"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// DropbatScopes only lets Comail read the member's own private dropb.at files.
// A read_self grant cannot create, change, delete or share anything, and it
// cannot mint a credential for the Space.
func DropbatScopes(actor string) ([]string, error) {
	did, key, err := parseSteadyTarget(actor, dropbat.SpaceKey)
	if err != nil {
		return nil, err
	}
	return []string{"atproto", formatSpaceGrant(spaceGrant{spaceType: dropbat.SpaceType, authority: did.String(), skey: key.String(), collection: dropbat.Collections, action: []string{"read_self"}})}, nil
}

// ValidateDropbatGrant rejects any grant that is wider than DropbatScopes.
// Some hosts write the member's own authority as self or leave it out.
func ValidateDropbatGrant(scopes []string, actor string) error {
	if _, _, err := parseSteadyTarget(actor, dropbat.SpaceKey); err != nil {
		return err
	}
	if len(scopes) != 2 || (scopes[0] == "atproto") == (scopes[1] == "atproto") {
		return repository.ErrUnauthorized
	}
	for _, scope := range scopes {
		if scope == "atproto" {
			continue
		}
		if position, query, ok := strings.Cut(scope, "?"); ok {
			fields := slices.DeleteFunc(strings.Split(query, "&"), func(field string) bool { return field == "authority=self" })
			if !slices.ContainsFunc(fields, func(field string) bool { return strings.HasPrefix(field, "authority=") }) {
				fields = append(fields, "authority="+actor)
			}
			scope = position + "?" + strings.Join(fields, "&")
		}
		grant, err := parseSpaceGrant(scope)
		if err != nil || grant.spaceType != dropbat.SpaceType || grant.authority != actor || grant.skey != dropbat.SpaceKey ||
			!sameStringSet(grant.action, []string{"read_self"}) || len(grant.manage) != 0 ||
			slices.ContainsFunc(grant.collection, func(name string) bool { return !slices.Contains(dropbat.Collections, name) }) {
			return repository.ErrUnauthorized
		}
	}
	return nil
}

// NewDropbat creates the manager for the separate dropb.at permission. The
// member's Comail sign-in never includes it.
func NewDropbat(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	cfg.SpaceKey = dropbat.SpaceKey
	return newManager(cfg, store, grantDropbat)
}

// validDropbatRequest accepts only reads of the member's own repository in
// their private dropb.at Space.
func validDropbatRequest(request *http.Request, endpoint, actor string) bool {
	if request.URL.User != nil || request.URL.RawPath != "" || request.URL.Fragment != "" || request.URL.Opaque != "" || request.URL.ForceQuery {
		return false
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || request.Method != http.MethodGet || (request.Body != nil && request.Body != http.NoBody) ||
		query.Get("space") != spaceuri.Wire(dropbat.SpaceURI(actor)) || query.Get("repo") != actor {
		return false
	}
	allowed := map[string][]string{
		"com.atproto.space.listRecords": {"space", "repo", "collection", "excludeValues", "limit", "cursor"},
		"com.atproto.space.getRecord":   {"space", "repo", "collection", "rkey"},
		"com.atproto.space.getBlob":     {"space", "repo", "cid"},
	}[endpoint]
	for name, values := range query {
		if len(values) != 1 || !slices.Contains(allowed, name) {
			return false
		}
	}
	switch endpoint {
	case "com.atproto.space.listRecords":
		limit, err := strconv.Atoi(query.Get("limit"))
		return err == nil && limit >= 1 && limit <= 100 && slices.Contains(dropbat.Collections, query.Get("collection"))
	case "com.atproto.space.getRecord":
		_, err := syntax.ParseRecordKey(query.Get("rkey"))
		return err == nil && query.Get("collection") == dropbat.FileCollection
	case "com.atproto.space.getBlob":
		_, err := syntax.ParseCID(query.Get("cid"))
		return err == nil
	}
	return false
}
