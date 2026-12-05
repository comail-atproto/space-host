package oauthclient

import (
	"errors"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/contacts"
)

// ContactsPersonalScopes grants one actor append-only access to the two
// collections in its configured private contacts Space.
func ContactsPersonalScopes(actorDID, spaceKey string) ([]string, error) {
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil {
		return nil, err
	}
	ns := contacts.SpaceType
	grant := spaceGrant{spaceType: ns, authority: did.String(), skey: key.String(), collection: []string{ns + ".contact", ns + ".operation"}, action: []string{"read", "create"}}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}

func ValidateContactsPersonalGrant(scopes []string, actorDID, spaceKey string) error {
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil || len(scopes) != 2 {
		return errors.New("oauthclient: invalid personal contacts grant")
	}
	ns := contacts.SpaceType
	identity, grants := 0, 0
	for _, scope := range scopes {
		if scope == "atproto" {
			identity++
			continue
		}
		grants++
		grant, parseErr := parseSpaceGrant(scope)
		if parseErr != nil || grant.spaceType != ns || grant.authority != did.String() || grant.skey != key.String() || !sameStringSet(grant.collection, []string{ns + ".contact", ns + ".operation"}) || !sameStringSet(grant.action, []string{"read", "create"}) || len(grant.manage) != 0 {
			return errors.New("oauthclient: invalid personal contacts grant")
		}
	}
	if identity != 1 || grants != 1 {
		return errors.New("oauthclient: invalid personal contacts grant")
	}
	return nil
}

func NewContactsPersonal(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantContactsPersonal)
}

func validContactsPersonalRequest(req *http.Request, endpoint, actor, key string) bool {
	ns := contacts.SpaceType
	return validPersonalSpaceRequest(req, endpoint, actor, key, ns, []string{ns + ".contact", ns + ".operation"}, false)
}
