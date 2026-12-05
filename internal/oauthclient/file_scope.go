package oauthclient

import (
	"errors"
	"net/http"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/fileauthority"
)

var privateFileCollections = []string{
	fileauthority.FileCollection,
	fileauthority.TombstoneCollection,
	fileauthority.ChunkCollection,
	fileauthority.ManifestCollection,
}

// PrivateFileScopes grants append-only metadata and private record-chunk
// access to one actor-owned personal file Space. It deliberately has no
// public blob scope.
func PrivateFileScopes(actorDID, spaceKey string) ([]string, error) {
	ns, collections := fileauthority.PersonalSpaceType, privateFileCollections
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil {
		return nil, err
	}
	grant := spaceGrant{spaceType: ns, authority: did.String(), skey: key.String(), collection: collections, action: []string{"read", "create"}}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}

// ValidatePrivateFileGrant rejects substituted actors, Spaces, collections,
// actions, management verbs, and all blob scopes.
func ValidatePrivateFileGrant(scopes []string, actorDID, spaceKey string) error {
	ns, collections := fileauthority.PersonalSpaceType, privateFileCollections
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	if err != nil {
		return err
	}
	if len(scopes) != 2 {
		return errors.New("oauthclient: private file grant must contain exactly two scopes")
	}
	atproto, space := 0, 0
	for _, scope := range scopes {
		switch {
		case scope == "atproto":
			atproto++
		case strings.HasPrefix(scope, "space:"):
			space++
			grant, err := parseSpaceGrant(scope)
			if err != nil || grant.spaceType != ns || grant.authority != did.String() || grant.skey != key.String() || !sameStringSet(grant.collection, collections) || !sameStringSet(grant.action, []string{"read", "create"}) || len(grant.manage) != 0 {
				return errors.New("oauthclient: private file grant target or capabilities mismatch")
			}
		default:
			return errors.New("oauthclient: unexpected private file scope")
		}
	}
	if atproto != 1 || space != 1 {
		return errors.New("oauthclient: missing or duplicate private file scope")
	}
	return nil
}

// NewFilePersonal creates a persistent OAuth manager for the actor-owned
// personal file profile. It does not grant mailbox, calendar, blob, or
// management access.
func NewFilePersonal(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantFilePersonal)
}

// MatchesFilePersonalTarget reports whether this manager was constructed for
// the exact pinned actor file Space. It exposes no credential material.
func (m *Manager) MatchesFilePersonalTarget(origin, actorDID, spaceKey string) bool {
	did, key, err := parseSteadyTarget(actorDID, spaceKey)
	return err == nil && m != nil && (m.profile == grantFilePersonal || m.profile == grantFilesAccount) && m.did == did && m.spaceKey == key.String() && m.origin == origin
}

func validFilePersonalRequest(req *http.Request, endpoint, actor, key string) bool {
	return validPersonalSpaceRequest(req, endpoint, actor, key, fileauthority.PersonalSpaceType, privateFileCollections, true)
}
