// Package contacts defines the pinned private personal-address-book profile.
package contacts

import (
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	SpaceType           = "email.atmos.contacts"
	ContactCollection   = SpaceType + ".contact"
	OperationCollection = SpaceType + ".operation"
	PinnedEpoch         = "spaces-alpha-20261015-personal-contacts-v1-jscontact-rfc9553"
	JSContactVersion    = "RFC9553"
)

func AllowedCollection(collection string) bool {
	return collection == ContactCollection || collection == OperationCollection
}

func ParseSpaceURI(space string) (string, error) {
	if !strings.HasPrefix(space, "at://") || strings.ContainsAny(space, "?# \t\r\n") {
		return "", repository.ErrTarget
	}
	parts := strings.Split(strings.TrimPrefix(space, "at://"), "/")
	if len(parts) != 4 || parts[1] != "space" || parts[2] != SpaceType || parts[3] == "*" {
		return "", repository.ErrTarget
	}
	if _, err := syntax.ParseDID(parts[0]); err != nil {
		return "", repository.ErrTarget
	}
	if _, err := syntax.ParseRecordKey(parts[3]); err != nil {
		return "", repository.ErrTarget
	}
	return parts[0], nil
}

func RecordURI(space, repo, collection, rkey string) (string, error) {
	owner, err := ParseSpaceURI(space)
	if err != nil || owner != repo || !AllowedCollection(collection) || rkey == "*" {
		return "", repository.ErrTarget
	}
	if _, err := syntax.ParseDID(repo); err != nil {
		return "", repository.ErrTarget
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return "", repository.ErrTarget
	}
	return space + "/" + repo + "/" + collection + "/" + rkey, nil
}

func ValidProfile(space, epoch string) bool {
	_, err := ParseSpaceURI(space)
	return err == nil && epoch == PinnedEpoch
}
