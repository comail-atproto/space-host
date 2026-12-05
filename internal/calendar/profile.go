// Package calendar defines the experimental shared-calendar Space boundary.
package calendar

import (
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	SpaceType          = "email.atmos.calendarPrototype"
	PolicyCollection   = SpaceType + ".policy"
	RevisionCollection = SpaceType + ".revision"
	ProposalCollection = SpaceType + ".proposal"
)

func AllowedCollection(collection string) bool {
	return collection == PolicyCollection || collection == RevisionCollection || collection == ProposalCollection
}

func ParseSpaceURI(space string) (string, error) {
	ns, err := sharedNamespace(space)
	if err != nil {
		return "", err
	}
	return parseSpaceURI(space, ns)
}

func parseSpaceURI(space, spaceType string) (string, error) {
	if !strings.HasPrefix(space, "at://") || strings.ContainsAny(space, "?# \t\r\n") {
		return "", repository.ErrTarget
	}
	parts := strings.Split(strings.TrimPrefix(space, "at://"), "/")
	if len(parts) != 4 || parts[1] != "space" || parts[2] != spaceType || parts[3] == "*" {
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
	if _, err := ParseSpaceURI(space); err != nil {
		return "", err
	}
	if _, err := syntax.ParseDID(repo); err != nil {
		return "", repository.ErrTarget
	}
	if !AllowedCollectionFor(space, collection) || rkey == "*" {
		return "", repository.ErrTarget
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return "", repository.ErrTarget
	}
	return space + "/" + repo + "/" + collection + "/" + rkey, nil
}
