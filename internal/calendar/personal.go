package calendar

import (
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	PersonalSpaceType            = "email.atmos.calendarPersonalPrototype"
	PersonalPropertiesCollection = PersonalSpaceType + ".properties"
	PersonalSourcesCollection    = PersonalSpaceType + ".sources"
)

func ParsePersonalSpaceURI(space string) (string, error) {
	ns, err := personalNamespace(space)
	if err != nil {
		return "", err
	}
	return parseSpaceURI(space, ns)
}

func PersonalSourceRecordURI(space, repo, collection, rkey string) (string, error) {
	owner, err := ParsePersonalSpaceURI(space)
	if err != nil || owner != repo || collection != SourcesCollectionFor(space) || rkey == "*" {
		return "", repository.ErrTarget
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return "", repository.ErrTarget
	}
	return space + "/" + repo + "/" + collection + "/" + rkey, nil
}

func PersonalRecordURI(space, repo, collection, rkey string) (string, error) {
	owner, err := ParsePersonalSpaceURI(space)
	if err != nil || owner != repo || collection != PropertiesCollectionFor(space) || rkey == "*" {
		return "", repository.ErrTarget
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return "", repository.ErrTarget
	}
	return space + "/" + repo + "/" + collection + "/" + rkey, nil
}
