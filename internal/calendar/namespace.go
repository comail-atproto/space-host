package calendar

import (
	"strings"

	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	CanonicalSpaceType         = "email.atmos.calendar"
	CanonicalPersonalSpaceType = "email.atmos.calendarPersonal"
)

// Namespace returns only an exact supported type from a valid Space URI. A
// namespace is a separate consent boundary, never an alias for another Space.
func Namespace(space string) string {
	parts := strings.Split(strings.TrimPrefix(space, "at://"), "/")
	if len(parts) != 4 {
		return ""
	}
	for _, ns := range []string{SpaceType, CanonicalSpaceType, PersonalSpaceType, CanonicalPersonalSpaceType} {
		if _, err := parseSpaceURI(space, ns); err == nil {
			return ns
		}
	}
	return ""
}

func sharedNamespace(space string) (string, error) {
	ns := Namespace(space)
	if ns != SpaceType && ns != CanonicalSpaceType {
		return "", repository.ErrTarget
	}
	return ns, nil
}

func personalNamespace(space string) (string, error) {
	ns := Namespace(space)
	if ns != PersonalSpaceType && ns != CanonicalPersonalSpaceType {
		return "", repository.ErrTarget
	}
	return ns, nil
}

func PolicyCollectionFor(space string) string {
	ns, _ := sharedNamespace(space)
	return collection(ns, "policy")
}
func RevisionCollectionFor(space string) string {
	ns, _ := sharedNamespace(space)
	return collection(ns, "revision")
}
func ProposalCollectionFor(space string) string {
	ns, _ := sharedNamespace(space)
	return collection(ns, "proposal")
}
func PropertiesCollectionFor(space string) string {
	ns, _ := personalNamespace(space)
	return collection(ns, "properties")
}
func SourcesCollectionFor(space string) string {
	ns, _ := personalNamespace(space)
	return collection(ns, "sources")
}

func collection(ns, suffix string) string {
	if ns == "" {
		return ""
	}
	return ns + "." + suffix
}

func AllowedCollectionFor(space, value string) bool {
	ns, err := sharedNamespace(space)
	return err == nil && (value == ns+".policy" || value == ns+".revision" || value == ns+".proposal")
}
