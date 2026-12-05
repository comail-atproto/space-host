package oauthclient

import (
	"errors"
	"strings"
)

const (
	communityCalendarRSVPScope  = "repo:community.lexicon.calendar.rsvp?action=create&action=update"
	communityCalendarEventScope = "repo:community.lexicon.calendar.event?action=create"
)

var communityCalendarScopes = []string{communityCalendarRSVPScope, communityCalendarEventScope}

// CommunityCalendarScopes is the separate grant used only when the account
// explicitly publishes an event or RSVP to its public repository.
func CommunityCalendarScopes() []string {
	return append([]string{"atproto"}, communityCalendarScopes...)
}

func ValidateCommunityCalendarGrant(granted []string) error {
	if !sameStringSet(granted, CommunityCalendarScopes()) {
		return errors.New("oauthclient: public calendar grant must contain exactly three scopes")
	}
	return nil
}

func calendarCollections(owner bool, namespace ...string) []string {
	ns, err := calendarNamespace(false, namespace...)
	if err != nil {
		return nil
	}
	if owner {
		return []string{ns + ".policy", ns + ".revision", ns + ".proposal"}
	}
	return []string{ns + ".proposal"}
}

// CalendarScopes grants read and append-only create access in one exact experimental calendar.
// Member grants cannot author canonical history or manage Space membership.
func CalendarScopes(authorityDID, spaceKey string, owner bool, namespace ...string) ([]string, error) {
	did, key, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return nil, err
	}
	ns, err := calendarNamespace(false, namespace...)
	if err != nil {
		return nil, err
	}
	grant := spaceGrant{spaceType: ns, authority: did.String(), skey: key.String(),
		collection: calendarCollections(owner, namespace...), action: []string{"read", "create"}}
	return []string{"atproto", formatSpaceGrant(grant)}, nil
}

func ValidateCalendarGrant(granted []string, authorityDID, spaceKey string, owner bool, namespace ...string) error {
	return validateCalendarGrant(granted, authorityDID, spaceKey, owner, nil, namespace...)
}

// CalendarAccountScopes includes creation of the account's private calendar.
// It cannot change members, delete the Space, or access another resource.
func CalendarAccountScopes(authorityDID, spaceKey string, namespace ...string) ([]string, error) {
	scopes, err := CalendarScopes(authorityDID, spaceKey, true, namespace...)
	if err != nil {
		return nil, err
	}
	scopes[1] += "&manage=create"
	return scopes, nil
}

func ValidateCalendarAccountGrant(granted []string, authorityDID, spaceKey string, namespace ...string) error {
	return validateCalendarGrant(granted, authorityDID, spaceKey, true, []string{"create"}, namespace...)
}

func validateCalendarGrant(granted []string, authorityDID, spaceKey string, owner bool, management []string, namespace ...string) error {
	did, key, err := parseSteadyTarget(authorityDID, spaceKey)
	if err != nil {
		return err
	}
	ns, err := calendarNamespace(false, namespace...)
	if err != nil {
		return err
	}
	if len(granted) != 2 {
		return errors.New("oauthclient: calendar grant must contain exactly two scopes")
	}
	identity, spaces := 0, 0
	for _, scope := range granted {
		if scope == "atproto" {
			identity++
			continue
		}
		if !strings.HasPrefix(scope, "space:") {
			return errors.New("oauthclient: unexpected calendar scope")
		}
		spaces++
		grant, err := parseSpaceGrant(scope)
		if err != nil {
			return err
		}
		if grant.spaceType != ns || grant.authority != did.String() || grant.skey != key.String() ||
			!sameStringSet(grant.collection, calendarCollections(owner, namespace...)) || !sameStringSet(grant.action, []string{"read", "create"}) || !sameStringSet(grant.manage, management) {
			return errors.New("oauthclient: calendar grant target or capabilities mismatch")
		}
	}
	if identity != 1 || spaces != 1 {
		return errors.New("oauthclient: missing or duplicate calendar scope")
	}
	return nil
}
