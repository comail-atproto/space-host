package oauthclient

import (
	"errors"
	"github.com/comail-atproto/space-host/internal/calendar"
)

// Existing callers retain the exact legacy namespace. Permanent names must
// be selected explicitly and never authorize the corresponding legacy Space.
func calendarNamespace(personal bool, values ...string) (string, error) {
	legacy, canonical := calendar.SpaceType, calendar.CanonicalSpaceType
	if personal {
		legacy, canonical = calendar.PersonalSpaceType, calendar.CanonicalPersonalSpaceType
	}
	if len(values) > 1 {
		return "", errors.New("oauthclient: invalid calendar namespace")
	}
	ns := legacy
	if len(values) == 1 && values[0] != "" {
		ns = values[0]
	}
	if ns != legacy && ns != canonical {
		return "", errors.New("oauthclient: invalid calendar namespace")
	}
	return ns, nil
}

func expectedCalendarNamespace(value string) string {
	ns, _ := calendarNamespace(false, value)
	return ns
}
