package oauthclient

import (
	"github.com/comail-atproto/space-host/internal/calendar"
	"testing"
)

func TestPermanentCalendarScopesNeverAuthorizeLegacyTargets(t *testing.T) {
	const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	for _, owner := range []bool{false, true} {
		for _, ns := range []string{calendar.SpaceType, calendar.CanonicalSpaceType} {
			scopes, err := CalendarScopes(actor, "primary", owner, ns)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateCalendarGrant(scopes, actor, "primary", owner, ns); err != nil {
				t.Fatal(err)
			}
			other := calendar.SpaceType
			if ns == other {
				other = calendar.CanonicalSpaceType
			}
			if ValidateCalendarGrant(scopes, actor, "primary", owner, other) == nil {
				t.Fatal("cross-namespace consent accepted")
			}
		}
	}
	for _, ns := range []string{calendar.PersonalSpaceType, calendar.CanonicalPersonalSpaceType} {
		scopes, err := CalendarPersonalScopes(actor, "private", ns)
		if err != nil {
			t.Fatal(err)
		}
		if ValidateCalendarPersonalGrant(scopes, actor, "private", ns) != nil {
			t.Fatal("exact personal grant rejected")
		}
		other := calendar.PersonalSpaceType
		if ns == other {
			other = calendar.CanonicalPersonalSpaceType
		}
		if ValidateCalendarPersonalGrant(scopes, actor, "private", other) == nil {
			t.Fatal("cross-namespace personal consent accepted")
		}
		if ValidateCalendarPersonalSourcesGrant(scopes, actor, "private", ns) == nil {
			t.Fatal("properties grant broadened to sources")
		}
	}
}
