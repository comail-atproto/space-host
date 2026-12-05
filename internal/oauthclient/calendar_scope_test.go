package oauthclient

import (
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
)

func TestCalendarScopesAreExactAndCannotAuthorizeMailboxOrManagement(t *testing.T) {
	for _, owner := range []bool{false, true} {
		scopes, err := CalendarScopes(testMemberDID, "shared", owner)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateCalendarGrant(scopes, testMemberDID, "shared", owner); err != nil {
			t.Fatal(err)
		}
		if err := ValidateSteadyGrant(scopes, testMemberDID, "shared"); err == nil {
			t.Fatal("calendar grant accepted for mail")
		}
		for _, extra := range []string{"&manage=update", "&action=delete", "&collection=email.atmos.message", "&collection=" + calendar.ProposalCollection} {
			widened := append([]string(nil), scopes...)
			widened[1] += extra
			if err := ValidateCalendarGrant(widened, testMemberDID, "shared", owner); err == nil {
				t.Fatalf("widened grant accepted: %s", extra)
			}
		}
		if err := ValidateCalendarGrant(scopes, testMemberDID, "other", owner); err == nil {
			t.Fatal("substituted space accepted")
		}
		if !owner && strings.Contains(scopes[1], calendar.RevisionCollection) {
			t.Fatal("member can write canonical revisions")
		}
	}
	mail, err := MailboxScopes(testMemberDID, "shared")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCalendarGrant(mail, testMemberDID, "shared", true); err == nil {
		t.Fatal("mail grant accepted for calendar")
	}
	if _, err := CalendarScopes(testMemberDID, "*", true); err == nil {
		t.Fatal("wildcard accepted")
	}
}
