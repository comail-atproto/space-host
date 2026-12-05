package oauthclient

import (
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestCombinedLoginRetainsMailCapabilitiesOnlyForItsMailResource(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run(map[bool]string{false: "Inbox", true: "mobile"}[mobile], func(t *testing.T) {
			var scopes []string
			var err error
			doer := &SessionDoer{did: testMemberDID, spaceKey: "primary", calendarNamespace: calendar.CanonicalSpaceType}
			if mobile {
				scopes, err = MobileLoginScopes(testMemberDID, "primary", "primary", calendar.CanonicalSpaceType)
				doer.mobile = &mobileGrantTarget{mailboxKey: "primary", calendarKey: "primary"}
				doer.profile = grantMobileLogin
			} else {
				scopes, err = InboxLoginScopes(testMemberDID, "primary")
				doer.inboxMailboxKey = "primary"
				doer.inboxResource = InboxMail
			}
			if err != nil {
				t.Fatal(err)
			}
			doer.session = &oauth.ClientSession{Data: &oauth.ClientSessionData{Scopes: scopes}}
			if !doer.SubmissionCollectionsGranted() || !doer.IMAPCollectionsGranted() || doer.SubmissionReauthorizationRequired() {
				t.Fatal("combined sign-in lost its exact mailbox capabilities")
			}
			for i, scope := range scopes {
				scopes[i] = strings.ReplaceAll(scope, "&collection="+mailbox.IMAPIdentityCollection, "")
			}
			if !doer.SubmissionCollectionsGranted() || doer.IMAPCollectionsGranted() {
				t.Fatal("previous combined grant changed capabilities")
			}
			doer.session.Data.Scopes = append(append([]string(nil), scopes...), "transition:generic")
			if doer.SubmissionCollectionsGranted() || doer.IMAPCollectionsGranted() {
				t.Fatal("widened combined grant enabled mailbox capabilities")
			}
			doer.session.Data.Scopes = scopes
			for i, scope := range scopes {
				for _, collection := range []string{mailbox.SubmissionIntentCollection, mailbox.SubmissionAttemptCollection, mailbox.SubmissionResultCollection} {
					scope = strings.ReplaceAll(scope, "&collection="+collection, "")
				}
				scopes[i] = scope
			}
			if doer.SubmissionCollectionsGranted() || doer.IMAPCollectionsGranted() || !doer.SubmissionReauthorizationRequired() {
				t.Fatal("legacy combined mail grant did not request new consent")
			}
			if mobile {
				doer.profile = grantCalendarAccount
			} else {
				doer.inboxResource = InboxCalendar
			}
			if doer.SubmissionCollectionsGranted() || doer.IMAPCollectionsGranted() {
				t.Fatal("calendar resource obtained mailbox writes")
			}
		})
	}
}
