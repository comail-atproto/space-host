package oauthclient

import (
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestCombinedLoginRetainsMailCapabilitiesOnlyForItsMailResource(t *testing.T) {
	doer := &SessionDoer{
		did:               testMemberDID,
		spaceKey:          "primary",
		calendarNamespace: calendar.CanonicalSpaceType,
		inboxMailboxKey:   "primary",
		inboxResource:     InboxMail,
	}
	scopes, err := InboxLoginScopes(testMemberDID, "primary")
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
	doer.inboxResource = InboxCalendar
	if doer.SubmissionCollectionsGranted() || doer.IMAPCollectionsGranted() {
		t.Fatal("calendar resource obtained mailbox writes")
	}
}
