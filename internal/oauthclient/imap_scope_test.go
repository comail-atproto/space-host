package oauthclient

import (
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestIMAPGrantKeepsPreviousMailGrantsReadable(t *testing.T) {
	current, err := MailboxScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if !IMAPCollectionsGranted(current, testMemberDID, "primary") || !SubmissionCollectionsGranted(current, testMemberDID, "primary") {
		t.Fatal("current exact grant omitted IMAP or submission records")
	}
	previous := append([]string(nil), current...)
	for i, scope := range previous {
		previous[i] = strings.ReplaceAll(scope, "&collection="+mailbox.IMAPIdentityCollection, "")
	}
	if err := ValidateSteadyGrant(previous, testMemberDID, "primary"); err != nil {
		t.Fatalf("previous send-capable grant lost mail: %v", err)
	}
	if IMAPCollectionsGranted(previous, testMemberDID, "primary") || !SubmissionCollectionsGranted(previous, testMemberDID, "primary") {
		t.Fatal("previous grant incorrectly enabled IMAP or disabled submissions")
	}
	if IMAPCollectionsGranted([]string{"atproto", "blob:message/rfc822", testSteadySpaceScope}, testMemberDID, "primary") {
		t.Fatal("legacy grant enabled IMAP")
	}
	for _, suffix := range []string{"&collection=app.bsky.feed.post", "&action=delete", "&manage=update"} {
		widened := append([]string(nil), current...)
		for i, scope := range widened {
			if strings.HasPrefix(scope, "space:") {
				widened[i] += suffix
			}
		}
		if IMAPCollectionsGranted(widened, testMemberDID, "primary") {
			t.Fatalf("widened grant accepted: %s", suffix)
		}
	}
}
