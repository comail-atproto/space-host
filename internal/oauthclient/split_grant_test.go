package oauthclient

import (
	"slices"
	"strings"
	"testing"
)

// splitManagement writes a grant as group-host 0.16.0 returns it: record
// access and management of one Space as two scopes.
func splitManagement(scopes []string) []string {
	var split []string
	for _, scope := range scopes {
		grant, err := parseSpaceGrant(scope)
		if err != nil || len(grant.manage) == 0 || len(grant.collection) == 0 {
			split = append(split, scope)
			continue
		}
		records, management := grant, grant
		records.manage, management.collection = nil, nil
		split = append(split, formatSpaceGrant(records), formatSpaceGrant(management))
	}
	return split
}

// groupHostSharedGrant is group-host 0.16.0's answer to SharedInboxLoginScopes.
// It omits the default authority, which is the account that signed in.
var groupHostSharedGrant = []string{
	"atproto",
	"blob:message/rfc822",
	"space:email.atmos.mailbox?skey=primary&collection=email.atmos.folderOperation&collection=email.atmos.folderRevision&collection=email.atmos.imapIdentity&collection=email.atmos.message&collection=email.atmos.messageStateOperation&collection=email.atmos.messageStateRevision&collection=email.atmos.submissionAttempt&collection=email.atmos.submissionIntent&collection=email.atmos.submissionResult&action=read&action=create",
	"space:email.atmos.mailbox?skey=primary&action=read&action=create&manage=create",
	"space:email.atmos.calendar?skey=primary&collection=email.atmos.calendar.policy&collection=email.atmos.calendar.proposal&collection=email.atmos.calendar.revision&action=read&action=create",
	"space:email.atmos.calendar?skey=primary&action=read&action=create&manage=create",
	"space:email.atmos.calendarPersonal?skey=personal&collection=email.atmos.calendarPersonal.properties&collection=email.atmos.calendarPersonal.sources&action=read&action=create",
	"space:email.atmos.calendarPersonal?skey=personal&action=read&action=create&manage=create",
	"space:email.atmos.contacts?skey=personal&collection=email.atmos.contacts.contact&collection=email.atmos.contacts.operation&action=read&action=create",
	"space:email.atmos.contacts?skey=personal&action=read&action=create&manage=create",
	"space:email.atmos.filePersonal?skey=private&collection=email.atmos.filePersonal.chunk&collection=email.atmos.filePersonal.file&collection=email.atmos.filePersonal.manifest&collection=email.atmos.filePersonal.tombstone&action=read&action=create",
	"space:email.atmos.filePersonal?skey=private&action=read&action=create&manage=create",
}

func TestJoinSplitSpaceGrants(t *testing.T) {
	exact, err := InboxLoginScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateInboxLoginGrant(joinSplitSpaceGrants(groupHostSharedGrant, testMemberDID), testMemberDID, "primary"); err != nil {
		t.Fatal("group host grant was refused", err)
	}
	split := splitManagement(exact)
	if joined := joinSplitSpaceGrants(split, testMemberDID); !slices.Equal(joined, exact) {
		t.Fatalf("joined grant = %v", joined)
	}
	reversed := slices.Clone(split)
	slices.Reverse(reversed)
	if ValidateInboxLoginGrant(joinSplitSpaceGrants(reversed, testMemberDID), testMemberDID, "primary") != nil {
		t.Fatal("scope order changed the grant")
	}
	for name, change := range map[string]func(string) string{
		"other key":        func(s string) string { return strings.Replace(s, "skey=private", "skey=other", 1) },
		"other authority":  func(s string) string { return strings.Replace(s, testMemberDID, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", 1) },
		"wider management": func(s string) string { return s + "&manage=delete" },
		"wider action":     func(s string) string { return s + "&action=delete" },
	} {
		changed := slices.Clone(split)
		changed[len(changed)-1] = change(changed[len(changed)-1])
		if ValidateInboxLoginGrant(joinSplitSpaceGrants(changed, testMemberDID), testMemberDID, "primary") == nil {
			t.Errorf("%s: changed grant was accepted", name)
		}
	}
	if ValidateInboxLoginGrant(joinSplitSpaceGrants(split[:len(split)-1], testMemberDID), testMemberDID, "primary") == nil {
		t.Error("grant without management was accepted")
	}
	if ValidateInboxLoginGrant(joinSplitSpaceGrants(append(slices.Clone(split), split[len(split)-1]), testMemberDID), testMemberDID, "primary") == nil {
		t.Error("repeated management scope was accepted")
	}
}
