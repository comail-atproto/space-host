package oauthclient

import (
	"slices"
	"strings"
	"testing"
)

func TestAtmailScopesGrantOnlyMailboxDeliveryAndDeclaration(t *testing.T) {
	scopes, err := AtmailScopes(testMemberDID, "atmail-key")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"atproto",
		"space:network.atmail.mailbox?authority=" + testMemberDID + "&skey=atmail-key&collection=network.atmail.delivery&action=read&manage=create&manage=update&manage=delete",
		"space:network.atmail.mailbox?authority=*&skey=*&collection=network.atmail.delivery&action=read_self&action=create&action=delete",
		"space:network.atmail.store?authority=" + testMemberDID + "&skey=atmail-key&collection=network.atmail.mail&collection=network.atmail.state&collection=network.atmail.adapter.retention&action=read&action=create&action=update&manage=create&manage=update&manage=delete",
		"repo:network.atmail.declaration",
	}
	if !slices.Equal(scopes, want) || ValidateAtmailGrant(scopes, testMemberDID, "atmail-key") != nil {
		t.Fatalf("unexpected Atmail grant: %v", err)
	}
	slices.Reverse(scopes)
	if err := ValidateAtmailGrant(scopes, testMemberDID, "atmail-key"); err != nil {
		t.Fatal(err)
	}
	if InboxAtmail == InboxMail {
		t.Fatal("Atmail must have a separate resource")
	}
	inbox, err := InboxLoginScopes(testMemberDID, "primary")
	if err != nil || ValidateInboxLoginGrant(inbox, testMemberDID, "primary") != nil {
		t.Fatal("default Inbox consent changed", err)
	}
	for _, scope := range inbox {
		if strings.Contains(scope, "network.atmail") {
			t.Fatal("Atmail was added to default Inbox consent")
		}
	}
}

func TestAtmailGrantAcceptsPDSDefaultsAndEncoding(t *testing.T) {
	scopes, err := AtmailScopes(testMemberDID, "atmail-key")
	if err != nil {
		t.Fatal(err)
	}
	// The PDS omits the default wildcard key when it formats the grant.
	scopes[2] = "space:network.atmail.mailbox?authority=*&collection=network.atmail.delivery&action=delete&action=create&action=read_self"
	if err := ValidateAtmailGrant(scopes, testMemberDID, "atmail-key"); err != nil {
		t.Fatal(err)
	}
	scopes[1] = strings.Replace(scopes[1], testMemberDID, strings.ReplaceAll(testMemberDID, ":", "%3A"), 1)
	if err := ValidateAtmailGrant(scopes, testMemberDID, "atmail-key"); err != nil {
		t.Fatal(err)
	}
}

func TestAtmailGrantRejectsMissingOrChangedPermissions(t *testing.T) {
	scopes, err := AtmailScopes(testMemberDID, "atmail-key")
	if err != nil {
		t.Fatal(err)
	}
	for i := range scopes {
		missing := append(slices.Clone(scopes[:i]), scopes[i+1:]...)
		if ValidateAtmailGrant(missing, testMemberDID, "atmail-key") == nil {
			t.Errorf("accepted missing scope %d", i)
		}
		duplicate := slices.Clone(scopes)
		duplicate[i] = scopes[(i+1)%len(scopes)]
		if ValidateAtmailGrant(duplicate, testMemberDID, "atmail-key") == nil {
			t.Errorf("accepted duplicate scope %d", i)
		}
	}
	for _, tc := range []struct {
		name, from, to string
		index          int
	}{
		{"another authority", testMemberDID, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", 1},
		{"another key", "skey=atmail-key", "skey=other", 1},
		{"wildcard owner", testMemberDID, "*", 1},
		{"wildcard key", "skey=atmail-key", "skey=*", 1},
		{"no read", "&action=read", "", 1},
		{"no create management", "&manage=create", "", 1},
		{"no update management", "&manage=update", "", 1},
		{"no delete management", "&manage=delete", "", 1},
		{"extra owner action", "&action=read", "&action=read&action=create", 1},
		{"missing owner collection", "&collection=network.atmail.delivery", "", 1},
		{"missing space prefix", "space:", "", 2},
		{"limited delivery authority", "authority=*", "authority=" + testMemberDID, 2},
		{"limited delivery key", "skey=*", "skey=other", 2},
		{"another collection", "network.atmail.delivery", "network.atmail.mail", 2},
		{"no delivery create", "&action=create", "", 2},
		{"no delivery read_self", "&action=read_self", "", 2},
		{"no delivery delete", "&action=delete", "", 2},
		{"delivery update", "&action=create", "&action=create&action=update", 2},
		{"delivery read", "&action=create", "&action=create&action=read", 2},
		{"delivery management", "&action=create", "&action=create&manage=create", 2},
		{"store another authority", testMemberDID, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", 3},
		{"store another key", "skey=atmail-key", "skey=other", 3},
		{"store delete action", "&action=update", "&action=update&action=delete", 3},
		{"store missing state collection", "&collection=network.atmail.state", "", 3},
		{"another public collection", "network.atmail.declaration", "network.atmail.delivery", 4},
		{"missing declaration delete", "repo:network.atmail.declaration", "repo:network.atmail.declaration?action=create&action=update", 4},
		{"unsupported record key", "repo:network.atmail.declaration", "repo:network.atmail.declaration?rkey=self", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := slices.Clone(scopes)
			changed[tc.index] = strings.Replace(changed[tc.index], tc.from, tc.to, 1)
			if ValidateAtmailGrant(changed, testMemberDID, "atmail-key") == nil {
				t.Fatal("accepted changed grant")
			}
		})
	}
	for _, extra := range []string{"blob:*/*", "repo:*", scopes[1]} {
		if ValidateAtmailGrant(append(slices.Clone(scopes), extra), testMemberDID, "atmail-key") == nil {
			t.Fatal("accepted extra scope")
		}
	}
	if ValidateAtmailGrant(scopes, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "atmail-key") == nil ||
		ValidateAtmailGrant(scopes, testMemberDID, "other") == nil {
		t.Fatal("accepted substituted target")
	}
}

func TestAtmailScopesRequireExactTarget(t *testing.T) {
	for _, target := range [][2]string{{"invalid", "key"}, {testMemberDID, "*"}, {testMemberDID, ""}} {
		if _, err := AtmailScopes(target[0], target[1]); err == nil {
			t.Fatal("accepted invalid target")
		}
		if ValidateAtmailGrant(nil, target[0], target[1]) == nil {
			t.Fatal("validated invalid target")
		}
	}
}
