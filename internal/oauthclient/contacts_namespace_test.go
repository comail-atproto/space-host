package oauthclient

import (
	"strings"
	"testing"
)

func TestContactsGrantUsesPermanentNamespaceOnly(t *testing.T) {
	scopes, err := ContactsPersonalScopes(testMemberDID, "private")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(scopes[1], "space:email.atmos.contacts?") {
		t.Fatalf("non-permanent contacts grant: %v", scopes)
	}
	if err := ValidateContactsPersonalGrant(scopes, testMemberDID, "private"); err != nil {
		t.Fatal(err)
	}
	scopes[1] = strings.ReplaceAll(scopes[1], "email.atmos.contacts", "email.atmos.contactsPrototype")
	if ValidateContactsPersonalGrant(scopes, testMemberDID, "private") == nil {
		t.Fatal("prototype contacts grant accepted")
	}
}
