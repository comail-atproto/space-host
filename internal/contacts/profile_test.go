package contacts

import "testing"

func TestRejectPrototypeContactsSpace(t *testing.T) {
	const old = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.contactsPrototype/private"
	if _, err := ParseSpaceURI(old); err == nil {
		t.Fatal("prototype Space accepted")
	}
	if AllowedCollection("email.atmos.contactsPrototype.contact") {
		t.Fatal("prototype collection accepted")
	}
}
