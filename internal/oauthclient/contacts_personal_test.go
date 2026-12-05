package oauthclient

import (
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/contacts"
)

func TestContactsPersonalGrantAndRequestStayActorPrivateAndAppendOnly(t *testing.T) {
	scopes, err := ContactsPersonalScopes(testMemberDID, "private")
	if err != nil || ValidateContactsPersonalGrant(scopes, testMemberDID, "private") != nil {
		t.Fatal("exact personal contacts grant rejected", err)
	}
	for _, suffix := range []string{"&manage=update", "&action=delete", "&action=update", "&collection=" + contacts.OperationCollection} {
		widened := append([]string(nil), scopes...)
		widened[1] += suffix
		if ValidateContactsPersonalGrant(widened, testMemberDID, "private") == nil {
			t.Fatal("contacts grant accepted a widened or partial scope", suffix)
		}
	}
	if ValidateContactsPersonalGrant(scopes, calendarAuthorityDID, "private") == nil || ValidateContactsPersonalGrant(scopes, testMemberDID, "other") == nil {
		t.Fatal("contacts grant accepted another actor or Space")
	}
	space := "at:space/" + testMemberDID + "/" + contacts.SpaceType + "/private"
	body := `{"space":"` + space + `","repo":"` + testMemberDID + `","validate":false,"writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"` + contacts.ContactCollection + `","rkey":"contact-revision-0000000000000000000000000000000000000000000000000000000000000000","value":{"$type":"` + contacts.ContactCollection + `"}},{"$type":"com.atproto.space.applyWrites#create","collection":"` + contacts.OperationCollection + `","rkey":"contact-request-0000000000000000000000000000000000000000000000000000000000000000","value":{"$type":"` + contacts.OperationCollection + `"}}]}`
	request, _ := http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.space.applyWrites", strings.NewReader(body))
	if !validContactsPersonalRequest(request, "com.atproto.space.applyWrites", testMemberDID, "private") {
		fields, parsed := personalRequestFields([]byte(body))
		t.Fatalf("exact two-collection append was rejected: parsed=%v fields=%v", parsed, fields)
	}
	partial := strings.Replace(body, `,{"$type":"com.atproto.space.applyWrites#create","collection":"`+contacts.OperationCollection+`","rkey":"contact-request-0000000000000000000000000000000000000000000000000000000000000000","value":{"$type":"`+contacts.OperationCollection+`"}}`, "", 1)
	request, _ = http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.space.applyWrites", strings.NewReader(partial))
	if validContactsPersonalRequest(request, "com.atproto.space.applyWrites", testMemberDID, "private") {
		t.Fatal("contacts grant allowed an incomplete revision/claim batch")
	}
	foreign := strings.Replace(body, contacts.OperationCollection, "email.atmos.calendarPrototype.proposal", 1)
	request, _ = http.NewRequest(http.MethodPost, "https://pds.example/xrpc/com.atproto.space.applyWrites", strings.NewReader(foreign))
	if validContactsPersonalRequest(request, "com.atproto.space.applyWrites", testMemberDID, "private") {
		t.Fatal("contacts grant allowed a foreign collection")
	}
}
