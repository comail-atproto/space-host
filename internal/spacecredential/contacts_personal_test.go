package spacecredential

import (
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/url"
	"testing"

	"github.com/comail-atproto/space-host/internal/contacts"
)

func TestPersonalContactsCredentialReadsOnlyConfiguredCollections(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + contacts.SpaceType + "/private"
	credential := &Credential{spaceURI: space, repoDID: testSpaceDID, contactsOnly: true}
	for _, collection := range []string{contacts.ContactCollection, contacts.OperationCollection} {
		query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {collection}, "limit": {"100"}}
		request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
		if did, err := credential.requestAudience(request, "com.atproto.space.listRecords"); err != nil || did != testSpaceDID {
			t.Fatal("configured contacts collection denied", collection, err)
		}
	}
	query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {"email.atmos.calendarPrototype.proposal"}}
	request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
	if _, err := credential.requestAudience(request, "com.atproto.space.listRecords"); err == nil {
		t.Fatal("contacts reader allowed a calendar collection")
	}
	query.Set("collection", contacts.ContactCollection)
	query.Set("repo", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
	request, _ = http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
	if _, err := credential.requestAudience(request, "com.atproto.space.listRecords"); err == nil {
		t.Fatal("contacts reader allowed a foreign repository")
	}
}
