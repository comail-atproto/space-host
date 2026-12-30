package spacecredential

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

func TestIncomingCredentialReadsOnlyDeliveries(t *testing.T) {
	const sender = "did:web:anna.example"
	space := "at://" + testSpaceDID + "/space/" + incoming.SpaceType + "/primary"
	get := func(endpoint string, query url.Values) *http.Request {
		request, err := http.NewRequest(http.MethodGet, "https://sender.example/xrpc/"+endpoint+"?"+query.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	records := func(changes ...string) url.Values {
		query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {sender}, "collection": {incoming.DeliveryCollection}}
		for i := 0; i < len(changes); i += 2 {
			query.Set(changes[i], changes[i+1])
		}
		return query
	}
	blob := func(changes ...string) url.Values {
		query := records(append([]string{"cid", "bafy"}, changes...)...)
		query.Del("collection")
		return query
	}
	reader := &Credential{incomingOnly: true, spaceURI: space, repoDID: sender}
	list := &Credential{incomingOnly: true, spaceURI: space, authorityOnly: true}
	senders := url.Values{"space": {spaceuri.Wire(space)}, "limit": {"100"}}
	for _, test := range []struct {
		name       string
		credential *Credential
		endpoint   string
		query      url.Values
		want       string
	}{
		{"keys", reader, "com.atproto.space.listRecords", records(), sender},
		{"a record", reader, "com.atproto.space.getRecord", records("rkey", "one"), sender},
		{"an email", reader, "com.atproto.space.getBlob", blob(), sender},
		{"senders", list, "com.atproto.space.listWriters", senders, testSpaceDID},
		{"another collection", reader, "com.atproto.space.listRecords", records("collection", "email.atmos.message"), ""},
		{"another sender", reader, "com.atproto.space.getRecord", records("repo", testSpaceDID), ""},
		{"another Space", reader, "com.atproto.space.listRecords", records("space", spaceuri.Wire(space+"-2")), ""},
		{"an email from another sender", reader, "com.atproto.space.getBlob", blob("repo", testSpaceDID), ""},
		{"an email from another Space", reader, "com.atproto.space.getBlob", blob("space", spaceuri.Wire(space+"-2")), ""},
		{"a whole repository", reader, "com.atproto.space.getRepo", blob(), ""},
		{"senders as a sender reader", reader, "com.atproto.space.listWriters", senders, ""},
		{"an email as a sender list", list, "com.atproto.space.getBlob", blob(), ""},
		{"no sender", &Credential{incomingOnly: true, spaceURI: space}, "com.atproto.space.listRecords", records("repo", ""), ""},
	} {
		got, err := test.credential.requestAudience(get(test.endpoint, test.query), test.endpoint)
		if got != test.want || (test.want == "") != errors.Is(err, repository.ErrTarget) {
			t.Errorf("%s: got %q, %v", test.name, got, err)
		}
	}
	post := get("com.atproto.space.getBlob", blob())
	post.Method = http.MethodPost
	if _, err := reader.requestAudience(post, "com.atproto.space.getBlob"); !errors.Is(err, repository.ErrTarget) {
		t.Errorf("a write was accepted: %v", err)
	}
	if _, err := New(Config{SpaceURI: space}); err == nil {
		t.Error("the mailbox profile accepted an incoming Space")
	}
}
