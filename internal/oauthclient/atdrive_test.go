package oauthclient

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestAtdrivePermissionIsExact(t *testing.T) {
	scopes, err := AtdriveScopes(testMemberDID)
	want := "space:cc.coffeencode.docs.space?authority=" + testMemberDID + "&skey=self&collection=cc.coffeencode.docs.document&collection=cc.coffeencode.docs.sheet&collection=cc.coffeencode.drive.deck&collection=cc.coffeencode.docs.folder&collection=cc.coffeencode.drive.groupRef&action=read_self"
	if err != nil || len(scopes) != 2 || scopes[0] != "atproto" || scopes[1] != want {
		t.Fatal("permission changed", scopes, err)
	}
	for _, granted := range []string{want, strings.Replace(want, "authority="+testMemberDID, "authority=self", 1), strings.Replace(want, "authority="+testMemberDID+"&", "", 1)} {
		if err := ValidateAtdriveGrant([]string{granted, "atproto"}, testMemberDID); err != nil {
			t.Fatal(granted, err)
		}
	}
	for _, granted := range [][]string{
		nil, {"atproto"}, {want}, {"atproto", "atproto"}, {"atproto", want, want}, {"atproto", want, "transition:generic"}, {"atproto", "transition:generic"},
		{"atproto", strings.Replace(want, "action=read_self", "action=read", 1)}, {"atproto", want + "&action=update"}, {"atproto", want + "&manage=update"},
		{"atproto", want + "&collection=cc.coffeencode.docs.version"}, {"atproto", strings.Replace(want, "skey=self", "skey=*", 1)},
		{"atproto", strings.Replace(want, testMemberDID, calendarAuthorityDID, 1)}, {"atproto", strings.Replace(want, "authority="+testMemberDID, "authority=*", 1)},
		{"atproto", strings.Replace(want, "docs.space", "drive.groupSpace", 1)},
	} {
		if ValidateAtdriveGrant(granted, testMemberDID) == nil {
			t.Fatal("accepted a different permission", granted)
		}
	}
}

func TestAtdriveSessionOnlyReadsTheMembersOwnList(t *testing.T) {
	space := url.QueryEscape("at:space/" + testMemberDID + "/cc.coffeencode.docs.space/self")
	base := "?space=" + space + "&repo=" + testMemberDID + "&collection=cc.coffeencode.docs.document"
	for _, test := range []struct {
		method, endpoint, query, body string
		want                          bool
	}{
		{"GET", "com.atproto.space.listRecords", base + "&limit=50&excludeValues=false&cursor=abc", "", true},
		{"GET", "com.atproto.space.getRecord", base + "&rkey=3aaaaaaaaaaa2", "", true},
		{"POST", "com.atproto.space.listRecords", base + "&limit=50", "", false},
		{"GET", "com.atproto.space.listRecords", base + "&limit=50", "x", false},
		{"GET", "com.atproto.space.listRecords", base + "&limit=5000", "", false},
		{"GET", "com.atproto.space.listRecords", base + "&limit=50&reverse=true", "", false},
		{"GET", "com.atproto.space.getRecord", base, "", false},
		{"GET", "com.atproto.space.getRecord", strings.Replace(base, "docs.document", "docs.settings", 1) + "&rkey=a", "", false},
		{"GET", "com.atproto.space.getRecord", strings.Replace(base, "repo="+testMemberDID, "repo="+calendarAuthorityDID, 1) + "&rkey=a", "", false},
		{"GET", "com.atproto.space.getRecord", strings.Replace(base, "%2Fself", "%2Fother", 1) + "&rkey=a", "", false},
		{"GET", "com.atproto.space.getBlob", base + "&cid=x", "", false},
		{"GET", "com.atproto.space.getDelegationToken", base, "", false},
		{"POST", "com.atproto.space.applyWrites", "", "{}", false},
		{"POST", "com.atproto.repo.putRecord", "", "{}", false},
	} {
		request := httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, nil)
		if test.body != "" {
			request = httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, strings.NewReader(test.body))
		}
		if got := validAtdriveRequest(request, test.endpoint, testMemberDID); got != test.want {
			t.Fatalf("%s %s %s: %v", test.method, test.endpoint, test.query, got)
		}
	}
	session := &SessionDoer{did: testMemberDID, profile: grantAtdrive}
	if _, err := session.MintDelegation(t.Context()); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatal("a read-only session asked for a Space credential", err)
	}
	if _, err := NewAtdrive(Config{DID: "not a did", Origin: "https://pds.example", Resolver: fileTestResolver{}}, oauth.NewMemStore()); err == nil {
		t.Fatal("bad account accepted")
	}
}
