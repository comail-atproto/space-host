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

func TestDropbatPermissionIsReadOnlyAndExact(t *testing.T) {
	scopes, err := DropbatScopes(testMemberDID)
	if err != nil || len(scopes) != 2 {
		t.Fatal(scopes, err)
	}
	want := "space:at.dropb.privateFiles?authority=" + testMemberDID + "&skey=self&collection=at.dropb.file&collection=at.dropb.folder&collection=at.dropb.folderItem&action=read_self"
	if scopes[0] != "atproto" || scopes[1] != want {
		t.Fatal("permission changed", scopes)
	}
	for _, granted := range []string{want, strings.Replace(want, "authority="+testMemberDID, "authority=self", 1), strings.Replace(want, "authority="+testMemberDID+"&", "", 1)} {
		if err := ValidateDropbatGrant([]string{"atproto", granted}, testMemberDID); err != nil {
			t.Fatal(granted, err)
		}
	}
	for _, granted := range [][]string{
		nil, {"atproto"}, {want}, {"atproto", want, "transition:generic"}, {"atproto", "atproto"}, {"atproto", "transition:generic"},
		{"atproto", strings.Replace(want, "action=read_self", "action=read", 1)},
		{"atproto", want + "&action=create"}, {"atproto", want + "&manage=update"}, {"atproto", want + "&collection=*"}, {"atproto", want + "&collection=at.dropb.share"},
		{"atproto", strings.Replace(want, "skey=self", "skey=*", 1)}, {"atproto", strings.Replace(want, "skey=self", "skey=other", 1)},
		{"atproto", strings.Replace(want, testMemberDID, calendarAuthorityDID, 1)}, {"atproto", strings.Replace(want, "authority="+testMemberDID, "authority=*", 1)},
		{"atproto", strings.Replace(want, "at.dropb.privateFiles", "at.dropb.sharedFiles", 1)},
	} {
		if ValidateDropbatGrant(granted, testMemberDID) == nil {
			t.Fatal("accepted a different permission", granted)
		}
	}
}

func TestDropbatSessionSendsOnlyReadsOfTheMembersOwnFiles(t *testing.T) {
	space := url.QueryEscape("at:space/" + testMemberDID + "/at.dropb.privateFiles/self")
	base := "?space=" + space + "&repo=" + testMemberDID
	const cid = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"
	for _, test := range []struct {
		method, endpoint, query string
		body                    string
		want                    bool
	}{
		{"GET", "com.atproto.space.listRecords", base + "&collection=at.dropb.file&limit=100&excludeValues=false", "", true},
		{"GET", "com.atproto.space.listRecords", base + "&collection=at.dropb.folder&limit=100&cursor=abc", "", true},
		{"GET", "com.atproto.space.getRecord", base + "&collection=at.dropb.file&rkey=3aaaaaaaaaaa2", "", true},
		{"GET", "com.atproto.space.getBlob", base + "&cid=" + cid, "", true},
		{"POST", "com.atproto.space.listRecords", base + "&collection=at.dropb.file&limit=100", "", false},
		{"GET", "com.atproto.space.getBlob", base + "&cid=" + cid, "x", false},
		{"GET", "com.atproto.space.getBlob", base + "&cid=" + cid + "&cid=" + cid, "", false},
		{"GET", "com.atproto.space.getBlob", base + "&cid=nope", "", false},
		{"GET", "com.atproto.space.listRecords", base + "&collection=email.atmos.message&limit=100", "", false},
		{"GET", "com.atproto.space.listRecords", base + "&collection=at.dropb.file&limit=100000", "", false},
		{"GET", "com.atproto.space.listRecords", "?space=" + space + "&repo=" + calendarAuthorityDID + "&collection=at.dropb.file&limit=100", "", false},
		{"GET", "com.atproto.space.listRecords", strings.Replace(base, "%2Fself", "%2Fother", 1) + "&collection=at.dropb.file&limit=100", "", false},
		{"GET", "com.atproto.space.getDelegationToken", base, "", false},
		{"POST", "com.atproto.space.applyWrites", base, "{}", false},
		{"POST", "com.atproto.space.deleteRecord", base, "{}", false},
	} {
		request := httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, nil)
		if test.body != "" {
			request = httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, strings.NewReader(test.body))
		}
		if got := validDropbatRequest(request, test.endpoint, testMemberDID); got != test.want {
			t.Fatalf("%s %s %s: %v", test.method, test.endpoint, test.query, got)
		}
	}
	session := &SessionDoer{did: testMemberDID, profile: grantDropbat}
	if _, err := session.MintDelegation(t.Context()); !errors.Is(err, repository.ErrUnauthorized) {
		t.Fatal("a read-only session asked for a Space credential", err)
	}
}

func TestDropbatClientNamesItsOwnAddressAndPermission(t *testing.T) {
	manager, err := NewDropbat(Config{DID: testMemberDID, Origin: "https://pds.example", ClientID: "https://spaces.comail.at/oauth/dropbat/client/p/metadata.json",
		CallbackURL: "https://spaces.comail.at/oauth/dropbat/callback/p", Resolver: fileTestResolver{}}, oauth.NewMemStore())
	if err != nil {
		t.Fatal(err)
	}
	metadata := manager.ClientMetadata()
	want, _ := DropbatScopes(testMemberDID)
	if metadata.Scope != strings.Join(want, " ") || len(metadata.RedirectURIs) != 1 || !metadata.DPoPBoundAccessTokens {
		t.Fatalf("%+v", metadata)
	}
	if _, err := NewDropbat(Config{DID: "not a did", Origin: "https://pds.example", Resolver: fileTestResolver{}}, oauth.NewMemStore()); err == nil {
		t.Fatal("bad account accepted")
	}
}
