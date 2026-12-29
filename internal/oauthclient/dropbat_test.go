package oauthclient

import (
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestDropbatReadPermissionIsExact(t *testing.T) {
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

func TestDropbatSessionReachesOnlyTheMembersOwnFiles(t *testing.T) {
	space := url.QueryEscape("at:space/" + testMemberDID + "/at.dropb.privateFiles/self")
	base := "?space=" + space + "&repo=" + testMemberDID
	private, own := "at:space/"+testMemberDID+"/at.dropb.privateFiles/self", "at:space/"+testMemberDID+"/at.dropb.sharedFiles/3aaaaaaaaaaa2-secret"
	shared := "?space=" + url.QueryEscape(own) + "&repo=" + testMemberDID
	write := func(space, repo, collection string) string {
		return `{"space":"` + space + `","repo":"` + repo + `","writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"` + collection + `","rkey":"a","value":{}}]}`
	}
	public := func(kind, collection, commit string) string {
		return `{"repo":"` + testMemberDID + `","swapCommit":"` + commit + `","writes":[{"$type":"com.atproto.repo.applyWrites#` + kind + `","collection":"` + collection + `","rkey":"a","value":{}}]}`
	}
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
		{"GET", "com.atproto.space.getLatestCommit", base, "", true},
		{"GET", "com.atproto.space.getLatestCommit", base + "&cid=" + cid, "", false},
		{"GET", "com.atproto.space.getLatestCommit", strings.Replace(base, "%2Fself", "%2Fother", 1), "", false},
		{"GET", "com.atproto.space.listSpaces", "?spaceDid=" + testMemberDID + "&spaceType=at.dropb.sharedFiles&limit=100", "", true},
		{"GET", "com.atproto.space.listSpaces", "?spaceDid=" + testMemberDID + "&limit=100", "", false},
		{"GET", "com.atproto.space.getRecord", shared + "&collection=at.dropb.file&rkey=3aaaaaaaaaaa2", "", true},
		{"GET", "com.atproto.space.getRecord", shared + "&collection=at.dropb.folder&rkey=a", "", false},
		{"POST", "com.atproto.space.applyWrites", base, "{}", false},
		{"POST", "com.atproto.space.deleteRecord", base, "{}", false},
		{"POST", "com.atproto.space.applyWrites", "", write(private, testMemberDID, "at.dropb.folderItem"), true},
		{"POST", "com.atproto.space.applyWrites", "", write(own, testMemberDID, "at.dropb.file"), true},
		{"POST", "com.atproto.space.applyWrites", "", write(own, testMemberDID, "at.dropb.folder"), false},
		{"POST", "com.atproto.space.applyWrites", "", write(private, testMemberDID, "email.atmos.message"), false},
		{"POST", "com.atproto.space.applyWrites", "", write(private, calendarAuthorityDID, "at.dropb.file"), false},
		{"POST", "com.atproto.space.applyWrites", "", write(strings.Replace(own, testMemberDID, calendarAuthorityDID, 1), testMemberDID, "at.dropb.file"), false},
		{"POST", "com.atproto.space.applyWrites", "", write("at:space/"+testMemberDID+"/email.atmos.mailbox/primary", testMemberDID, "at.dropb.file"), false},
		{"POST", "com.atproto.space.createSpace", "", `{"spaceType":"at.dropb.privateFiles","skey":"self","policy":{"$type":"com.atproto.personalspace.policy"}}`, true},
		{"POST", "com.atproto.space.createSpace", "", `{"spaceType":"at.dropb.privateFiles","skey":"self","policy":{"$type":"com.atproto.memberspace.policy","publicRead":true}}`, false},
		{"POST", "com.atproto.space.deleteSpace", "", `{"space":"` + own + `"}`, true},
		{"POST", "com.atproto.space.deleteSpace", "", `{"space":"` + private + `"}`, false},
		{"POST", "com.atproto.repo.deleteRecord", "", `{"repo":"` + testMemberDID + `","collection":"at.dropb.file","rkey":"a","swapRecord":"x"}`, true},
		{"POST", "com.atproto.repo.deleteRecord", "", `{"repo":"` + testMemberDID + `","collection":"at.dropb.file","rkey":"a"}`, false},
		{"POST", "com.atproto.repo.deleteRecord", "", `{"repo":"` + testMemberDID + `","collection":"app.bsky.feed.post","rkey":"a","swapRecord":"x"}`, false},
		{"POST", "com.atproto.repo.applyWrites", "", public("update", "at.dropb.file", "x"), true},
		{"POST", "com.atproto.repo.applyWrites", "", public("create", "at.dropb.file", "x"), false},
		{"POST", "com.atproto.repo.applyWrites", "", public("update", "app.bsky.feed.post", "x"), false},
		{"POST", "com.atproto.repo.applyWrites", "", public("update", "at.dropb.file", ""), false},
		{"POST", "com.atproto.repo.putRecord", "", "{}", false},
	} {
		request := httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, nil)
		if test.body != "" {
			request = httptest.NewRequest(test.method, "https://pds.example/xrpc/"+test.endpoint+test.query, strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			request.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(test.body)), nil }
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
	read, _ := DropbatScopes(testMemberDID)
	changes, _ := DropbatChangeScopes(testMemberDID)
	if metadata.Scope != strings.Join(append(read, changes[1:]...), " ") || len(metadata.RedirectURIs) != 1 || !metadata.DPoPBoundAccessTokens {
		t.Fatalf("%+v", metadata)
	}
	if _, err := NewDropbat(Config{DID: "not a did", Origin: "https://pds.example", Resolver: fileTestResolver{}}, oauth.NewMemStore()); err == nil {
		t.Fatal("bad account accepted")
	}
}

func TestDropbatChangePermissionIsExact(t *testing.T) {
	scopes, err := DropbatChangeScopes(testMemberDID)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"atproto",
		"space:at.dropb.privateFiles?authority=" + testMemberDID + "&skey=self&collection=at.dropb.file&collection=at.dropb.folder&collection=at.dropb.folderItem&action=read_self&action=create&action=update&action=delete&manage=create",
		"space:at.dropb.sharedFiles?authority=" + testMemberDID + "&skey=*&collection=at.dropb.file&action=read_self&action=update&manage=delete",
		"repo:at.dropb.file?action=update&action=delete", "blob:*/*"}
	if !slices.Equal(scopes, want) {
		t.Fatal("permission changed", scopes)
	}
	asHost := slices.Clone(want)
	asHost[1] = strings.Replace(want[1], "authority="+testMemberDID+"&", "", 1)
	asHost[2] = strings.Replace(want[2], "authority="+testMemberDID+"&skey=*&", "", 1)
	slices.Reverse(asHost)
	for _, granted := range [][]string{want, asHost} {
		if err := ValidateDropbatGrant(granted, testMemberDID); err != nil {
			t.Fatal(granted, err)
		}
	}
	replace := func(index int, old, new string) []string {
		changed := slices.Clone(want)
		changed[index] = strings.Replace(changed[index], old, new, 1)
		return changed
	}
	read, _ := DropbatScopes(testMemberDID)
	for _, granted := range [][]string{want[:4], want[1:], append(slices.Clone(want), read[1]), append(slices.Clone(want), "transition:generic"), append(slices.Clone(want), want[4]),
		replace(1, "&manage=create", "&manage=create&manage=delete"), replace(1, "skey=self", "skey=*"), replace(2, "action=read_self", "action=read"),
		replace(2, testMemberDID, calendarAuthorityDID), replace(2, "authority="+testMemberDID, "authority=*"), replace(3, "action=update", "action=create&action=update"), replace(3, "at.dropb.file", "*")} {
		if ValidateDropbatGrant(granted, testMemberDID) == nil {
			t.Fatal("accepted a different permission", granted)
		}
	}
	for want, scopes := range map[bool][]string{true: scopes, false: read} {
		session := &SessionDoer{did: testMemberDID, profile: grantDropbat, session: &oauth.ClientSession{Data: &oauth.ClientSessionData{Scopes: scopes}}}
		if session.MayChange() != want {
			t.Fatal("MayChange", want)
		}
	}
	if _, err := (&Manager{profile: grantFilePersonal}).StartWithDropbatChanges(t.Context()); err == nil {
		t.Fatal("another manager asked for this permission")
	}
}

func TestDropbatChangePermissionCanComeInParts(t *testing.T) {
	const private, shared = "space:at.dropb.privateFiles", "space:at.dropb.sharedFiles"
	const collections = "&collection=at.dropb.file&collection=at.dropb.folder&collection=at.dropb.folderItem"
	const actions = "&action=read_self&action=create&action=update&action=delete"
	rest := []string{"atproto", dropbatPublicScope, dropbatUploadScope}
	parts := []string{private + "?authority=self&skey=self" + collections + actions, private + "?skey=self" + actions + "&manage=create",
		shared + "?collection=at.dropb.file&action=read_self&action=update", shared + "?action=read_self&action=update&manage=delete"}
	if err := ValidateDropbatGrant(append(slices.Clone(rest), parts...), testMemberDID); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDropbatGrant(joinSplitSpaceGrants(append(slices.Clone(rest), parts...), testMemberDID), testMemberDID); err != nil {
		t.Fatal(err)
	}
	for index := range parts {
		if ValidateDropbatGrant(append(slices.Clone(rest), slices.Delete(slices.Clone(parts), index, index+1)...), testMemberDID) == nil {
			t.Fatal("accepted without", parts[index])
		}
	}
	for _, scopes := range [][]string{
		append(slices.Clone(rest), append(slices.Clone(parts), shared+"?manage=update")...),
		{"atproto", "read"}, append(slices.Clone(rest), "private", "shared"),
	} {
		if ValidateDropbatGrant(scopes, testMemberDID) == nil {
			t.Fatal("accepted", scopes)
		}
	}
}
