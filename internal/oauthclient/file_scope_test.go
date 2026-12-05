package oauthclient

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

type fileTestResolver struct{}

func (fileTestResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("93.184.215.10")}}, nil
}

func TestPrivateFileGrantIsExactAndDoesNotAuthorizeBlobs(t *testing.T) {
	scopes, err := PrivateFileScopes(testMemberDID, "private")
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 || ValidatePrivateFileGrant(scopes, testMemberDID, "private") != nil {
		t.Fatalf("exact private-file grant rejected: %v", scopes)
	}
	if !strings.Contains(scopes[1], "collection="+fileauthority.ChunkCollection) || !strings.Contains(scopes[1], "collection="+fileauthority.ManifestCollection) {
		t.Fatal("private-file grant omitted the distinct private record-byte collections", scopes)
	}
	for _, scope := range scopes {
		if len(scope) > 5 && scope[:5] == "blob:" {
			t.Fatal("private-file metadata grant authorized unqualified blob access")
		}
	}
	for _, changed := range [][]string{
		{"atproto", "space:" + fileauthority.PersonalSpaceType + "?authority=" + testMemberDID + "&skey=private&collection=" + fileauthority.FileCollection + "&action=read&action=create"},
		{"atproto", "space:" + fileauthority.PersonalSpaceType + "?authority=" + testMemberDID + "&skey=other&collection=" + fileauthority.FileCollection + "&collection=" + fileauthority.TombstoneCollection + "&action=read&action=create"},
		{"atproto", "blob:application/octet-stream", scopes[1]},
	} {
		if ValidatePrivateFileGrant(changed, testMemberDID, "private") == nil {
			t.Fatal("accepted widened or substituted file grant", changed)
		}
	}
}

func TestFilePersonalManagerPinsExactGrantAndSingleCollectionWrites(t *testing.T) {
	manager, err := NewFilePersonal(Config{DID: testMemberDID, Origin: "https://spaces.example", SpaceKey: "private", CallbackURL: "http://127.0.0.1:49153/oauth/callback", Resolver: fileTestResolver{}}, &testAuthStore{})
	if err != nil {
		t.Fatal(err)
	}
	if ValidatePrivateFileGrant(strings.Fields(manager.ClientMetadata().Scope), testMemberDID, "private") != nil {
		t.Fatal("file manager did not request the exact file grant")
	}
	if !manager.MatchesFilePersonalTarget("https://spaces.example", testMemberDID, "private") || manager.MatchesFilePersonalTarget("https://spaces.example", calendarAuthorityDID, "private") || manager.MatchesFilePersonalTarget("https://spaces.example", testMemberDID, "other") {
		t.Fatal("file manager lost its exact target binding")
	}
	space := "at:space/" + testMemberDID + "/" + fileauthority.PersonalSpaceType + "/private"
	request := func(space, collection string, count int) *http.Request {
		writes := make([]string, count)
		for index := range writes {
			writes[index] = `{"$type":"com.atproto.space.applyWrites#create","collection":"` + collection + `","rkey":"file-` + string(rune('a'+index)) + `","value":{"$type":"` + collection + `"}}`
		}
		body := `{"space":"` + space + `","repo":"` + testMemberDID + `","validate":false,"writes":[` + strings.Join(writes, ",") + `]}`
		result, err := http.NewRequest(http.MethodPost, "https://spaces.example/xrpc/com.atproto.space.applyWrites", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, collection := range privateFileCollections {
		if !validFilePersonalRequest(request(space, collection, 2), "com.atproto.space.applyWrites", testMemberDID, "private") {
			t.Fatal("file request rejected an exact single-collection create batch", collection)
		}
	}
	foreignActor := strings.Replace(space, testMemberDID, calendarAuthorityDID, 1)
	if validFilePersonalRequest(request(foreignActor, fileauthority.ChunkCollection, 1), "com.atproto.space.applyWrites", testMemberDID, "private") ||
		validFilePersonalRequest(request(strings.Replace(space, "/private", "/other", 1), fileauthority.ChunkCollection, 1), "com.atproto.space.applyWrites", testMemberDID, "private") {
		t.Fatal("file request accepted a foreign actor or Space")
	}
	mixed := request(space, fileauthority.ChunkCollection, 1)
	mixed.Body = io.NopCloser(strings.NewReader(`{"space":"` + space + `","repo":"` + testMemberDID + `","validate":false,"writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"` + fileauthority.ChunkCollection + `","rkey":"chunk-a","value":{"$type":"` + fileauthority.ChunkCollection + `"}},{"$type":"com.atproto.space.applyWrites#create","collection":"` + fileauthority.ManifestCollection + `","rkey":"manifest-a","value":{"$type":"` + fileauthority.ManifestCollection + `"}}]}`))
	if validFilePersonalRequest(mixed, "com.atproto.space.applyWrites", testMemberDID, "private") {
		t.Fatal("file request accepted a mixed-collection batch")
	}
}
