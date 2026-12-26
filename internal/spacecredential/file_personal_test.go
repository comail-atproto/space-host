package spacecredential

import (
	"encoding/json"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/fileauthority"
)

func TestFilePersonalCredentialReadsOnlyItsActorSpaceAndCollections(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	credential := &Credential{spaceURI: space, repoDID: testSpaceDID, fileOnly: true}
	exchanger := &Exchanger{fileOnly: true, spaceURI: space, repoDID: testSpaceDID, origin: "https://spaces.example", repoOrigin: "https://spaces.example"}
	if !exchanger.MatchesFilePersonalTarget("https://spaces.example", testSpaceDID, "private") || exchanger.MatchesFilePersonalTarget("https://spaces.example", testSpaceDID, "other") {
		t.Fatal("file exchanger lost its exact target binding")
	}
	for _, collection := range []string{fileauthority.FileCollection, fileauthority.TombstoneCollection, fileauthority.ChunkCollection, fileauthority.ManifestCollection} {
		query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {collection}, "limit": {"100"}}
		request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
		if audience, err := credential.requestAudience(request, "com.atproto.space.listRecords"); err != nil || audience != testSpaceDID {
			t.Fatal("file reader rejected an allowed collection", collection, err)
		}
	}
	query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {fileauthority.ChunkCollection}, "limit": {"100"}}
	for _, change := range []func(url.Values){
		func(values url.Values) { values.Set("repo", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb") },
		func(values url.Values) {
			values.Set("space", spaceuri.Wire("at://"+testSpaceDID+"/space/email.atmos.mailbox/private"))
		},
		func(values url.Values) { values.Set("collection", "email.atmos.blobChunk") },
	} {
		copy := url.Values{}
		for key, values := range query {
			copy[key] = append([]string(nil), values...)
		}
		change(copy)
		request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.listRecords?"+copy.Encode(), nil)
		if _, err := credential.requestAudience(request, "com.atproto.space.listRecords"); err == nil {
			t.Fatal("file reader accepted a foreign target or collection")
		}
	}
}

func TestFilePersonalCredentialReadsBlobsOnlyFromItsActorSpace(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	credential := &Credential{spaceURI: space, repoDID: testSpaceDID, fileOnly: true}
	const cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	for name, test := range map[string]struct {
		change   func(url.Values)
		accepted bool
	}{
		"exact":           {func(url.Values) {}, true},
		"no CID":          {func(v url.Values) { v.Del("cid") }, false},
		"two CIDs":        {func(v url.Values) { v.Add("cid", cid) }, false},
		"record CID":      {func(v url.Values) { v.Set("cid", "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku") }, false},
		"invalid CID":     {func(v url.Values) { v.Set("cid", "manifest-1") }, false},
		"foreign account": {func(v url.Values) { v.Set("repo", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb") }, false},
		"foreign Space key": {func(v url.Values) {
			v.Set("space", spaceuri.Wire("at://"+testSpaceDID+"/space/"+fileauthority.PersonalSpaceType+"/other"))
		}, false},
		"mailbox Space": {func(v url.Values) {
			v.Set("space", spaceuri.Wire("at://"+testSpaceDID+"/space/email.atmos.mailbox/private"))
		}, false},
		"collection": {func(v url.Values) { v.Set("collection", fileauthority.ManifestCollection) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "cid": {cid}}
			test.change(query)
			request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/com.atproto.space.getBlob?"+query.Encode(), nil)
			audience, err := credential.requestAudience(request, "com.atproto.space.getBlob")
			if (err == nil) != test.accepted || test.accepted && audience != testSpaceDID {
				t.Fatalf("accepted=%t audience=%q error=%v", test.accepted, audience, err)
			}
		})
	}
	for _, endpoint := range []string{"com.atproto.space.listRecords", "com.atproto.space.getLatestCommit"} {
		query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "cid": {cid}}
		if endpoint == "com.atproto.space.listRecords" {
			query.Set("collection", fileauthority.ManifestCollection)
		}
		request, _ := http.NewRequest(http.MethodGet, "https://pds.example/xrpc/"+endpoint+"?"+query.Encode(), nil)
		if _, err := credential.requestAudience(request, endpoint); err == nil {
			t.Fatal("file reader accepted a CID outside a blob read", endpoint)
		}
	}
}

func TestFilePersonalExchangePinsActorHostAndSignedReader(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := key.PublicKey()
	bound := ""
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/xrpc/com.atproto.space.authorizeSpaceSync":
			bound = verifyTestExchangeSignature(t, request)
			var input struct{ Space string }
			if json.NewDecoder(request.Body).Decode(&input) != nil || input.Space != spaceuri.Wire(space) {
				t.Error("file exchange selected another Space")
			}
			token := signTestCredential(t, key, credentialClaims{Issuer: testSpaceDID, Subject: spaceuri.Wire(space), Confirmation: confirmationClaim{KeyID: bound}, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(10 * time.Minute).Unix(), JWTID: "file-credential"})
			json.NewEncoder(writer).Encode(map[string]string{"credential": token})
		case "/xrpc/com.atproto.space.listRecords":
			verifyTestSpaceSignature(t, request.Header, bound, testSpaceDID)
			if request.URL.Query().Get("collection") != fileauthority.ChunkCollection {
				t.Error("file reader reached an unqualified collection")
			}
			writer.Write([]byte(`{"records":[]}`))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	signing := &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: server.URL}
	repos := &calendarRepoResolver{origin: server.URL}
	config := FilePersonalConfig{Config: Config{SpaceURI: space, SpaceHostOrigin: server.URL, SigningKeys: signing, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }}, RepoDID: testSpaceDID, RepoOrigin: server.URL, RepoSigningKeys: repos}
	exchanger, err := NewFilePersonal(config)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := exchanger.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic-file-delegation"}})
	if err != nil {
		t.Fatal(err)
	}
	defer credential.Close()
	query := url.Values{"space": {spaceuri.Wire(space)}, "repo": {testSpaceDID}, "collection": {fileauthority.ChunkCollection}, "limit": {"100"}}
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/xrpc/com.atproto.space.listRecords?"+query.Encode(), nil)
	response, err := credential.Do(t.Context(), request, "com.atproto.space.listRecords")
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatal("file reader failed its signed exact request", err)
	}
	response.Body.Close()
	for _, change := range []func(url.Values){
		func(values url.Values) { values.Set("repo", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb") },
		func(values url.Values) {
			values.Set("space", spaceuri.Wire("at://"+testSpaceDID+"/space/"+fileauthority.PersonalSpaceType+"/other"))
		},
		func(values url.Values) { values.Set("collection", "email.atmos.blobChunk") },
	} {
		copy := request.Clone(t.Context())
		copy.URL = new(url.URL)
		*copy.URL = *request.URL
		values := copy.URL.Query()
		change(values)
		copy.URL.RawQuery = values.Encode()
		if _, err := credential.Do(t.Context(), copy, "com.atproto.space.listRecords"); err == nil {
			t.Fatal("file credential reached a foreign reader target")
		}
	}
}
