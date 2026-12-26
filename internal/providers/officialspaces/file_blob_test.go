package officialspaces

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	cidlib "github.com/ipfs/go-cid"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"github.com/multiformats/go-multihash"
)

func rawCID(t *testing.T, data []byte) string {
	t.Helper()
	value, err := cidlib.V1Builder{Codec: cidlib.Raw, MhType: multihash.SHA2_256}.Sum(data)
	if err != nil {
		t.Fatal(err)
	}
	return value.String()
}

func blobManifest(t *testing.T, data []byte, mimeType string) fileManifest {
	t.Helper()
	return fileManifest{Type: fileauthority.ManifestCollection, SHA256: fileSHA256(data), Size: int64(len(data)), MIMEType: mimeType, Chunks: []fileChunkRef{},
		Raw: &mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: rawCID(t, data)}, MIMEType: "image/png", Size: int64(len(data))}}
}

// blobFileStore serves one signed file Space that holds the manifest and an unrelated chunk.
func blobFileStore(t *testing.T, manifest fileManifest, getBlob func(*http.Request) *http.Response) (*FileStore, fileauthority.Target, *personalSource) {
	t.Helper()
	space := "at://" + testDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	raw, err := canonicalFileJSONValue(manifest)
	if err != nil {
		t.Fatal(err)
	}
	other := []byte("unrelated chunk")
	fixture := newRepoFixtureForEncodedRecords(t, space, testDID, map[string][]byte{
		fileauthority.ManifestCollection + "/" + manifestRKey(manifest.SHA256, manifest.MIMEType): fileJSONNode(t, raw),
		fileauthority.ChunkCollection + "/" + chunkRKey(fileSHA256(other)):                        fileChunkNode(t, fileChunk{Type: fileauthority.ChunkCollection, SHA256: fileSHA256(other), Size: len(other), DataBase64: base64.RawStdEncoding.EncodeToString(other)}),
	})
	source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}}
	source.doer = &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
		switch endpoint {
		case getLatestCommitEndpoint:
			return jsonResponse(req, http.StatusOK, fixture.latestJSON), nil
		case getRepoEndpoint:
			return rawBytesResponse(req, http.StatusOK, "application/vnd.ipld.car", fixture.car), nil
		case getBlobEndpoint:
			query := req.URL.Query()
			if len(query) != 3 || query.Get("space") != spaceuri.Wire(space) || query.Get("repo") != testDID || query.Get("cid") != manifest.Raw.Ref.Link {
				t.Fatalf("blob read left the exact file Space: %v", query)
			}
			return getBlob(req), nil
		default:
			t.Fatal("unexpected file request", endpoint)
			return nil, nil
		}
	}}
	client, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: FilePersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: fixture.publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, PrivateByteTransportQualified: true}, source, source)
	if err != nil {
		t.Fatal(err)
	}
	target, err := fileauthority.NewTarget("https://spaces.example", testDID, "private")
	if err != nil {
		t.Fatal(err)
	}
	store, err := client.NewStore(target)
	if err != nil {
		t.Fatal(err)
	}
	return store, target, source
}

func TestFilePersonalStoreReadsBlobBackedManifest(t *testing.T) {
	data := []byte("synthetic private blob bytes\x00\xff")
	manifest := blobManifest(t, data, "application/octet-stream")
	ref := manifestRKey(manifest.SHA256, manifest.MIMEType)
	unavailable := func(req *http.Request) *http.Response {
		return jsonResponse(req, http.StatusBadRequest, `{"error":"BlobNotFound"}`)
	}
	for name, test := range map[string]struct {
		respond  func(*http.Request) *http.Response
		maxBytes int64
		want     error
	}{
		"exact bytes": {func(req *http.Request) *http.Response {
			return rawBytesResponse(req, http.StatusOK, "image/png", data)
		}, 1024, nil},
		"changed bytes": {func(req *http.Request) *http.Response {
			return rawBytesResponse(req, http.StatusOK, "image/png", bytes.ToUpper(data))
		}, 1024, fileauthority.ErrIntegrity},
		"short bytes": {func(req *http.Request) *http.Response {
			return rawBytesResponse(req, http.StatusOK, "image/png", data[1:])
		}, 1024, fileauthority.ErrIntegrity},
		"extra bytes": {func(req *http.Request) *http.Response {
			return rawBytesResponse(req, http.StatusOK, "image/png", append(bytes.Clone(data), 0))
		}, 1024, fileauthority.ErrIntegrity},
		"over the caller limit": {func(req *http.Request) *http.Response {
			t.Fatal("an oversized file was requested")
			return nil
		}, int64(len(data)) - 1, fileauthority.ErrIntegrity},
	} {
		t.Run(name, func(t *testing.T) {
			store, target, source := blobFileStore(t, manifest, test.respond)
			got, err := store.ReadPrivate(t.Context(), target, ref, test.maxBytes)
			if !errors.Is(err, test.want) || test.want == nil && !bytes.Equal(got, data) || test.want != nil && got != nil {
				t.Fatalf("got %q, error %v, want %v", got, err, test.want)
			}
			if source.acquired != source.closed {
				t.Fatal("credential lease leaked")
			}
		})
	}
	t.Run("missing blob", func(t *testing.T) {
		store, target, _ := blobFileStore(t, manifest, unavailable)
		if got, err := store.ReadPrivate(t.Context(), target, ref, 1024); err == nil || got != nil {
			t.Fatalf("missing blob returned %q, error %v", got, err)
		}
	})
	t.Run("rate limit", func(t *testing.T) {
		store, target, _ := blobFileStore(t, manifest, func(req *http.Request) *http.Response {
			return jsonResponse(req, http.StatusTooManyRequests, `{"error":"RateLimitExceeded"}`)
		})
		if _, err := store.ReadPrivate(t.Context(), target, ref, 1024); repository.RateLimit(err) == nil {
			t.Fatalf("lost the provider rate limit: %v", err)
		}
	})
}

func TestBlobBackedManifestValidation(t *testing.T) {
	data := []byte("synthetic private blob bytes")
	validate := func(manifest fileManifest) error {
		raw, err := canonicalFileJSONValue(manifest)
		if err != nil {
			t.Fatal(err)
		}
		return validateFilePersonalRecord(fileauthority.ManifestCollection, manifestRKey(manifest.SHA256, manifest.MIMEType), raw)
	}
	if err := validate(blobManifest(t, data, "text/plain")); err != nil {
		t.Fatal("valid blob manifest rejected", err)
	}
	for name, change := range map[string]func(*fileManifest){
		"blob of other bytes": func(m *fileManifest) { m.Raw.Ref.Link = rawCID(t, []byte("other")) },
		"record CID":          func(m *fileManifest) { m.Raw.Ref.Link = testCID },
		"different size":      func(m *fileManifest) { m.Raw.Size++ },
		"wrong type":          func(m *fileManifest) { m.Raw.Type = "file" },
		"no media type":       func(m *fileManifest) { m.Raw.MIMEType = "" },
		"null chunks":         func(m *fileManifest) { m.Chunks = nil },
		"blob and chunks": func(m *fileManifest) {
			m.Chunks = []fileChunkRef{{RKey: chunkRKey(m.SHA256), SHA256: m.SHA256, Size: int(m.Size)}}
		},
		"empty file": func(m *fileManifest) { *m = blobManifest(t, nil, "text/plain") },
	} {
		t.Run(name, func(t *testing.T) {
			manifest := blobManifest(t, data, "text/plain")
			change(&manifest)
			if validate(manifest) == nil {
				t.Fatal("invalid blob manifest accepted")
			}
		})
	}
	var fields map[string]json.RawMessage
	raw, _ := canonicalFileJSONValue(fileManifest{Type: fileauthority.ManifestCollection, SHA256: fileSHA256(nil), MIMEType: "text/plain", Chunks: []fileChunkRef{}})
	if json.Unmarshal(raw, &fields) != nil || fields["raw"] != nil {
		t.Fatal("chunk manifests changed their stored form")
	}
}
