package officialspaces

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/ipld/go-ipld-prime/codec/dagjson"
	"github.com/ipld/go-ipld-prime/fluent"
	"github.com/ipld/go-ipld-prime/node/basicnode"
)

func fileEmptySourceResponse(req *http.Request, endpoint string) (*http.Response, bool) {
	switch endpoint {
	case getLatestCommitEndpoint:
		return jsonResponse(req, http.StatusBadRequest, `{"error":"RepoNotFound"}`), true
	case listRecordsEndpoint:
		return jsonResponse(req, http.StatusOK, `{"records":[]}`), true
	default:
		return nil, false
	}
}

func TestFilePersonalHTTPRequiresExplicitLoopbackFixtureOptIn(t *testing.T) {
	for _, test := range []struct {
		origin              string
		allowHTTP, accepted bool
	}{
		{"http://127.0.0.1:1234", false, false},
		{"http://127.0.0.1:1234", true, true},
		{"http://[::1]:1234", true, true},
		{"http://provider.example", true, false},
	} {
		t.Run(fmt.Sprintf("%s/%t", test.origin, test.allowHTTP), func(t *testing.T) {
			source := &personalSource{}
			_, err := NewFilePersonal(FilePersonalConfig{Config: Config{
				Origin: test.origin, SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private",
				Epoch: FilePersonalPinnedEpoch, AllowHTTP: test.allowHTTP,
				RepoSigningKeys: staticRepoKeyResolver{key: newRepoFixture(t).publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord,
			}}, source, source)
			if (err == nil) != test.accepted {
				t.Fatalf("accepted=%t, error=%v", test.accepted, err)
			}
		})
	}
}

func TestFilePersonalStoreUsesItsOwnTargetAndRecordProfile(t *testing.T) {
	epoch := FilePersonalPinnedEpoch
	ns := fileauthority.PersonalSpaceType

	space := "at://" + testDID + "/space/" + ns + "/private"
	emptyCollections := map[string]bool{}
	source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: epoch}}
	source.doer = &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
		if endpoint == listRecordsEndpoint {
			emptyCollections[req.URL.Query().Get("collection")] = true
		}
		if response, ok := fileEmptySourceResponse(req, endpoint); ok {
			return response, nil
		}
		if endpoint != applyWritesEndpoint {
			t.Fatalf("unexpected endpoint %q", endpoint)
		}
		var input struct {
			Space  string `json:"space"`
			Repo   string `json:"repo"`
			Writes []struct {
				Collection string `json:"collection"`
				RKey       string `json:"rkey"`
			} `json:"writes"`
		}
		if err := json.NewDecoder(req.Body).Decode(&input); err != nil || input.Space != spaceuri.Wire(space) || input.Repo != testDID || len(input.Writes) != 1 {
			t.Fatal("file write escaped its exact actor Space", err)
		}
		write := input.Writes[0]
		if write.Collection != ns+".chunk" && write.Collection != ns+".manifest" {
			t.Fatal("file transport used a non-file collection", write.Collection)
		}
		return jsonResponse(req, http.StatusOK, `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+space+`/`+testDID+`/`+write.Collection+`/`+write.RKey+`","cid":"`+testCID+`"}]}`), nil
	}}

	client, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: epoch, RepoSigningKeys: staticRepoKeyResolver{key: newRepoFixture(t).publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, PrivateByteTransportQualified: true}, source, source)
	if err != nil {
		t.Fatal(err)
	}
	chunkData := []byte("schema probe")
	chunkDigest := fileSHA256(chunkData)
	chunkValue, err := canonicalFileJSONValue(fileChunk{Type: ns + ".chunk", SHA256: chunkDigest, Size: len(chunkData), DataBase64: base64.RawStdEncoding.EncodeToString(chunkData)})
	if err != nil || client.ValidateApplicationCreate(Create{Collection: ns + ".chunk", RKey: chunkRKey(chunkDigest), Value: chunkValue}) != nil {
		t.Fatal("valid private file chunk rejected", err)
	}
	for _, collection := range []string{ns + ".file", ns + ".tombstone", ns + ".manifest", "email.atmos.blobChunk"} {
		if err := client.ValidateApplicationCreate(Create{Collection: collection, RKey: "probe", Value: json.RawMessage(`{"$type":"` + collection + `"}`)}); err == nil {
			t.Fatal("file transport accepted an incomplete or foreign record", collection)
		}
	}
	target, err := fileauthority.NewTarget("https://spaces.example", testDID, "private")
	if err != nil {
		t.Fatal(err)
	}
	store, err := client.NewStore(target)
	if err != nil || store.ConfirmPrivateBytes(context.Background(), target) != nil {
		t.Fatal("qualified file transport rejected", err)
	}
	if _, err := store.WritePrivate(context.Background(), target, []byte("synthetic file bytes"), "text/plain", 0); err != nil {
		t.Fatal(err)
	}
	// One reader for the source, and a writer to look for the upload permission,
	// for the chunk and for the manifest.
	if source.acquired != 5 || source.closed != 5 {
		t.Fatalf("writes did not use operation-scoped credentials: acquired=%d closed=%d", source.acquired, source.closed)
	}
	for _, collection := range []string{ns + ".file", ns + ".tombstone", ns + ".chunk", ns + ".manifest"} {
		if !emptyCollections[collection] {
			t.Fatal("empty source did not authenticate the file collection", collection)
		}
	}

	foreign := target
	foreign.SpaceKey = "other"
	if _, err := client.NewStore(foreign); err == nil {
		t.Fatal("file transport accepted a foreign Space")
	}
	unqualified, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: epoch, ApplicationRecordValidator: acceptTestApplicationRecord}}, &scriptedWriterSource{}, &scriptedSource{})
	if err != nil {
		t.Fatal(err)
	}
	unqualifiedStore, err := unqualified.NewStore(target)
	if err != nil || !errors.Is(unqualifiedStore.ConfirmPrivateBytes(context.Background(), target), fileauthority.ErrPrivateBytesUnavailable) {
		t.Fatal("uncertified file transport was enabled", err)
	}
	if _, err := unqualifiedStore.WritePrivate(context.Background(), target, []byte("blocked"), "text/plain", 0); !errors.Is(err, fileauthority.ErrPrivateBytesUnavailable) {
		t.Fatal("uncertified file transport wrote bytes", err)
	}
}

func TestFilePersonalStoreRetriesPartialChunkUploadWithoutChangingRefs(t *testing.T) {
	space := "at://" + testDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	var chunkValue json.RawMessage
	chunkCreates, manifestCreates := 0, 0
	source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}}
	source.doer = &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
		if response, ok := fileEmptySourceResponse(req, endpoint); ok {
			return response, nil
		}
		switch endpoint {
		case applyWritesEndpoint:
			var input struct {
				Writes []struct {
					Collection string          `json:"collection"`
					RKey       string          `json:"rkey"`
					Value      json.RawMessage `json:"value"`
				} `json:"writes"`
			}
			if json.NewDecoder(req.Body).Decode(&input) != nil || len(input.Writes) != 1 {
				t.Fatal("invalid file create request")
			}
			write := input.Writes[0]
			if write.Collection == fileauthority.ChunkCollection {
				chunkCreates++
				if chunkCreates == 1 {
					chunkValue = append(json.RawMessage(nil), write.Value...)
				} else {
					return jsonResponse(req, http.StatusBadRequest, `{"error":"RecordAlreadyExists"}`), nil
				}
			} else if write.Collection == fileauthority.ManifestCollection {
				manifestCreates++
				if manifestCreates == 1 {
					return jsonResponse(req, http.StatusServiceUnavailable, `{"error":"unavailable"}`), nil
				}
			} else {
				t.Fatal("retry used non-file collection", write.Collection)
			}
			return jsonResponse(req, http.StatusOK, fmt.Sprintf(`{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":%q,"cid":%q}]}`, space+"/"+testDID+"/"+write.Collection+"/"+write.RKey, testCID)), nil
		case getRecordEndpoint:
			collection, rkey := req.URL.Query().Get("collection"), req.URL.Query().Get("rkey")
			if collection != fileauthority.ChunkCollection || chunkValue == nil {
				t.Fatal("retry inspection did not read the existing chunk")
			}
			var decoded fileChunk
			if json.Unmarshal(chunkValue, &decoded) != nil {
				t.Fatal("invalid fixture chunk")
			}
			// PDS JSON field order follows its encoded record, not our JSON encoder.
			reordered := fmt.Sprintf(`{"size":%d,"sha256":%q,"$type":%q,"dataBase64":%q}`, decoded.Size, decoded.SHA256, decoded.Type, decoded.DataBase64)
			return jsonResponse(req, http.StatusOK, fmt.Sprintf(`{"uri":%q,"cid":%q,"value":%s}`, space+"/"+testDID+"/"+collection+"/"+rkey, testCID, reordered)), nil
		default:
			t.Fatal("unexpected partial-upload request", endpoint)
			return nil, nil
		}
	}}
	client, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: FilePersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: newRepoFixture(t).publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, PrivateByteTransportQualified: true}, source, source)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := fileauthority.NewTarget("https://spaces.example", testDID, "private")
	store, err := client.NewStore(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.WritePrivate(context.Background(), target, []byte("interrupted synthetic bytes"), "application/octet-stream", 0); err == nil {
		t.Fatal("interrupted upload succeeded")
	}
	blob, err := store.WritePrivate(context.Background(), target, []byte("interrupted synthetic bytes"), "application/octet-stream", 0)
	if err != nil || !strings.HasPrefix(blob.CID, "manifest-") || chunkCreates != 2 || manifestCreates != 2 {
		t.Fatalf("exact partial retry failed: blob=%#v chunks=%d manifests=%d err=%v", blob, chunkCreates, manifestCreates, err)
	}
}

func TestFilePersonalStoreBindsManifestIdentityToMIMEType(t *testing.T) {
	space := "at://" + testDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}, doer: &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
		if response, ok := fileEmptySourceResponse(req, endpoint); ok {
			return response, nil
		}
		var input struct {
			Writes []struct {
				Collection string `json:"collection"`
				RKey       string `json:"rkey"`
			} `json:"writes"`
		}
		if endpoint != applyWritesEndpoint || json.NewDecoder(req.Body).Decode(&input) != nil || len(input.Writes) != 1 {
			t.Fatal("invalid file create request")
		}
		write := input.Writes[0]
		return jsonResponse(req, http.StatusOK, fmt.Sprintf(`{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":%q,"cid":%q}]}`, space+"/"+testDID+"/"+write.Collection+"/"+write.RKey, testCID)), nil
	}}}
	client, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: FilePersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: newRepoFixture(t).publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, PrivateByteTransportQualified: true}, source, source)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := fileauthority.NewTarget("https://spaces.example", testDID, "private")
	store, err := client.NewStore(target)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := store.WritePrivate(context.Background(), target, []byte("same bytes"), "text/plain", 0)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := store.WritePrivate(context.Background(), target, []byte("same bytes"), "application/octet-stream", 0)
	if err != nil || plain.CID == binary.CID {
		t.Fatalf("manifest identity omitted MIME type: plain=%#v binary=%#v err=%v", plain, binary, err)
	}
}

func TestFileSourceCapacityReservesMetadataBeforeRecordWrites(t *testing.T) {
	if fileSourceFits(maxFileSourceRecordBytes-fileMetadataReservation, fileMetadataReservation+1) {
		t.Fatal("source capacity accepted bytes reserved for canonical metadata")
	}
	if !fileSourceFits(maxFileSourceRecordBytes-fileMetadataReservation-1, fileMetadataReservation) {
		t.Fatal("source capacity rejected an exactly representable record set")
	}
}

func TestFilePersonalStoreRebuildsBytesOnlyFromAuthenticatedCAR(t *testing.T) {
	data := []byte("synthetic private file bytes\x00\xff")
	digest := fileSHA256(data)
	chunk := fileChunk{Type: fileauthority.ChunkCollection, SHA256: digest, Size: len(data), DataBase64: base64.RawStdEncoding.EncodeToString(data)}
	manifest := fileManifest{Type: fileauthority.ManifestCollection, SHA256: digest, Size: int64(len(data)), MIMEType: "application/octet-stream", Chunks: []fileChunkRef{{RKey: chunkRKey(digest), SHA256: digest, Size: len(data)}}}
	space := "at://" + testDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	fixture := newRepoFixtureForEncodedRecords(t, space, testDID, map[string][]byte{
		fileauthority.ChunkCollection + "/" + chunkRKey(digest):                          fileChunkNode(t, chunk),
		fileauthority.ManifestCollection + "/" + manifestRKey(digest, manifest.MIMEType): fileManifestNode(t, manifest),
	})
	for _, scenario := range []string{"valid", "partial CAR", "corrupt manifest", "unrelated corrupt chunk"} {
		t.Run(scenario, func(t *testing.T) {
			activeFixture := fixture
			car := activeFixture.car
			if scenario == "partial CAR" {
				car = activeFixture.indexOnlyCAR
			}
			if scenario == "corrupt manifest" {
				bad := manifest
				bad.Size++
				badFixture := newRepoFixtureForEncodedRecords(t, space, testDID, map[string][]byte{
					fileauthority.ChunkCollection + "/" + chunkRKey(digest):                     fileChunkNode(t, chunk),
					fileauthority.ManifestCollection + "/" + manifestRKey(digest, bad.MIMEType): fileManifestNode(t, bad),
				})
				car = badFixture.car
				activeFixture = badFixture
			}
			if scenario == "unrelated corrupt chunk" {
				bad := chunk
				bad.DataBase64 = base64.RawStdEncoding.EncodeToString([]byte("bad"))
				activeFixture = newRepoFixtureForEncodedRecords(t, space, testDID, map[string][]byte{
					fileauthority.ChunkCollection + "/" + chunkRKey(digest):                          fileChunkNode(t, chunk),
					fileauthority.ManifestCollection + "/" + manifestRKey(digest, manifest.MIMEType): fileManifestNode(t, manifest),
					fileauthority.ChunkCollection + "/" + chunkRKey(fileSHA256([]byte("other"))):     fileChunkNode(t, bad),
				})
				car = activeFixture.car
			}

			source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}, doer: &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
				switch endpoint {
				case getLatestCommitEndpoint:
					return jsonResponse(req, http.StatusOK, activeFixture.latestJSON), nil
				case getRepoEndpoint:
					return rawBytesResponse(req, http.StatusOK, "application/vnd.ipld.car", car), nil
				default:
					t.Fatal("unexpected authenticated source request", endpoint)
					return nil, nil
				}
			}}}
			client, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: FilePersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: activeFixture.publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, PrivateByteTransportQualified: true}, source, source)
			if err != nil {
				t.Fatal(err)
			}
			target, _ := fileauthority.NewTarget("https://spaces.example", testDID, "private")
			store, err := client.NewStore(target)
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.ReadPrivate(context.Background(), target, manifestRKey(digest, manifest.MIMEType), 1024)
			if scenario == "valid" || scenario == "unrelated corrupt chunk" {
				if err != nil || !bytes.Equal(got, data) || source.acquired != 1 || source.closed != 1 {
					t.Fatalf("authenticated byte rebuild failed: bytes=%q err=%v acquired=%d closed=%d", got, err, source.acquired, source.closed)
				}
				return
			}
			if err == nil || (scenario == "partial CAR" && !errors.Is(err, ErrSnapshotVerification)) {
				t.Fatalf("invalid authenticated source accepted: %v", err)
			}
		})
	}
}

func TestFilePersonalStoreAuthorityPutRecoversFromSignedCAR(t *testing.T) {
	space := "at://" + testDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	records := map[string]json.RawMessage{}
	writes := 0
	fixture := func() repoFixture {
		encoded := make(map[string][]byte, len(records))
		for path, value := range records {
			encoded[path] = fileJSONNode(t, value)
		}
		return newRepoFixtureForEncodedRecords(t, space, testDID, encoded)
	}
	source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}}
	source.doer = &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
		switch endpoint {
		case getLatestCommitEndpoint:
			if len(records) == 0 {
				return jsonResponse(req, http.StatusBadRequest, `{"error":"RepoNotFound"}`), nil
			}
			return jsonResponse(req, http.StatusOK, fixture().latestJSON), nil
		case getRepoEndpoint:
			return rawBytesResponse(req, http.StatusOK, "application/vnd.ipld.car", fixture().car), nil
		case listRecordsEndpoint:
			return jsonResponse(req, http.StatusOK, `{"records":[]}`), nil
		case applyWritesEndpoint:
			writes++
			var input struct {
				Writes []struct {
					Collection string          `json:"collection"`
					RKey       string          `json:"rkey"`
					Value      json.RawMessage `json:"value"`
				} `json:"writes"`
			}
			if err := json.NewDecoder(req.Body).Decode(&input); err != nil || len(input.Writes) != 1 {
				t.Fatalf("invalid file write: %v", err)
			}
			write := input.Writes[0]
			records[write.Collection+"/"+write.RKey] = append(json.RawMessage(nil), write.Value...)
			return jsonResponse(req, http.StatusOK, fmt.Sprintf(`{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":%q,"cid":%q}]}`, space+"/"+testDID+"/"+write.Collection+"/"+write.RKey, testCID)), nil
		default:
			t.Fatalf("unexpected private file endpoint %q", endpoint)
			return nil, nil
		}
	}}
	key := newRepoFixture(t).publicKey
	client, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: FilePersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: key}, ApplicationRecordValidator: acceptTestApplicationRecord}, PrivateByteTransportQualified: true}, source, source)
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
	authority, err := fileauthority.New(target, store, fileauthority.Limits{Enabled: true, HierarchyWrites: true, MaxFileBytes: 1024, MaxFiles: 4, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("signed CAR private file data\x00\xff")
	fileID := fileauthority.StableFileID(testDID, "signed-car")
	file, err := authority.Put(context.Background(), fileauthority.PutRequest{FileID: fileID, OperationID: fileauthority.StableOperationID(fileID, "put"), Name: "proof.bin", MIMEType: "application/octet-stream", Bytes: data})
	if err != nil {
		t.Fatal(err)
	}
	state, err := authority.Recover(context.Background())
	if err != nil || len(state.Files[fileID]) != 1 || state.Files[fileID][0].RevisionID != file.RevisionID {
		t.Fatalf("signed CAR recovery failed: state=%#v err=%v", state, err)
	}
	got, err := store.ReadPrivate(context.Background(), target, file.Blob.CID, 1024)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("signed CAR byte rebuild failed: bytes=%q err=%v", got, err)
	}
	emptyID := fileauthority.StableFileID(testDID, "empty")
	empty, err := authority.Put(t.Context(), fileauthority.PutRequest{FileID: emptyID, OperationID: fileauthority.StableOperationID(emptyID, "put"), Name: "empty.txt", MIMEType: "text/plain", Bytes: []byte{}})
	if err != nil {
		t.Fatalf("empty file persistence: %v", err)
	}
	if _, data, err := authority.Download(t.Context(), emptyID, empty.RevisionID); err != nil || len(data) != 0 {
		t.Fatalf("empty signed-CAR readback: %v", err)
	}

	// Use the real source byte limit with a large reservation and a small signed repository.
	var sourceBytes int64
	for _, value := range records {
		sourceBytes += int64(len(value))
	}
	writesBefore := writes
	uploadReserve := int64(maxFileSourceRecordBytes-fileMetadataReservation) - sourceBytes
	t.Run("reject new chunks that use reserved bytes", func(t *testing.T) {
		_, err := store.WritePrivate(t.Context(), target, []byte("new content"), "application/octet-stream", uploadReserve)
		if !errors.Is(err, fileauthority.ErrTooLarge) || writes != writesBefore {
			t.Fatalf("upload crossed deletion reserve: writes=%d error=%v", writes, err)
		}
	})
	t.Run("allow exact chunk retry without writes", func(t *testing.T) {
		blob, err := store.WritePrivate(t.Context(), target, data, "application/octet-stream", uploadReserve+1)
		if err != nil || blob != file.Blob || writes != writesBefore {
			t.Fatalf("upload retry changed records or identity: writes=%d error=%v", writes, err)
		}
	})
	t.Run("reserve deletion bytes when writing file metadata", func(t *testing.T) {
		path := fileauthority.FileCollection + "/" + empty.RevisionID
		record := fileauthority.MetadataRecord{Key: empty.RevisionID, Value: records[path]}
		delete(records, path)
		t.Cleanup(func() { records[path] = record.Value })
		reserve := int64(maxFileSourceRecordBytes) - sourceBytes
		if err := store.CreateMetadata(t.Context(), target, record, reserve+1); !errors.Is(err, fileauthority.ErrTooLarge) || writes != writesBefore {
			t.Fatalf("metadata crossed deletion reserve: writes=%d error=%v", writes, err)
		}
		if err := store.CreateMetadata(t.Context(), target, record, reserve); err != nil || writes != writesBefore+1 {
			t.Fatalf("metadata failed at the exact byte boundary: writes=%d error=%v", writes, err)
		}
	})
	t.Run("delete with no additional reservation", func(t *testing.T) {
		writesBefore := writes
		request := fileauthority.TombstoneRequest{FileID: fileID, OperationID: fileauthority.StableOperationID(fileID, "delete"), ExpectedHeads: []string{file.RevisionID}}
		if err := authority.Tombstone(t.Context(), request); err != nil || writes != writesBefore+1 {
			t.Fatalf("tombstone did not use its reserved bytes: writes=%d error=%v", writes, err)
		}
		if err := authority.Tombstone(t.Context(), request); err != nil || writes != writesBefore+1 {
			t.Fatalf("tombstone retry changed records: writes=%d error=%v", writes, err)
		}
	})
}

func fileJSONNode(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	builder := basicnode.Prototype.Any.NewBuilder()
	if err := dagjson.Decode(builder, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	return encodeNode(t, builder.Build())
}

func fileChunkNode(t *testing.T, chunk fileChunk) []byte {
	t.Helper()
	return encodeNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 4, func(mapper fluent.MapAssembler) {
		mapper.AssembleEntry("$type").AssignString(chunk.Type)
		mapper.AssembleEntry("sha256").AssignString(chunk.SHA256)
		mapper.AssembleEntry("size").AssignInt(int64(chunk.Size))
		mapper.AssembleEntry("dataBase64").AssignString(chunk.DataBase64)
	}))
}

func fileManifestNode(t *testing.T, manifest fileManifest) []byte {
	t.Helper()
	return encodeNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 5, func(mapper fluent.MapAssembler) {
		mapper.AssembleEntry("$type").AssignString(manifest.Type)
		mapper.AssembleEntry("sha256").AssignString(manifest.SHA256)
		mapper.AssembleEntry("size").AssignInt(manifest.Size)
		mapper.AssembleEntry("mimeType").AssignString(manifest.MIMEType)
		mapper.AssembleEntry("chunks").CreateList(int64(len(manifest.Chunks)), func(list fluent.ListAssembler) {
			for _, reference := range manifest.Chunks {
				list.AssembleValue().CreateMap(3, func(item fluent.MapAssembler) {
					item.AssembleEntry("rkey").AssignString(reference.RKey)
					item.AssembleEntry("sha256").AssignString(reference.SHA256)
					item.AssembleEntry("size").AssignInt(int64(reference.Size))
				})
			}
		})
	}))
}
