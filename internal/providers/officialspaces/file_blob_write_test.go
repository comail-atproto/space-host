package officialspaces

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

type uploadGrantDoer struct {
	ScopedDoer
	granted bool
}

func (d uploadGrantDoer) FileBlobUploadGranted() bool { return d.granted }

type uploadGrantWriter struct {
	*personalSource
	granted *bool
}

func (w uploadGrantWriter) AcquireWriter(ctx context.Context, target Target) (ScopedDoer, error) {
	writer, err := w.personalSource.AcquireWriter(ctx, target)
	return uploadGrantDoer{writer, *w.granted}, err
}

type blobWriteFixture struct {
	t                 *testing.T
	store             *FileStore
	target            fileauthority.Target
	records           map[string]json.RawMessage
	order             []string
	receipt           func([]byte) string
	granted           bool
	refuse            int
	loseManifestReply bool
	uploads           int
}

func newBlobWriteFixture(t *testing.T, granted bool) *blobWriteFixture {
	t.Helper()
	space := "at://" + testDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
	f := &blobWriteFixture{t: t, granted: granted, records: map[string]json.RawMessage{}}
	f.receipt = func(data []byte) string {
		return fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"image/png","size":%d}}`, rawCID(t, data), len(data))
	}
	key := newRepoFixture(t).publicKey
	var snapshot *repoFixture
	snapshotSize := 0
	source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}}
	source.doer = &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
		if len(f.records) == 0 {
			if response, ok := fileEmptySourceResponse(req, endpoint); ok {
				return response, nil
			}
		}
		if len(f.records) != snapshotSize {
			// The signed fixture needs two records.
			other := []byte("unrelated chunk")
			encoded := map[string][]byte{fileauthority.ChunkCollection + "/" + chunkRKey(fileSHA256(other)): fileChunkNode(t, fileChunk{Type: fileauthority.ChunkCollection, SHA256: fileSHA256(other), Size: len(other), DataBase64: base64.RawStdEncoding.EncodeToString(other)})}
			for path, value := range f.records {
				encoded[path] = fileJSONNode(t, value)
			}
			next := newRepoFixtureForEncodedRecords(t, space, testDID, encoded)
			snapshot, snapshotSize = &next, len(f.records)
		}
		switch endpoint {
		case getLatestCommitEndpoint:
			return jsonResponse(req, http.StatusOK, snapshot.latestJSON), nil
		case getRepoEndpoint:
			return rawBytesResponse(req, http.StatusOK, "application/vnd.ipld.car", snapshot.car), nil
		case uploadBlobEndpoint:
			data, _ := io.ReadAll(req.Body)
			if req.Header.Get("Content-Type") != "application/octet-stream" {
				t.Fatal("file upload used another media type")
			}
			f.uploads++
			f.order = append(f.order, "blob")
			if f.refuse != 0 {
				return jsonResponse(req, f.refuse, `{"error":"Refused"}`), nil
			}
			return jsonResponse(req, http.StatusOK, f.receipt(data)), nil
		case applyWritesEndpoint:
			var input struct {
				Writes []struct {
					Collection, RKey string
					Value            json.RawMessage
				}
			}
			if json.NewDecoder(req.Body).Decode(&input) != nil {
				t.Fatal("invalid create request")
			}
			results := []map[string]string{}
			for _, w := range input.Writes {
				f.records[w.Collection+"/"+w.RKey] = w.Value
				f.order = append(f.order, w.Collection)
				results = append(results, map[string]string{"$type": createResultType, "uri": space + "/" + testDID + "/" + w.Collection + "/" + w.RKey, "cid": testCID})
			}
			if f.loseManifestReply {
				f.loseManifestReply = false
				return nil, io.ErrUnexpectedEOF
			}
			result, _ := json.Marshal(map[string]any{"results": results})
			return jsonResponse(req, http.StatusOK, string(result)), nil
		}
		t.Fatal("unexpected endpoint", endpoint)
		return nil, nil
	}}
	client, err := NewFilePersonal(FilePersonalConfig{Config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: FilePersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: key}, ApplicationRecordValidator: acceptTestApplicationRecord}, PrivateByteTransportQualified: true}, uploadGrantWriter{source, &f.granted}, source)
	if err != nil {
		t.Fatal(err)
	}
	if f.target, err = fileauthority.NewTarget("https://spaces.example", testDID, "private"); err != nil {
		t.Fatal(err)
	}
	if f.store, err = client.NewStore(f.target); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if source.acquired != source.closed {
			t.Error("credential lease leaked")
		}
	})
	return f
}

func (f *blobWriteFixture) write(data []byte) error {
	_, err := f.store.WritePrivate(f.t.Context(), f.target, data, "text/plain", 0)
	return err
}

func (f *blobWriteFixture) manifest(data []byte) fileManifest {
	f.t.Helper()
	var manifest fileManifest
	raw := f.records[fileauthority.ManifestCollection+"/"+manifestRKey(fileSHA256(data), "text/plain")]
	if json.Unmarshal(raw, &manifest) != nil {
		f.t.Fatal("manifest was not saved")
	}
	return manifest
}

func TestFileBlobWrites(t *testing.T) {
	data := []byte("synthetic private file")
	t.Run("one blob before its manifest", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		if err := f.write(data); err != nil {
			t.Fatal(err)
		}
		manifest := f.manifest(data)
		if len(f.order) != 2 || f.order[0] != "blob" || f.order[1] != fileauthority.ManifestCollection || manifest.Raw == nil || len(manifest.Chunks) != 0 || manifest.Raw.MIMEType != "image/png" {
			t.Fatal("unexpected blob write", f.order, manifest)
		}
		if err := f.write(data); err != nil || f.uploads != 1 {
			t.Fatal("a retry uploaded the same file again", err, f.uploads)
		}
	})
	t.Run("permission missing", func(t *testing.T) {
		f := newBlobWriteFixture(t, false)
		if err := f.write(data); err != nil {
			t.Fatal(err)
		}
		if f.uploads != 0 || f.manifest(data).Raw != nil || len(f.manifest(data).Chunks) != 1 {
			t.Fatal("file did not use chunks")
		}
	})
	large := make([]byte, 1<<20)
	_, _ = rand.Read(large)
	// This leaves room for the small records of a file, but not for its chunks.
	const nearlyFull = maxFileSourceRecordBytes - fileMetadataReservation - 1<<20
	t.Run("too large for the PDS", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		f.refuse = http.StatusRequestEntityTooLarge
		if _, err := f.store.WritePrivate(t.Context(), f.target, large, "text/plain", nearlyFull); !errors.Is(err, fileauthority.ErrFull) || errors.Is(err, fileauthority.ErrNeedsUploadPermission) || len(f.records) != 0 {
			t.Fatal("a full Space did not say so", err)
		}
		if err := f.write(large); err != nil {
			t.Fatal(err)
		}
		if f.uploads != 2 || f.manifest(large).Raw != nil || len(f.manifest(large).Chunks) == 0 {
			t.Fatal("file did not use chunks")
		}
	})
	t.Run("full until the member allows uploads", func(t *testing.T) {
		f := newBlobWriteFixture(t, false)
		if err := f.write(data); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.WritePrivate(t.Context(), f.target, large, "text/plain", nearlyFull-1<<10); !errors.Is(err, fileauthority.ErrNeedsUploadPermission) {
			t.Fatal("a full Space did not ask for the permission", err)
		}
		f.granted = true
		if _, err := f.store.WritePrivate(t.Context(), f.target, large, "text/plain", nearlyFull-1<<10); err != nil || f.manifest(large).Raw == nil {
			t.Fatal("the permission gave no room", err)
		}
		if older, err := f.store.ReadPrivate(t.Context(), f.target, manifestRKey(fileSHA256(data), "text/plain"), maxFileBytes); err != nil || !bytes.Equal(older, data) {
			t.Fatal("the older file does not open", err)
		}
	})
	t.Run("empty file", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		if err := f.write(nil); err != nil || f.uploads != 0 || f.manifest(nil).Raw != nil {
			t.Fatal("an empty file used a blob", err)
		}
	})
	t.Run("same bytes already in chunks", func(t *testing.T) {
		f := newBlobWriteFixture(t, false)
		if err := f.write(data); err != nil {
			t.Fatal(err)
		}
		f.granted = true
		if err := f.write(data); err != nil || f.uploads != 0 || f.manifest(data).Raw != nil {
			t.Fatal("an old file changed its format", err)
		}
	})
	t.Run("same bytes already in a blob", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		if err := f.write(data); err != nil {
			t.Fatal(err)
		}
		f.granted = false
		if err := f.write(data); err != nil || len(f.records) != 1 {
			t.Fatal("a sign-in without the permission broke an exact retry", err)
		}
	})
	t.Run("lost manifest reply", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		f.loseManifestReply = true
		if f.write(data) == nil {
			t.Fatal("a lost reply was acknowledged")
		}
		if err := f.write(data); err != nil || f.uploads != 1 {
			t.Fatal("retry did not reuse the saved blob", err, f.uploads)
		}
	})
	t.Run("upload refused", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		f.refuse = http.StatusTooManyRequests
		if f.write(data) == nil || len(f.records) != 0 {
			t.Fatal("a failed upload left records")
		}
	})
	for name, receipt := range map[string]string{
		"other bytes": fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"image/png","size":%d}}`, rawCID(t, []byte("other")), len(data)),
		"other size":  fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"image/png","size":1}}`, rawCID(t, data)),
		"no type":     fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"","size":%d}}`, rawCID(t, data), len(data)),
	} {
		t.Run("receipt with "+name, func(t *testing.T) {
			f := newBlobWriteFixture(t, true)
			f.receipt = func([]byte) string { return receipt }
			if err := f.write(data); !errors.Is(err, fileauthority.ErrIntegrity) || len(f.records) != 0 {
				t.Fatal("accepted a changed upload receipt", err)
			}
		})
	}
	t.Run("full source stops before upload", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		if _, err := f.store.WritePrivate(t.Context(), f.target, data, "text/plain", maxFileSourceRecordBytes); !errors.Is(err, fileauthority.ErrFull) || errors.Is(err, fileauthority.ErrNeedsUploadPermission) || f.uploads != 0 {
			t.Fatal("uploaded a file with no room for its records", err)
		}
	})
	t.Run("large files no longer fill the record source", func(t *testing.T) {
		f := newBlobWriteFixture(t, true)
		for i := range 3 {
			if err := f.write(bytes.Repeat([]byte{byte(i + 1)}, 20<<20)); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestFileInventorySizesStoredBytesForTheCleanupReport(t *testing.T) {
	f := newBlobWriteFixture(t, true)
	ctx := context.Background()
	blob, err := f.store.WritePrivate(ctx, f.target, []byte("one blob"), "text/plain", 0)
	if err != nil {
		t.Fatal(err)
	}
	f.granted = false
	chunked, err := f.store.WritePrivate(ctx, f.target, []byte("in pieces"), "text/plain", 0)
	if err != nil {
		t.Fatal(err)
	}
	read := func() fileauthority.Inventory {
		t.Helper()
		inventory, err := f.store.Inventory(ctx, f.target, 10, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return inventory
	}
	if read().Stored != nil {
		t.Fatal("stored bytes were listed while the report is off")
	}
	f.store.client.cleanupReport = true
	stored, chunk := read().Stored, chunkRKey(fileSHA256([]byte("in pieces")))
	if len(stored) != 2 || stored[blob.CID].BlobBytes != 8 || len(stored[blob.CID].Parts) != 0 || stored[blob.CID].RecordBytes == 0 {
		t.Fatalf("blob file: %+v", stored)
	}
	if file := stored[chunked.CID]; file.BlobBytes != 0 || len(file.Parts) != 1 || file.Parts[chunk] != int64(len(f.records[fileauthority.ChunkCollection+"/"+chunk])) {
		t.Fatalf("chunked file: %+v", file)
	}
	// A damaged list of bytes gives no report, and the file list still works.
	delete(f.records, fileauthority.ChunkCollection+"/"+chunk)
	if read().Stored != nil {
		t.Fatal("a missing chunk still gave a report")
	}
}
