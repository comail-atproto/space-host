package officialspaces

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

func TestMaximumPrivateUploadUsesBoundedRequests(t *testing.T) {
	for _, scenario := range []struct{ distinct, loseReply bool }{{}, {distinct: true}, {loseReply: true}} {
		t.Run(fmt.Sprintf("distinct=%t/lost=%t", scenario.distinct, scenario.loseReply), func(t *testing.T) {
			distinct := scenario.distinct
			space := "at://" + testDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
			data := bytes.Repeat([]byte{0x5a}, fileauthority.MaxFileBytes)
			if distinct {
				for i := 0; i < len(data); i += fileChunkBytes {
					data[i] = byte(i / fileChunkBytes)
				}
			}
			calls, chunks := 0, map[string]bool{}
			records := map[string]json.RawMessage{}
			var snapshot *repoFixture
			source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: FilePersonalPinnedEpoch}}
			source.doer = &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
				if snapshot != nil {
					if endpoint == getLatestCommitEndpoint {
						return jsonResponse(req, 200, snapshot.latestJSON), nil
					}
					if endpoint == getRepoEndpoint {
						return rawBytesResponse(req, 200, "application/vnd.ipld.car", snapshot.car), nil
					}
				}
				if response, ok := fileEmptySourceResponse(req, endpoint); ok {
					return response, nil
				}
				if endpoint != applyWritesEndpoint {
					t.Fatalf("unexpected endpoint %s", endpoint)
				}
				body, err := io.ReadAll(req.Body)
				if err != nil || len(body) > maxWriteRequest {
					t.Fatal("provider request limit exceeded", err, len(body))
				}
				var input struct {
					Writes []struct {
						Collection string          `json:"collection"`
						RKey       string          `json:"rkey"`
						Value      json.RawMessage `json:"value"`
					} `json:"writes"`
				}
				if json.Unmarshal(body, &input) != nil || len(input.Writes) == 0 {
					t.Fatal("invalid create request")
				}
				calls++
				results := []map[string]string{}
				for _, w := range input.Writes {
					records[w.Collection+"/"+w.RKey] = append(json.RawMessage(nil), w.Value...)
					if w.Collection == fileauthority.ChunkCollection {
						chunks[w.RKey] = true
					} else {
						var manifest fileManifest
						if w.Collection != fileauthority.ManifestCollection || json.Unmarshal(w.Value, &manifest) != nil || manifest.Size != int64(len(data)) || manifest.SHA256 != fileSHA256(data) {
							t.Fatal("invalid maximum-file manifest")
						}
						var rebuilt []byte
						for _, ref := range manifest.Chunks {
							if !chunks[ref.RKey] {
								t.Fatal("manifest precedes its chunks")
							}
							start := len(rebuilt)
							end := start + ref.Size
							if fileSHA256(data[start:end]) != ref.SHA256 {
								t.Fatal("manifest lost chunk order")
							}
							rebuilt = append(rebuilt, data[start:end]...)
						}
						if !bytes.Equal(rebuilt, data) {
							t.Fatal("maximum-file bytes changed")
						}
					}
					results = append(results, map[string]string{"$type": createResultType, "uri": space + "/" + testDID + "/" + w.Collection + "/" + w.RKey, "cid": testCID})
				}
				if scenario.loseReply && calls == 1 {
					return nil, io.ErrUnexpectedEOF
				}
				result, _ := json.Marshal(map[string]any{"results": results})
				return jsonResponse(req, 200, string(result)), nil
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
			captureSnapshot := func() {
				encoded := map[string][]byte{}
				for path, value := range records {
					encoded[path] = fileJSONNode(t, value)
				}
				f := newRepoFixtureForEncodedRecords(t, space, testDID, encoded)
				snapshot = &f
			}
			_, err = store.WritePrivate(context.Background(), target, data, "application/octet-stream", 0)
			if scenario.loseReply {
				if err == nil {
					t.Fatal("lost reply was acknowledged")
				}
				captureSnapshot()
				_, err = store.WritePrivate(context.Background(), target, data, "application/octet-stream", 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			budget := 64
			if !distinct {
				budget = 2
			}
			if calls > budget {
				t.Fatalf("maximum upload needs %d write round trips, budget %d", calls, budget)
			}
			if !distinct {
				captureSnapshot()
				before := calls
				if _, err := store.WritePrivate(context.Background(), target, data, "application/octet-stream", 0); err != nil {
					t.Fatal("authenticated retry failed", err)
				}
				if calls != before {
					t.Fatal("retry rewrote chunks already proven by the signed snapshot")
				}
			}
			if source.acquired != source.closed {
				t.Fatal("credential lease leaked")
			}
		})
	}
}
