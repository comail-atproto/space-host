package officialspaces

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestReadSourceMessageBlobUsesOneReaderAndChecksBothEnds(t *testing.T) {
	for _, warm := range []bool{false, true} {
		name := "cold"
		if warm {
			name = "warm"
		}
		t.Run(name, func(t *testing.T) {
			for _, mode := range []string{"unchanged", "changed before blob", "changed after blob", "bad final signature", "corrupt blob", "selection error", "missing", "canceled"} {
				t.Run(mode, func(t *testing.T) {
					fixture := newRepoFixture(t)
					changed := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/changed", "email.atmos.message/other"})
					raw := []byte("synthetic message")
					blobCID := testBlobCID(t, raw)
					var calls []string
					latest := fixture.latestJSON
					reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
						calls = append(calls, "acquire")
						return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
							calls = append(calls, endpoint)
							switch endpoint {
							case getLatestCommitEndpoint:
								return jsonResponse(request, http.StatusOK, latest), nil
							case getRepoEndpoint:
								return rawBytesResponse(request, http.StatusOK, "application/vnd.ipld.car", fixture.car), nil
							case getBlobEndpoint:
								if request.URL.Query().Get("cid") != blobCID {
									t.Fatal("wrong blob requested")
								}
								if mode == "changed after blob" {
									latest = changed.latestJSON
								}
								if mode == "bad final signature" {
									bad := cloneSignedCommit(fixture.commit)
									bad.Signature = tamperLastByte(bad.Signature)
									latest = encodeLatestJSON(t, bad)
								}
								content := raw
								if mode == "corrupt blob" {
									content = []byte("corrupt synthetic message")
								}
								return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, content), nil
							default:
								t.Fatal("unexpected endpoint")
								return nil, nil
							}
						}}
					}}
					client := newTestClient(t, &scriptedDoer{}, reader)
					client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
					client.snapshotReaderDID = "did:example:message-read"
					key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID}
					sourceSnapshots.invalidate(key)
					t.Cleanup(func() { sourceSnapshots.invalidate(key) })
					if warm {
						if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
							t.Fatal(err)
						}
					}
					calls = nil
					reader.acquired, reader.closed = 0, 0
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					selected := false
					got, err := client.ReadSourceMessageBlob(ctx, func(source *SourceAuthenticatedRepository) (string, error) {
						selected = true
						if source.ValidateSeal() != nil || source.Target() != client.Target() {
							t.Fatal("unverified source")
						}
						switch mode {
						case "changed before blob":
							latest = changed.latestJSON
						case "selection error":
							return "", mailbox.ErrInvalidRecord
						case "missing":
							return "", nil
						case "canceled":
							cancel()
						}
						return blobCID, nil
					})
					defer clear(got)
					want := []string{"acquire", getLatestCommitEndpoint}
					if !warm {
						want = append(want, getRepoEndpoint, getLatestCommitEndpoint)
					}
					if mode != "missing" && mode != "selection error" && mode != "canceled" {
						want = append(want, getBlobEndpoint)
						if mode != "corrupt blob" {
							want = append(want, getLatestCommitEndpoint)
						}
					}
					if !selected || !slices.Equal(calls, want) || reader.acquired != 1 || reader.closed != 1 {
						t.Fatalf("calls=%v want=%v credentials=%d/%d selected=%t", calls, want, reader.acquired, reader.closed, selected)
					}
					var wantErr error
					switch mode {
					case "changed before blob", "changed after blob":
						wantErr = ErrSourceChanged
					case "bad final signature":
						wantErr = ErrSnapshotVerification
					case "corrupt blob":
						wantErr = mailbox.ErrIntegrity
					case "selection error":
						wantErr = mailbox.ErrInvalidRecord
					case "canceled":
						wantErr = context.Canceled
					}
					if wantErr != nil {
						if !errors.Is(err, wantErr) || got != nil {
							t.Fatalf("error=%v want=%v returnedBytes=%d", err, wantErr, len(got))
						}
					} else if err != nil || (mode == "unchanged" && !bytes.Equal(got, raw)) || (mode == "missing" && got != nil) {
						t.Fatalf("error=%v returnedBytes=%d", err, len(got))
					}
				})
			}
		})
	}
}

func TestUploadedMessageReadback(t *testing.T) {
	fixture := newRepoFixture(t)
	changed := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/changed", "email.atmos.message/other"})
	raw := []byte("synthetic message")
	blobCID := testBlobCID(t, raw)
	for _, mode := range []string{"same", "different reference", "corrupt blob", "changed head"} {
		t.Run(mode, func(t *testing.T) {
			blobStarted := make(chan struct{})
			metadataStarted := make(chan struct{})
			heads := 0
			reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
				return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
					switch endpoint {
					case getLatestCommitEndpoint:
						heads++
						if heads == 3 && mode == "changed head" {
							return jsonResponse(request, http.StatusOK, changed.latestJSON), nil
						}
						return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
					case getRepoEndpoint:
						close(metadataStarted)
						select {
						case <-blobStarted:
						case <-time.After(2 * time.Second):
							t.Fatal("blob request did not start during metadata fetch")
						}
						return rawBytesResponse(request, http.StatusOK, "application/vnd.ipld.car", fixture.car), nil
					case getBlobEndpoint:
						close(blobStarted)
						select {
						case <-metadataStarted:
						case <-time.After(2 * time.Second):
							t.Error("metadata request did not start during blob fetch")
						}
						if request.URL.Query().Get("cid") != blobCID {
							t.Error("wrong blob requested")
						}
						if mode == "corrupt blob" {
							return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, []byte("wrong")), nil
						}
						return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, raw), nil
					default:
						return nil, errors.New("unexpected endpoint")
					}
				}}
			}}
			client := newTestClient(t, &scriptedDoer{}, reader)
			client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
			ctx := WithUploadedMessageBlob(t.Context(), client.Target(), blobCID)
			got, err := client.ReadSourceMessageBlob(ctx, func(*SourceAuthenticatedRepository) (string, error) {
				if mode == "different reference" {
					return testBlobCID(t, []byte("other")), nil
				}
				return blobCID, nil
			})
			defer clear(got)
			if mode == "same" {
				if err != nil || !bytes.Equal(raw, got) || heads != 3 {
					t.Fatalf("bytes=%d heads=%d error=%v", len(got), heads, err)
				}
			} else if err == nil || got != nil {
				t.Fatalf("unverified result: bytes=%d error=%v", len(got), err)
			}
		})
	}
}
