package officialspaces

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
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

// An early read starts the blob download alongside the first commit check. It
// may return those bytes only if the checked snapshot selects the same blob
// and the signed commit still matches after the download. A read for display
// leaves out that last check, but only for bytes that came early.
func TestReadSourceMessageBlobEarly(t *testing.T) {
	raw := []byte("synthetic message")
	blobCID := testBlobCID(t, raw)
	other := []byte("other synthetic message")
	otherCID := testBlobCID(t, other)
	for _, mode := range []string{"unchanged", "no cached mailbox", "changed before first check", "selects another blob", "selects no blob", "changed after blob", "bad first signature", "early download fails", "corrupt blob",
		"display", "display without cached mailbox", "display changed before first check", "display selects another blob", "display bad first signature", "display corrupt blob"} {
		t.Run(mode, func(t *testing.T) {
			ctx, checks := t.Context(), 2
			if rest, display := strings.CutPrefix(mode, "display"); display {
				ctx, checks = WithMessageDisplay(ctx), 1
				mode = map[string]string{"": "unchanged", " without cached mailbox": "no cached mailbox"}[rest]
				if mode == "" {
					mode = strings.TrimSpace(rest)
				}
			}
			fixture := newRepoFixture(t)
			changed := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/changed", "email.atmos.message/other"})
			var mu sync.Mutex
			heads, blobs := 0, map[string]int{}
			measuring := false
			blobStarted := make(chan struct{})
			reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
				return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
					mu.Lock()
					defer mu.Unlock()
					switch endpoint {
					case getLatestCommitEndpoint:
						if !measuring {
							return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
						}
						heads++
						if heads == 1 && mode != "no cached mailbox" {
							// The first check answers only once the blob download has begun.
							mu.Unlock()
							select {
							case <-blobStarted:
							case <-time.After(2 * time.Second):
								t.Error("blob download did not start during the first commit check")
							}
							mu.Lock()
						}
						switch {
						case mode == "changed before first check", mode == "changed after blob" && heads > 1:
							return jsonResponse(request, http.StatusOK, changed.latestJSON), nil
						case mode == "bad first signature" && heads == 1:
							bad := cloneSignedCommit(fixture.commit)
							bad.Signature = tamperLastByte(bad.Signature)
							return jsonResponse(request, http.StatusOK, encodeLatestJSON(t, bad)), nil
						}
						return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
					case getRepoEndpoint:
						if measuring && mode == "changed before first check" {
							return rawBytesResponse(request, http.StatusOK, "application/vnd.ipld.car", changed.car), nil
						}
						return rawBytesResponse(request, http.StatusOK, "application/vnd.ipld.car", fixture.car), nil
					case getBlobEndpoint:
						cid := request.URL.Query().Get("cid")
						blobs[cid]++
						if blobs[blobCID] == 1 && cid == blobCID {
							close(blobStarted)
							if mode == "early download fails" {
								return nil, errors.New("synthetic transport failure")
							}
						}
						switch {
						case mode == "corrupt blob":
							return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, []byte("corrupt synthetic message")), nil
						case cid == otherCID:
							return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, other), nil
						}
						return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, raw), nil
					default:
						return nil, errors.New("unexpected endpoint")
					}
				}}
			}}
			client := newTestClient(t, &scriptedDoer{}, reader)
			client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
			client.snapshotReaderDID = "did:example:early-read"
			key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID}
			sourceSnapshots.invalidate(key)
			t.Cleanup(func() { sourceSnapshots.invalidate(key) })
			if mode != "no cached mailbox" {
				if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			mu.Lock()
			measuring = true
			mu.Unlock()
			guessed := false
			got, err := client.ReadSourceMessageBlobEarly(ctx, func(*SourceAuthenticatedRepository) string {
				guessed = true
				return blobCID
			}, func(source *SourceAuthenticatedRepository) (string, error) {
				if source.ValidateSeal() != nil {
					t.Fatal("unverified source")
				}
				switch mode {
				case "selects another blob":
					return otherCID, nil
				case "selects no blob", "changed before first check":
					return "", nil
				}
				return blobCID, nil
			})
			defer clear(got)
			mu.Lock()
			defer mu.Unlock()
			if guessed != (mode != "no cached mailbox") {
				t.Fatalf("guessed=%t", guessed)
			}
			switch mode {
			case "unchanged", "no cached mailbox":
				wantHeads := checks
				if mode == "no cached mailbox" {
					// A full mailbox download ends with its own commit check.
					wantHeads = 3
				}
				if err != nil || !bytes.Equal(got, raw) || heads != wantHeads || blobs[blobCID] != 1 {
					t.Fatalf("error=%v bytes=%d heads=%d blobs=%v", err, len(got), heads, blobs)
				}
			case "early download fails":
				if err == nil || got != nil || blobs[blobCID] != 1 {
					t.Fatalf("error=%v bytes=%d blobs=%v", err, len(got), blobs)
				}
			case "selects another blob":
				if err != nil || !bytes.Equal(got, other) || heads != 2 || blobs[otherCID] != 1 {
					t.Fatalf("error=%v bytes=%d heads=%d blobs=%v", err, len(got), heads, blobs)
				}
			case "selects no blob", "changed before first check":
				if err != nil || got != nil {
					t.Fatalf("returned bytes the checked mailbox did not select: error=%v bytes=%d", err, len(got))
				}
			case "changed after blob":
				if !errors.Is(err, ErrSourceChanged) || got != nil {
					t.Fatalf("error=%v bytes=%d", err, len(got))
				}
			case "bad first signature":
				if !errors.Is(err, ErrSnapshotVerification) || got != nil {
					t.Fatalf("error=%v bytes=%d", err, len(got))
				}
			case "corrupt blob":
				if !errors.Is(err, mailbox.ErrIntegrity) || got != nil {
					t.Fatalf("error=%v bytes=%d", err, len(got))
				}
			}
		})
	}
}
