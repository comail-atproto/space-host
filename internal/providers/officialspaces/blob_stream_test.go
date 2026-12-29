package officialspaces

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func TestBlobConsumerErrorsKeepSafeClassification(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, mailbox.ErrIntegrity, mailbox.ErrMessageTooLarge, mailbox.ErrInvalidRecord} {
		t.Run(cause.Error(), func(t *testing.T) {
			got := redactBlobConsumerError(fmt.Errorf("private message text: %w", cause))
			if !errors.Is(got, cause) || got.Error() != cause.Error() {
				t.Fatalf("lost safe classification or retained private text: %T", got)
			}
		})
	}
	got := redactBlobConsumerError(errors.New("private message text"))
	if got.Error() != "officialspaces: blob consumer rejected content" {
		t.Fatal("unknown consumer failure retained private text")
	}
}

func TestStreamMessageBlobsUsesOneExactReaderAndEphemeralBuffers(t *testing.T) {
	raw := [][]byte{[]byte("synthetic one"), []byte("synthetic two")}
	cids := []string{testBlobCID(t, raw[0]), testBlobCID(t, raw[1])}
	blobs := map[string][]byte{cids[0]: raw[0], cids[1]: raw[1]}
	sort.Strings(cids)
	fixture := newRepoFixture(t)
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		calls := 0
		return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			switch calls {
			case 0, 3:
				if endpoint != getLatestCommitEndpoint {
					t.Fatalf("call=%d endpoint=%q", calls, endpoint)
				}
				calls++
				return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
			case 1, 2:
				blobIndex := calls - 1
				if endpoint != getBlobEndpoint || request.URL.Query().Get("cid") != cids[blobIndex] {
					t.Fatalf("call=%d endpoint=%q URL=%s", calls, endpoint, request.URL)
				}
				response := rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, blobs[cids[blobIndex]])
				calls++
				return response, nil
			default:
				t.Fatalf("unexpected call=%d", calls)
				return nil, nil
			}
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	source := syntheticBlobSource(client, fixture)
	var received [][]byte
	var borrowed []byte
	err := client.StreamSourceMessageBlobs(context.Background(), source, cids, func(index int, gotCID string, data []byte) error {
		if index != len(received) || gotCID != cids[index] {
			t.Fatalf("index=%d CID=%q", index, gotCID)
		}
		borrowed = data
		received = append(received, bytes.Clone(data))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if reader.acquired != 1 || reader.closed != 1 || !bytes.Equal(received[0], blobs[cids[0]]) || !bytes.Equal(received[1], blobs[cids[1]]) {
		t.Fatalf("acquired=%d closed=%d received=%q", reader.acquired, reader.closed, received)
	}
	if !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("borrowed blob buffer was not cleared after callback")
	}
}

func TestStreamMessageBlobsRejectsTargetContentAndConsumerFailure(t *testing.T) {
	raw := []byte("synthetic blob")
	cid := testBlobCID(t, raw)
	fixture := newRepoFixture(t)
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		calls := 0
		return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			calls++
			if calls == 1 || calls == 3 {
				return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
			}
			if endpoint != getBlobEndpoint {
				t.Fatalf("endpoint=%q", endpoint)
			}
			return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, raw), nil
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	source := syntheticBlobSource(client, fixture)

	for _, mutate := range []func(*Target){
		func(target *Target) { target.Origin = "https://other.example" },
		func(target *Target) { target.SpaceURI += "-other" },
		func(target *Target) { target.RepoDID = "did:plc:cccccccccccccccccccccccc" },
		func(target *Target) { target.Epoch = "other" },
	} {
		wrongTarget := syntheticBlobSource(client, fixture)
		mutate(&wrongTarget.target)
		wrongTarget.seal = wrongTarget.snapshotSeal()
		if err := client.StreamSourceMessageBlobs(context.Background(), wrongTarget, []string{cid}, func(int, string, []byte) error { return nil }); !errors.Is(err, repository.ErrTarget) {
			t.Fatalf("wrong target error=%v", err)
		}
	}
	if reader.acquired != 0 {
		t.Fatalf("reader acquired for wrong target: %d", reader.acquired)
	}

	secret := errors.New("secret-record-key")
	if err := client.StreamSourceMessageBlobs(context.Background(), source, []string{cid}, func(int, string, []byte) error { return secret }); err == nil || errors.Is(err, secret) || err.Error() == secret.Error() {
		t.Fatalf("consumer error was not redacted: %v", err)
	}

	badReader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		calls := 0
		return &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
			calls++
			if calls == 1 {
				return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
			}
			return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, []byte("substituted")), nil
		}}
	}}
	badClient := newTestClient(t, &scriptedDoer{}, badReader)
	badClient.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	badSource := syntheticBlobSource(badClient, fixture)
	called := false
	if err := badClient.StreamSourceMessageBlobs(context.Background(), badSource, []string{cid}, func(int, string, []byte) error {
		called = true
		return nil
	}); !errors.Is(err, mailbox.ErrIntegrity) || called {
		t.Fatalf("substituted blob error=%v called=%t", err, called)
	}
}

func TestStreamMessageBlobsRejectsStaleSourceAndAggregateLimit(t *testing.T) {
	raw := []byte("synthetic blob")
	blobCID := testBlobCID(t, raw)
	fixture := newRepoFixture(t)
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		calls := 0
		return &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
			calls++
			if calls == 1 || calls == 3 {
				return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
			}
			return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, raw), nil
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	stale := syntheticBlobSource(client, fixture)
	stale.repoHash[0] ^= 0xff
	stale.seal = stale.snapshotSeal()
	called := false
	if err := client.StreamSourceMessageBlobs(context.Background(), stale, []string{blobCID}, func(int, string, []byte) error {
		called = true
		return nil
	}); !errors.Is(err, ErrSnapshotVerification) || !errors.Is(err, ErrSourceChanged) || called {
		t.Fatalf("stale source error=%v called=%t", err, called)
	}

	current := syntheticBlobSource(client, fixture)
	if err := client.streamSourceMessageBlobs(context.Background(), current, []string{blobCID}, int64(len(raw)-1), func(int, string, []byte) error {
		called = true
		return nil
	}); !errors.Is(err, mailbox.ErrMessageTooLarge) {
		t.Fatalf("aggregate limit error=%v", err)
	}
	if reader.acquired != 2 || reader.closed != 2 {
		t.Fatalf("acquired=%d closed=%d", reader.acquired, reader.closed)
	}
}

func TestStreamMessageBlobsRejectsPDSMoveBeforeCredentialAcquisition(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &scriptedSource{}
	client := newTestClient(t, &scriptedDoer{}, reader)
	client.repoKeys = wrongHostRepoKeyResolver{staticRepoKeyResolver{key: fixture.publicKey}}
	source := syntheticBlobSource(client, fixture)
	if err := client.StreamSourceMessageBlobs(
		context.Background(), source, []string{testBlobCID(t, []byte("x"))},
		func(int, string, []byte) error { return nil },
	); !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("moved PDS error=%v", err)
	}
	if reader.acquired != 0 {
		t.Fatalf("reader acquired after PDS move: %d", reader.acquired)
	}
}

func TestStreamMessageBlobsRejectsMalformedInputAndCancellation(t *testing.T) {
	reader := &scriptedSource{}
	client := newTestClient(t, &scriptedDoer{}, reader)
	fixture := newRepoFixture(t)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	source := syntheticBlobSource(client, fixture)
	consume := func(int, string, []byte) error { return nil }
	if err := client.StreamSourceMessageBlobs(context.Background(), source, []string{"not-a-cid"}, consume); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Fatalf("malformed CID error=%v", err)
	}
	if err := client.StreamSourceMessageBlobs(context.Background(), source, nil, nil); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Fatalf("nil consumer error=%v", err)
	}
	cids := []string{testBlobCID(t, []byte("one")), testBlobCID(t, []byte("two"))}
	sort.Strings(cids)
	if err := client.StreamSourceMessageBlobs(context.Background(), source, []string{cids[1], cids[0]}, consume); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Fatalf("unsorted CIDs error=%v", err)
	}
	if err := client.StreamSourceMessageBlobs(context.Background(), source, []string{cids[0], cids[0]}, consume); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Fatalf("duplicate CIDs error=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := client.StreamSourceMessageBlobs(ctx, source, []string{testBlobCID(t, []byte("x"))}, consume); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled error=%v", err)
	}
	if reader.acquired != 0 {
		t.Fatalf("reader acquired for invalid input: %d", reader.acquired)
	}
}

func TestStreamMessageBlobsRejectsPDSMoveAfterSourceAcquisitionBeforeBlobAuthentication(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &scriptedSource{newDoer: func(acquisition int) *scriptedDoer {
		if acquisition != 1 {
			t.Fatalf("unexpected credential acquisition=%d", acquisition)
		}
		calls := 0
		return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			calls++
			switch calls {
			case 1, 3:
				return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
			case 2:
				if endpoint != getRepoEndpoint {
					t.Fatalf("endpoint=%q", endpoint)
				}
				return rawBytesResponse(request, http.StatusOK, "application/vnd.ipld.car", fixture.car), nil
			default:
				t.Fatalf("unexpected call=%d", calls)
				return nil, nil
			}
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	resolver := &switchingRepoResolver{staticRepoKeyResolver: staticRepoKeyResolver{key: fixture.publicKey}}
	client.repoKeys = resolver
	source, err := client.ReadSourceAuthenticatedRepository(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resolver.moved = true
	err = client.StreamSourceMessageBlobs(
		context.Background(), source, []string{testBlobCID(t, []byte("synthetic"))},
		func(int, string, []byte) error { return nil },
	)
	if !errors.Is(err, repository.ErrTarget) || reader.acquired != 1 || reader.closed != 1 {
		t.Fatalf("error=%v acquired=%d closed=%d", err, reader.acquired, reader.closed)
	}
}

func TestStreamMessageBlobsRejectsInvalidResponsesAndClosesReader(t *testing.T) {
	validRaw := []byte("synthetic expected blob")
	oversized := bytes.Repeat([]byte{'x'}, int(mailbox.MaxRawMessageBytes)+1)
	tests := []struct {
		name        string
		blobCID     string
		contentType string
		body        []byte
		want        error
		reason      string
		logged      string
		size        int
	}{
		{name: "wrong media type", blobCID: testBlobCID(t, validRaw), contentType: "application/json", body: validRaw, want: mailbox.ErrIntegrity, reason: "blob_media_type", logged: "application/json", size: -1},
		{name: "media type parameters", blobCID: testBlobCID(t, validRaw), contentType: `Text/Plain; name="did:plc:privatemember"; to=private@example.test`, body: validRaw, want: mailbox.ErrIntegrity, reason: "blob_media_type", logged: "text/plain", size: -1},
		{name: "unparsable media type", blobCID: testBlobCID(t, validRaw), contentType: "text/\x01did:plc:privatemember", body: validRaw, want: mailbox.ErrIntegrity, reason: "blob_media_type", logged: "invalid", size: -1},
		{name: "identifier in subtype", blobCID: testBlobCID(t, validRaw), contentType: "text/" + testBlobCID(t, validRaw), body: validRaw, want: mailbox.ErrIntegrity, reason: "blob_media_type", logged: "other", size: -1},
		{name: "no media type", blobCID: testBlobCID(t, validRaw), body: validRaw, want: mailbox.ErrIntegrity, reason: "blob_media_type", logged: "none", size: -1},
		{name: "empty", blobCID: testBlobCID(t, validRaw), contentType: mailbox.MessageMIMEType, body: nil, want: mailbox.ErrIntegrity, reason: "blob_empty", logged: mailbox.MessageMIMEType},
		{name: "other bytes", blobCID: testBlobCID(t, validRaw), contentType: mailbox.MessageMIMEType, body: []byte("synthetic other blob"), want: mailbox.ErrIntegrity, reason: "blob_cid_mismatch", logged: mailbox.MessageMIMEType, size: 20},
		{name: "generic type with changed bytes", blobCID: testBlobCID(t, validRaw), contentType: "application/octet-stream", body: []byte("changed"), want: mailbox.ErrIntegrity, reason: "blob_cid_mismatch", logged: "application/octet-stream", size: 7},
		{name: "oversized", blobCID: testBlobCID(t, oversized), contentType: mailbox.MessageMIMEType, body: oversized, want: mailbox.ErrMessageTooLarge},
	}
	for _, stream := range []string{"source", "inventory"} {
		for _, test := range tests {
			t.Run(stream+" "+test.name, func(t *testing.T) {
				fixture := newRepoFixture(t)
				reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
					calls := 0
					return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
						calls++
						if calls == 1 {
							return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
						}
						if calls != 2 || endpoint != getBlobEndpoint {
							t.Fatalf("call=%d endpoint=%q", calls, endpoint)
						}
						return rawBytesResponse(request, http.StatusOK, test.contentType, test.body), nil
					}}
				}}
				client := newTestClient(t, &scriptedDoer{}, reader)
				client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
				source := syntheticBlobSource(client, fixture)
				called := false
				consume := func(int, string, []byte) error {
					called = true
					return nil
				}
				err := client.StreamSourceMessageBlobs(context.Background(), source, []string{test.blobCID}, consume)
				if stream == "inventory" {
					err = client.StreamInventoryMessageBlobs(context.Background(), source, []string{test.blobCID}, consume)
				}
				if !errors.Is(err, test.want) || called || reader.acquired != reader.closed || (stream == "source" && reader.acquired != 1) {
					t.Fatalf("error=%v called=%t acquired=%d closed=%d", err, called, reader.acquired, reader.closed)
				}
				var check *BlobCheckError
				if errors.As(err, &check) != (test.reason != "") || (check != nil && (check.Reason() != test.reason || check.MediaType() != test.logged || check.Size() != test.size)) {
					t.Fatalf("blob check=%+v; want reason=%q media type=%q size=%d", check, test.reason, test.logged, test.size)
				}
			})
		}
	}
}

func TestStreamMessageBlobsHonorsCancellationBetweenRequests(t *testing.T) {
	raw := [][]byte{[]byte("synthetic one"), []byte("synthetic two")}
	cids := []string{testBlobCID(t, raw[0]), testBlobCID(t, raw[1])}
	blobs := map[string][]byte{cids[0]: raw[0], cids[1]: raw[1]}
	sort.Strings(cids)
	fixture := newRepoFixture(t)
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		calls := 0
		return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			calls++
			switch calls {
			case 1:
				return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
			case 2:
				if endpoint != getBlobEndpoint || request.URL.Query().Get("cid") != cids[0] {
					t.Fatalf("endpoint=%q URL=%s", endpoint, request.URL)
				}
				return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, blobs[cids[0]]), nil
			default:
				t.Fatalf("unexpected call=%d", calls)
				return nil, nil
			}
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	ctx, cancel := context.WithCancel(context.Background())
	visits := 0
	err := client.StreamSourceMessageBlobs(ctx, syntheticBlobSource(client, fixture), cids, func(int, string, []byte) error {
		visits++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || visits != 1 || reader.acquired != 1 || reader.closed != 1 {
		t.Fatalf("error=%v visits=%d acquired=%d closed=%d", err, visits, reader.acquired, reader.closed)
	}
}

func syntheticBlobSource(client *Client, fixture repoFixture) *SourceAuthenticatedRepository {
	source := &SourceAuthenticatedRepository{
		target: client.target, revision: fixture.commit.Revision, snapshotID: "synthetic-snapshot",
		commitCID: "synthetic-commit", indexCID: "synthetic-index",
		repoHash: append([]byte(nil), fixture.commit.Hash...),
	}
	source.seal = source.snapshotSeal()
	return source
}

type switchingRepoResolver struct {
	staticRepoKeyResolver
	moved bool
}

func (r *switchingRepoResolver) ResolveRepoSource(ctx context.Context, did syntax.DID, force bool) (string, atcrypto.PublicKey, error) {
	host, key, err := r.staticRepoKeyResolver.ResolveRepoSource(ctx, did, force)
	if r.moved {
		host = "https://moved.example"
	}
	return host, key, err
}

func TestStreamInventoryMessageBlobsUsesBoundedParallelReaders(t *testing.T) {
	fixture := newRepoFixture(t)
	blobs := make(map[string][]byte)
	var cids []string
	for _, text := range []string{"one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"} {
		raw := []byte(text)
		cid := testBlobCID(t, raw)
		blobs[cid] = raw
		cids = append(cids, cid)
	}
	sort.Strings(cids)

	var commits, active, peak atomic.Int32
	started := make(chan struct{})
	var firstGroup sync.Once
	reader := inventoryBlobTestReader(func(request *http.Request, endpoint string) (*http.Response, error) {
		switch endpoint {
		case getLatestCommitEndpoint:
			commits.Add(1)
			return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
		case getBlobEndpoint:
			count := active.Add(1)
			defer active.Add(-1)
			for previous := peak.Load(); count > previous && !peak.CompareAndSwap(previous, count); previous = peak.Load() {
			}
			if count == inventoryBlobParallelism {
				firstGroup.Do(func() { close(started) })
			}
			select {
			case <-started:
			case <-request.Context().Done():
				return nil, request.Context().Err()
			}
			return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, blobs[request.URL.Query().Get("cid")]), nil
		default:
			return nil, errors.New("unexpected request")
		}
	})
	shared := &concurrentBlobSource{reader: reader}
	client := newTestClient(t, &scriptedDoer{}, shared)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	borrowed := make([][]byte, len(blobs))
	err := client.StreamInventoryMessageBlobs(ctx, syntheticBlobSource(client, fixture), cids, func(i int, cid string, data []byte) error {
		if cid != cids[i] || !bytes.Equal(data, blobs[cid]) || commits.Load() != 1 {
			return errors.New("unexpected verified blob")
		}
		borrowed[i] = data
		return nil
	})
	t.Logf("reader acquisitions=%d blob requests=%d signed heads=%d", shared.acquired.Load(), len(blobs), commits.Load())
	if shared.acquired.Load() != 1 {
		t.Errorf("reader acquisitions=%d; want 1", shared.acquired.Load())
	}
	if err != nil || peak.Load() != inventoryBlobParallelism || commits.Load() != 2 {
		t.Fatalf("stream: peak=%d commit checks=%d err=%v", peak.Load(), commits.Load(), err)
	}
	for _, data := range borrowed {
		if len(data) == 0 || !bytes.Equal(data, make([]byte, len(data))) {
			t.Fatal("missing or uncleared borrowed buffer")
		}
	}
}

func TestStreamInventoryMessageBlobsSharesWorkAfterSlowRead(t *testing.T) {
	fixture := newRepoFixture(t)
	blobs := make(map[string][]byte)
	var cids []string
	for i := range 12 {
		raw := []byte(fmt.Sprintf("synthetic %d", i))
		cid := testBlobCID(t, raw)
		blobs[cid] = raw
		cids = append(cids, cid)
	}
	sort.Strings(cids)
	var completed atomic.Int32
	othersDone := make(chan struct{})
	reader := inventoryBlobTestReader(func(request *http.Request, endpoint string) (*http.Response, error) {
		if endpoint == getLatestCommitEndpoint {
			return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
		}
		cid := request.URL.Query().Get("cid")
		if cid == cids[0] {
			// One slow request must not hold back its later assigned blobs.
			select {
			case <-othersDone:
			case <-request.Context().Done():
				return nil, request.Context().Err()
			}
		} else if completed.Add(1) == int32(len(cids)-1) {
			close(othersDone)
		}
		return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, blobs[cid]), nil
	})
	client := newTestClient(t, &scriptedDoer{}, reader)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	err := client.StreamInventoryMessageBlobs(ctx, syntheticBlobSource(client, fixture), cids, func(int, string, []byte) error { return nil })
	if err != nil || completed.Load() != int32(len(cids)-1) {
		t.Fatalf("slow request held back free readers: completed=%d err=%v", completed.Load(), err)
	}
}

// A long page must not keep every download to itself: the first screen can
// ask for one new message while the rest of the mailbox still loads.
func TestStreamInventoryMessageBlobsLetsShortReadIn(t *testing.T) {
	fixture := newRepoFixture(t)
	blobs := make(map[string][]byte)
	var cids []string
	for i := range 100 {
		raw := []byte(fmt.Sprintf("synthetic %d", i))
		cid := testBlobCID(t, raw)
		blobs[cid] = raw
		cids = append(cids, cid)
	}
	urgent := cids[99]
	page := slices.Sorted(slices.Values(cids[:99]))
	var done atomic.Int32
	reader := inventoryBlobTestReader(func(request *http.Request, endpoint string) (*http.Response, error) {
		if endpoint == getLatestCommitEndpoint {
			return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
		}
		cid := request.URL.Query().Get("cid")
		if cid != urgent {
			time.Sleep(20 * time.Millisecond)
			done.Add(1)
		}
		return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, blobs[cid]), nil
	})
	client := newTestClient(t, &scriptedDoer{}, reader)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	source := syntheticBlobSource(client, fixture)
	finished := make(chan error, 1)
	go func() {
		finished <- client.StreamInventoryMessageBlobs(t.Context(), source, page, func(int, string, []byte) error { return nil })
	}()
	for done.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	if err := client.StreamInventoryMessageBlobs(t.Context(), source, []string{urgent}, func(int, string, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if count := done.Load(); count > 60 {
		t.Fatalf("the short read waited for %d of %d downloads", count, len(page))
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func TestStreamInventoryMessageBlobsBracketsWholePage(t *testing.T) {
	for _, drift := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed=%v", drift), func(t *testing.T) {
			fixture := newRepoFixture(t)
			changed := fixture.commit
			hash := sha256.Sum256([]byte("changed synthetic state"))
			changed.Hash = hash[:]
			changed.MAC = computeCommitMAC(changed.IKM, commitContext(testSpaceURI, testDID, changed.Revision, changed.IKM), changed.Hash)
			changedJSON := encodeLatestJSON(t, changed)
			blobs := make(map[string][]byte)
			var cids []string
			for i := range 500 {
				raw := []byte(fmt.Sprintf("synthetic %d", i))
				cid := testBlobCID(t, raw)
				blobs[cid] = raw
				cids = append(cids, cid)
			}
			sort.Strings(cids)
			var commits, consumed atomic.Int32
			reader := inventoryBlobTestReader(func(request *http.Request, endpoint string) (*http.Response, error) {
				if endpoint == getLatestCommitEndpoint {
					if commits.Add(1) == 2 && drift {
						return jsonResponse(request, http.StatusOK, changedJSON), nil
					}
					return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
				}
				return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, blobs[request.URL.Query().Get("cid")]), nil
			})
			client := newTestClient(t, &scriptedDoer{}, reader)
			client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
			source := syntheticBlobSource(client, fixture)
			err := client.StreamInventoryMessageBlobs(t.Context(), source, cids, func(i int, cid string, data []byte) error {
				if cid != cids[i] || !bytes.Equal(data, blobs[cid]) || commits.Load() != 1 {
					return mailbox.ErrIntegrity
				}
				consumed.Add(1)
				return nil
			})
			if (drift && !errors.Is(err, ErrSourceChanged)) || (!drift && err != nil) || commits.Load() != 2 || consumed.Load() != 500 {
				t.Fatalf("whole page: consumed=%d heads=%d err=%v", consumed.Load(), commits.Load(), err)
			}
			oversized := append(slices.Clone(cids), testBlobCID(t, []byte("synthetic extra")))
			sort.Strings(oversized)
			if err := client.StreamInventoryMessageBlobs(t.Context(), source, oversized, func(int, string, []byte) error { return nil }); !errors.Is(err, mailbox.ErrInvalidRecord) {
				t.Fatalf("oversized page: %v", err)
			}
		})
	}
}

type inventoryBlobTestReader func(*http.Request, string) (*http.Response, error)

func (reader inventoryBlobTestReader) AcquireReader(context.Context, Target) (ScopedDoer, error) {
	return &scriptedDoer{handle: reader}, nil
}

func TestStreamInventoryMessageBlobsKeepsMembersIndependent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{}, inventoryBlobParallelism)
	first, source, cids := blockedInventoryClient(t, 0, release, started, nil)
	finished := make(chan error, 1)
	go func() {
		finished <- first.StreamInventoryMessageBlobs(ctx, source, cids, func(int, string, []byte) error { return nil })
	}()
	for range inventoryBlobParallelism {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("first member did not start its blob reads")
		}
	}

	ready := make(chan struct{})
	close(ready)
	second, otherSource, otherCIDs := blockedInventoryClient(t, 1, ready, nil, nil)
	otherCtx, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := second.StreamInventoryMessageBlobs(otherCtx, otherSource, otherCIDs, func(int, string, []byte) error { return nil }); err != nil {
		t.Fatalf("another member waited behind the first member's PDS: %v", err)
	}
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled first member: %v", err)
	}
}

func TestStreamInventoryMessageBlobsBoundsConcurrentPages(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	release := make(chan struct{})
	started := make(chan struct{}, 3*inventoryBlobParallelism)
	var active, peak atomic.Int32
	client, source, cids := blockedInventoryClient(t, 0, release, started, func(delta int32) {
		count := active.Add(delta)
		for previous := peak.Load(); count > previous && !peak.CompareAndSwap(previous, count); previous = peak.Load() {
		}
	})
	finished := make(chan error, 3)
	for range 3 {
		go func() {
			finished <- client.StreamInventoryMessageBlobs(ctx, source, cids, func(int, string, []byte) error { return nil })
		}()
	}
	for range inventoryBlobParallelism {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("member did not start its blob reads")
		}
	}
	select {
	case <-started:
		t.Error("concurrent pages exceeded one member's blob readers")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	for range 3 {
		if err := <-finished; err != nil {
			t.Errorf("stream: %v", err)
		}
	}
	if peak.Load() != inventoryBlobParallelism || active.Load() != 0 {
		t.Fatalf("member peak=%d remaining=%d", peak.Load(), active.Load())
	}
}

// Each client has a distinct configured member and a signed source. A blocked
// response exercises slots through cancellation without logging request bytes.
func blockedInventoryClient(t *testing.T, member int, release <-chan struct{}, started chan<- struct{}, observe func(int32)) (*Client, *SourceAuthenticatedRepository, []string) {
	t.Helper()
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	did := fmt.Sprintf("did:plc:aaaaaaaaaaaaaaaaaaaaaa%c%c", alphabet[member/32], alphabet[member%32])
	space := "at://" + did + "/space/email.atmos.mailbox/primary"
	fixture := newRepoFixtureForTarget(t, space, did, []string{"email.atmos.message/a", "email.atmos.message/b", "email.atmos.message/c"})
	blobs := make(map[string][]byte)
	var cids []string
	for i := range inventoryBlobParallelism {
		raw := fmt.Appendf(nil, "synthetic member %d blob %d", member, i)
		cid := testBlobCID(t, raw)
		blobs[cid] = raw
		cids = append(cids, cid)
	}
	sort.Strings(cids)
	reader := inventoryBlobTestReader(func(request *http.Request, endpoint string) (*http.Response, error) {
		switch endpoint {
		case getLatestCommitEndpoint:
			return jsonResponse(request, http.StatusOK, fixture.latestJSON), nil
		case getBlobEndpoint:
			if observe != nil {
				observe(1)
				defer observe(-1)
			}
			if started != nil {
				started <- struct{}{}
			}
			select {
			case <-release:
				return rawBytesResponse(request, http.StatusOK, mailbox.MessageMIMEType, blobs[request.URL.Query().Get("cid")]), nil
			case <-request.Context().Done():
				return nil, request.Context().Err()
			}
		default:
			return nil, errors.New("unexpected request")
		}
	})
	client, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: did, RepoDID: did, SpaceKey: "primary", Epoch: PinnedEpoch,
		ApplicationRecordValidator: acceptTestApplicationRecord, RepoSigningKeys: inventoryMemberKeyResolver{did: did, key: fixture.publicKey},
	}, &scriptedWriterSource{doer: &scriptedDoer{}}, reader)
	if err != nil {
		t.Fatal(err)
	}
	return client, syntheticBlobSource(client, fixture), cids
}

func TestStreamInventoryMessageBlobsBoundsAllMembersAndReleasesCanceledSlots(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	release := make(chan struct{})
	started := make(chan struct{}, 65)
	finished := make(chan error, 65)
	var active, peak atomic.Int32
	var last *Client
	var source *SourceAuthenticatedRepository
	var cids []string
	for member := range 65 {
		client, snapshot, blobs := blockedInventoryClient(t, member, release, started, func(delta int32) {
			count := active.Add(delta)
			for previous := peak.Load(); count > previous && !peak.CompareAndSwap(previous, count); previous = peak.Load() {
			}
		})
		last, source, cids = client, snapshot, blobs[:1]
		go func() {
			finished <- client.StreamInventoryMessageBlobs(ctx, snapshot, blobs[:1], func(int, string, []byte) error { return nil })
		}()
	}
	for range 64 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("independent members did not fill the blob download budget")
		}
	}
	select {
	case <-started:
		t.Error("exceeded 64 blob readers across all members")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	for range 65 {
		if err := <-finished; err == nil {
			t.Error("canceled stream succeeded")
		}
	}
	if peak.Load() != 64 || active.Load() != 0 {
		t.Fatalf("global peak=%d remaining=%d", peak.Load(), active.Load())
	}
	close(release)
	if err := last.StreamInventoryMessageBlobs(t.Context(), source, cids, func(int, string, []byte) error { return nil }); err != nil {
		t.Fatalf("slots did not recover after cancellation: %v", err)
	}
}

type inventoryMemberKeyResolver struct {
	did string
	key atcrypto.PublicKey
}

func (r inventoryMemberKeyResolver) ResolveRepoSource(_ context.Context, did syntax.DID, _ bool) (string, atcrypto.PublicKey, error) {
	if did.String() != r.did {
		return "", nil, repository.ErrTarget
	}
	return "https://spaces.example", r.key, nil
}

type concurrentBlobSource struct {
	reader   inventoryBlobTestReader
	acquired atomic.Int32
}

func (s *concurrentBlobSource) AcquireReader(context.Context, Target) (ScopedDoer, error) {
	s.acquired.Add(1)
	return concurrentBlobReader{&scriptedDoer{handle: s.reader}}, nil
}

type concurrentBlobReader struct{ *scriptedDoer }

func (r concurrentBlobReader) ConcurrentReader() spacecredential.Reader { return r }
