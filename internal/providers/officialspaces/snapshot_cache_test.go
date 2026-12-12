package officialspaces

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

func TestOctoberSnapshotCacheReusesOnlyMatchingCommit(t *testing.T) {
	first := newRepoFixture(t)
	second := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/b", "email.atmos.message/c"})
	reader := &snapshotTestReader{id: "did:example:cache-reuse", latest: first.latestJSON, car: first.car}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", first.publicKey)

	initial := readCachedSnapshot(t, client)
	reader.checkCounts(t, 2, 1)

	records := initial.Records()
	wantCBOR := bytes.Clone(records[0].Value)
	records[0].Value[0] ^= 0xff
	records[0].Collection = "changed"
	lex, err := initial.LexRecords()
	if err != nil {
		t.Fatal(err)
	}
	wantJSON := bytes.Clone(lex[0].Value)
	lex[0].Value[0] ^= 0xff
	*initial = SourceAuthenticatedRepository{}

	// A new client with the same fixed reader and target can use the cache.
	client = newSnapshotCacheTestClient(t, reader, "", "", "", first.publicKey)
	hit := readCachedSnapshot(t, client)
	lex, err = hit.LexRecords()
	if err != nil || !bytes.Equal(lex[0].Value, wantJSON) || !bytes.Equal(hit.Records()[0].Value, wantCBOR) {
		t.Fatalf("cached snapshot changed after caller mutation: %v", err)
	}
	reader.checkCounts(t, 3, 1)

	reader.latest, reader.car = second.latestJSON, second.car
	refetched := readCachedSnapshot(t, client)
	if refetched.SnapshotID() == hit.SnapshotID() || refetched.Records()[0].RKey != "b" {
		t.Fatal("changed commit returned the previous snapshot")
	}
	if hit.setHash != nil || refetched.setHash != nil {
		t.Fatal("October CAR enabled incremental reads")
	}
	reader.checkCounts(t, 5, 2)
}

func TestSnapshotCacheDropsFailedReads(t *testing.T) {
	fixture := newRepoFixture(t)
	for _, name := range []string{"tampered", "unverifiable", "missing-resolver", "wrong-origin", "changed", "unwritten", "reauthorization", "denied", "paired-verification"} {
		t.Run(name, func(t *testing.T) {
			reader := &snapshotTestReader{id: "did:example:cache-failure-" + name, latest: fixture.latestJSON, car: fixture.car}
			client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
			initial := readCachedSnapshot(t, client)
			want := ErrSnapshotVerification
			commits, cars := int64(3), int64(1)
			switch name {
			case "tampered":
				bad := cloneSignedCommit(fixture.commit)
				bad.Signature = tamperLastByte(bad.Signature)
				reader.latest = encodeLatestJSON(t, bad)
			case "unverifiable":
				client.repoKeys = snapshotTestResolver{origin: client.origin}
				commits = 2
			case "missing-resolver":
				client.repoKeys = nil
				commits = 2
			case "wrong-origin":
				client.repoKeys = snapshotTestResolver{origin: "https://wrong.example", key: fixture.publicKey}
				want, commits = repository.ErrTarget, 2
			case "changed":
				changed := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/d", "email.atmos.message/e"})
				reader.latest = changed.latestJSON
				want, cars = ErrSourceChanged, 2
			case "unwritten":
				reader.status = http.StatusNotFound
				want = ErrUnwrittenRepository
			case "reauthorization":
				reader.acquireErr = ErrReauthorizationRequired
				want, commits = ErrReauthorizationRequired, 2
			case "denied":
				reader.status = http.StatusForbidden
				want = repository.ErrUnauthorized
			case "paired-verification":
				reader.commitErr = spacesdk.ErrVerification
				want = ErrReadResponseVerification
			}
			if snapshot, err := client.ReadSourceAuthenticatedRepository(t.Context()); snapshot != nil || !errors.Is(err, want) {
				t.Fatalf("snapshot=%v error=%v, want %v", snapshot, err, want)
			}
			reader.checkCounts(t, commits, cars)

			reader.latest, reader.status, reader.acquireErr, reader.commitErr = fixture.latestJSON, 0, nil, nil
			client.repoKeys = snapshotTestResolver{origin: client.origin, key: fixture.publicKey}
			if recovered := readCachedSnapshot(t, client); recovered.SnapshotID() != initial.SnapshotID() {
				t.Fatal("recovery returned a different snapshot")
			}
			reader.checkCounts(t, commits+2, cars+1)
		})
	}
}

func TestSnapshotCacheIsolatesTargetAndReader(t *testing.T) {
	fixture := newRepoFixture(t)
	read := func(id, origin, repo, space string) {
		t.Helper()
		reader := &snapshotTestReader{id: id}
		client := newSnapshotCacheTestClient(t, reader, origin, repo, space, fixture.publicKey)
		reader.useVerifiedBodies(t, client.target, fixture.commit.Hash, 1, 32)
		if got := readCachedSnapshot(t, client).Target(); got != client.target {
			t.Fatalf("got target %v, want %v", got, client.target)
		}
		reader.checkCounts(t, 2, 1)
	}
	read("did:example:cache-isolation", "", "", "")
	read("did:example:cache-other-reader", "", "", "")
	read("did:example:cache-isolation", "https://second.example", "", "")
	read("did:example:cache-isolation", "", "did:plc:cccccccccccccccccccccccc", "")
	read("did:example:cache-isolation", "", "", "another")
}

func TestSnapshotCacheCoalescesConcurrentMisses(t *testing.T) {
	const readers = 4
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:cache-concurrent"}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	reader.useVerifiedBodies(t, client.target, fixture.commit.Hash, 1, 32)
	commits := make(chan struct{}, readers+1)
	release := make(chan struct{})
	reader.beforeCommit = func() {
		select {
		case commits <- struct{}{}:
		default:
		}
	}
	reader.beforeCAR = func() { <-release }
	results := make(chan error, readers)
	for range readers {
		go func() {
			snapshot, err := client.ReadSourceAuthenticatedRepository(t.Context())
			if err == nil {
				err = snapshot.ValidateSeal()
			}
			results <- err
		}()
	}
	for range readers {
		select {
		case <-commits:
		case err := <-results:
			close(release)
			t.Fatalf("read completed before all callers checked a commit: %v", err)
		}
	}
	close(release)
	for range readers {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	reader.checkCounts(t, readers+1, 1)
}

// Both read modes can finish for one target and reader. Each keeps its own
// entry, and eviction must never leave a stale list element that later deletes
// a live entry.
func TestSnapshotCacheSeparatesFlightModes(t *testing.T) {
	cache := newSnapshotCache()
	cache.maxEntries, cache.maxBytes = 4, 1<<20
	key := snapshotCacheKey{readerDID: "did:example:cache-dual-flight"}
	commit := signedRepoCommit{Version: commitVersion, Revision: "3jzfcijpj2z2b", Hash: bytes.Repeat([]byte{0x11}, 32)}
	snapshot := func(value byte) *SourceAuthenticatedRepository {
		return &SourceAuthenticatedRepository{
			revision: commit.Revision,
			repoHash: bytes.Clone(commit.Hash),
			records: []SourceRecord{{
				Collection: "email.atmos.message",
				RKey:       string(rune('a' + value)),
				CID:        fmt.Sprintf("cid-%d", value),
				Value:      bytes.Repeat([]byte{value}, 32),
			}},
		}
	}
	started, release := make(chan struct{}, 2), make(chan struct{})
	results := make(chan error, 2)
	for _, trailingHeadCheck := range []bool{false, true} {
		value := byte(1)
		if trailingHeadCheck {
			value = 2
		}
		go func() {
			_, err := cache.getOrFetch(t.Context(), snapshotCacheKey{target: key.target, readerDID: key.readerDID, trailingHeadCheck: trailingHeadCheck}, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
				started <- struct{}{}
				<-release
				return snapshot(value), nil
			})
			results <- err
		}()
	}
	<-started
	<-started
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if cache.recent.Len() != 2 || len(cache.entries) != 2 {
		t.Fatalf("recent entries=%d map entries=%d; want one entry per read mode", cache.recent.Len(), len(cache.entries))
	}
	for _, trailingHeadCheck := range []bool{false, true} {
		variant := key
		variant.trailingHeadCheck = trailingHeadCheck
		if cache.entries[variant] == nil {
			t.Fatalf("read mode %t has no cached entry", trailingHeadCheck)
		}
	}
	checkSnapshotCacheConsistent(t, cache)

	// Fill past the count bound. Eviction must stay consistent, so a stale
	// element cannot delete a live entry's map lookup.
	for i := range cache.maxEntries + 2 {
		other := snapshotCacheKey{readerDID: fmt.Sprintf("did:example:cache-dual-flight-%d", i)}
		if _, err := cache.getOrFetch(t.Context(), other, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
			return snapshot(3), nil
		}); err != nil {
			t.Fatal(err)
		}
		checkSnapshotCacheConsistent(t, cache)
	}
}

// A mailbox read that captured head A must not reuse a groupware export that
// was cached at A after the repository advanced to B. The mailbox read needs
// its own export, whose commit check detects the advance.
func TestMailboxReadDoesNotReuseGroupwareExport(t *testing.T) {
	initial := newRepoFixture(t)
	changed := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/changed", "email.atmos.message/other"})
	const readerDID = "did:example:cache-mailbox-resume"
	mailboxReader := &snapshotTestReader{id: readerDID, latest: initial.latestJSON, car: initial.car}
	groupwareReader := &snapshotTestReader{id: readerDID, latest: initial.latestJSON, car: initial.car}
	mailbox := newSnapshotCacheTestClient(t, mailboxReader, "", "", "", initial.publicKey)
	groupware := newSnapshotCacheTestClient(t, groupwareReader, "", "", "", initial.publicKey)

	started, release := make(chan struct{}), make(chan struct{})
	mailboxReader.beforeCommit = func() {
		close(started)
		<-release
	}
	// The repository advances after the mailbox read captured A. The groupware
	// export still caches A, and the mailbox export must now see B.
	mailboxReader.beforeCAR = func() {
		mailboxReader.latest, mailboxReader.car = changed.latestJSON, changed.car
	}
	result := make(chan error, 1)
	go func() {
		_, err := mailbox.ReadSourceAuthenticatedRepository(t.Context())
		result <- err
	}()
	<-started
	if _, err := groupware.ReadGroupwareSourceRepository(t.Context()); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("mailbox read error=%v; want ErrSourceChanged when the cached groupware export predates the head", err)
	}
	mailboxReader.checkCounts(t, 1, 1)
}

// checkSnapshotCacheConsistent asserts that every recent element is the live
// map entry for its key and that the byte count is exactly their sum.
func checkSnapshotCacheConsistent(t *testing.T, cache *snapshotCache) {
	t.Helper()
	cache.mu.Lock()
	defer cache.mu.Unlock()
	want := 0
	for element := cache.recent.Front(); element != nil; element = element.Next() {
		value := element.Value.(cachedSnapshot)
		if cache.entries[value.key] != element {
			t.Fatalf("entry %q is orphaned or shadowed", value.key.readerDID)
		}
		want += value.bytes
	}
	if len(cache.entries) != cache.recent.Len() || cache.bytes != want {
		t.Fatalf("map entries=%d recent=%d bytes=%d; want %d entries and %d bytes", len(cache.entries), cache.recent.Len(), cache.bytes, cache.recent.Len(), want)
	}
}

func TestSnapshotCacheCannotPublishInvalidatedFetch(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:cache-invalidated"}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	reader.useVerifiedBodies(t, client.target, fixture.commit.Hash, 1, 32)
	started, release := make(chan struct{}), make(chan struct{})
	reader.beforeCAR = func() {
		close(started)
		<-release
	}
	pending := make(chan error, 1)
	go func() {
		_, err := client.ReadSourceAuthenticatedRepository(t.Context())
		pending <- err
	}()
	select {
	case <-started:
	case err := <-pending:
		t.Fatalf("read completed before starting the CAR fetch: %v", err)
	}

	denied := &snapshotTestReader{id: reader.id, acquireErr: ErrReauthorizationRequired}
	other := newSnapshotCacheTestClient(t, denied, "", "", "", fixture.publicKey)
	_, err := other.ReadSourceAuthenticatedRepository(t.Context())
	close(release)
	if !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatalf("competing read error=%v", err)
	}
	if err := <-pending; !errors.Is(err, ErrSnapshotVerification) {
		t.Fatalf("invalidated fetch error=%v", err)
	}
	reader.beforeCAR = nil
	readCachedSnapshot(t, client)
	reader.checkCounts(t, 4, 2)
}

func TestSnapshotCacheRequiresFixedReader(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{}
	client := newSnapshotCacheTestClient(t, struct{ CredentialSource }{reader}, "", "", "", fixture.publicKey)
	reader.useVerifiedBodies(t, client.target, fixture.commit.Hash, 1, 32)
	readCachedSnapshot(t, client)
	readCachedSnapshot(t, client)
	reader.checkCounts(t, 4, 2)
}

func TestSnapshotCacheKeepsManyReadersWarm(t *testing.T) {
	// 64 mailboxes with 200 small records each need more than 32 cached snapshots.
	const readers = 64
	fixture := newRepoFixture(t)
	clients := make([]*Client, readers)
	sources := make([]*snapshotTestReader, readers)
	for i := range clients {
		sources[i] = &snapshotTestReader{id: fmt.Sprintf("did:example:cache-warm-%d", i)}
		clients[i] = newSnapshotCacheTestClient(t, sources[i], "", "", "", fixture.publicKey)
		sources[i].useVerifiedBodies(t, clients[i].target, fixture.commit.Hash, 200, 1<<10)
	}
	for range 2 {
		for _, client := range clients {
			readCachedSnapshot(t, client)
		}
	}
	for _, source := range sources {
		source.checkCounts(t, 3, 1)
	}
}

func TestSnapshotCacheEvictsLeastRecentlyUsedAtBounds(t *testing.T) {
	fixture := newRepoFixture(t)
	for _, test := range []struct {
		name         string
		initial      int
		recordCount  int
		recordLength int
	}{
		{name: "count", initial: maxCachedSnapshots, recordCount: 1, recordLength: 32},
		// Two snapshots of just under half the byte bound fit; a third does not.
		{name: "bytes", initial: 2, recordCount: maxCachedRecordBytes/(2<<20) - 1, recordLength: 1 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			var clients []*Client
			var sources []*snapshotTestReader
			for i := range test.initial + 1 {
				source := &snapshotTestReader{id: fmt.Sprintf("did:example:cache-%s-%d", test.name, i)}
				client := newSnapshotCacheTestClient(t, source, "", "", "", fixture.publicKey)
				source.useVerifiedBodies(t, client.target, fixture.commit.Hash, test.recordCount, test.recordLength)
				clients = append(clients, client)
				sources = append(sources, source)
			}
			for _, client := range clients[:test.initial] {
				readCachedSnapshot(t, client)
			}
			readCachedSnapshot(t, clients[0]) // Keep the oldest inserted entry in use.
			readCachedSnapshot(t, clients[test.initial])
			readCachedSnapshot(t, clients[0])
			readCachedSnapshot(t, clients[1])
			sources[0].checkCounts(t, 4, 1)
			sources[1].checkCounts(t, 4, 2)
		})
	}
}

func TestLegacyCommitMemoUsesExactVerifiedInputAndCurrentKey(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:cache-memo"}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	// Use a new valid signature so no earlier test can have memoized this input.
	private, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x41}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	commit := cloneSignedCommit(fixture.commit)
	commit.Signature, err = private.HashAndSign(commitContext(client.target.SpaceURI, client.target.RepoDID, commit.Revision, commit.IKM))
	if err != nil {
		t.Fatal(err)
	}
	resolver := snapshotTestResolver{client.origin, key}
	if err := verifyCommitConsistency(t.Context(), commit, client.target, resolver); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMAIL_SPACES_NODE", filepath.Join(t.TempDir(), "missing-node"))
	if err := verifyCommitConsistency(t.Context(), commit, client.target, resolver); err != nil {
		t.Fatalf("exact verified input should not start Node: %v", err)
	}
	for _, field := range []string{"hash", "ikm", "signature", "mac", "revision", "repo", "space", "key", "origin"} {
		t.Run(field, func(t *testing.T) {
			changed, target, source := cloneSignedCommit(commit), client.target, resolver
			switch field {
			case "hash":
				changed.Hash = tamperLastByte(changed.Hash)
			case "ikm":
				changed.IKM = tamperLastByte(changed.IKM)
			case "signature":
				changed.Signature = tamperLastByte(changed.Signature)
			case "mac":
				changed.MAC = tamperLastByte(changed.MAC)
			case "revision":
				changed.Revision = "3jzfcijpj2z2b"
			case "repo":
				target.RepoDID = "did:plc:cccccccccccccccccccccccc"
			case "space":
				target.SpaceURI += "-other"
			case "key":
				source.key = fixture.publicKey
			case "origin":
				source.origin = "https://different.example"
			}
			if err := verifyCommitConsistency(t.Context(), changed, target, source); !errors.Is(err, ErrSnapshotVerification) {
				t.Fatalf("changed input reused the memo: %v", err)
			}
		})
	}
}

type snapshotTestReader struct {
	id            string
	latest        string
	car           []byte
	status        int
	acquireErr    error
	commitErr     error
	commitBody    *spacesdk.Commit
	repoBody      *spacesdk.Repository
	beforeCommit  func()
	beforeCAR     func()
	commits, cars atomic.Int64
}

func (r *snapshotTestReader) SnapshotReaderDID() string { return r.id }

func (r *snapshotTestReader) AcquireReader(context.Context, Target) (ScopedDoer, error) {
	if r.acquireErr != nil {
		return nil, r.acquireErr
	}
	return &scriptedDoer{handle: r.request}, nil
}

func (r *snapshotTestReader) request(request *http.Request, endpoint string) (*http.Response, error) {
	switch endpoint {
	case getLatestCommitEndpoint:
		r.commits.Add(1)
		if r.beforeCommit != nil {
			r.beforeCommit()
		}
		if r.commitErr != nil {
			return nil, r.commitErr
		}
		if r.status != 0 {
			return jsonResponse(request, r.status, `{"error":"RepoNotFound"}`), nil
		}
		response := jsonResponse(request, http.StatusOK, r.latest)
		if r.commitBody != nil {
			response.Body = spacesdk.NewCommitBody(response.Body, *r.commitBody)
		}
		return response, nil
	case getRepoEndpoint:
		r.cars.Add(1)
		if r.beforeCAR != nil {
			r.beforeCAR()
		}
		response := rawBytesResponse(request, http.StatusOK, "application/vnd.ipld.car", r.car)
		if r.repoBody != nil {
			response.Body = spacesdk.NewRepositoryBody(*r.repoBody)
		}
		return response, nil
	default:
		return nil, fmt.Errorf("unexpected snapshot endpoint %s", endpoint)
	}
}

func (r *snapshotTestReader) useVerifiedBodies(t *testing.T, target Target, hash []byte, count, length int) {
	t.Helper()
	commit := spacesdk.Commit{Version: commitVersion, Repo: target.RepoDID, Space: target.SpaceURI, Revision: testRepoRevision, Data: hash}
	value := bytes.Repeat([]byte{0}, length)
	recordCID := dagCBORCID(t, value).String()
	records := make([]spacesdk.Record, count)
	for i := range records {
		records[i] = spacesdk.Record{Collection: "email.atmos.message", RKey: fmt.Sprint(i), CID: recordCID, Value: value}
	}
	r.commitBody = &commit
	r.repoBody = &spacesdk.Repository{Commit: commit, CommitCID: recordCID, IndexCID: recordCID, Records: records}
}

func (r *snapshotTestReader) checkCounts(t *testing.T, commits, cars int64) {
	t.Helper()
	t.Logf("commit requests=%d CAR requests=%d", r.commits.Load(), r.cars.Load())
	if r.commits.Load() != commits || r.cars.Load() != cars {
		t.Fatalf("want commit requests=%d CAR requests=%d", commits, cars)
	}
}

type snapshotTestResolver struct {
	origin string
	key    atcrypto.PublicKey
}

func (r snapshotTestResolver) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	if r.key == nil {
		return "", nil, errors.New("test signing key unavailable")
	}
	return r.origin, r.key, nil
}

func newSnapshotCacheTestClient(t *testing.T, reader CredentialSource, origin, repo, space string, key atcrypto.PublicKey) *Client {
	t.Helper()
	if origin == "" {
		origin = "https://spaces.example"
	}
	if repo == "" {
		repo = testDID
	}
	if space == "" {
		space = "primary"
	}
	client, err := New(Config{
		Origin: origin, SpaceAuthorityDID: testSpaceDID, RepoDID: repo, SpaceKey: space, Epoch: PinnedEpoch,
		RepoSigningKeys: snapshotTestResolver{origin, key}, ApplicationRecordValidator: acceptTestApplicationRecord,
	}, &scriptedWriterSource{}, reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID})
	})
	return client
}

func readCachedSnapshot(t *testing.T, client *Client) *SourceAuthenticatedRepository {
	t.Helper()
	snapshot, err := client.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestStaleReadDoesNotInvalidateNewCommit(t *testing.T) {
	for _, completed := range []bool{false, true} {
		t.Run(fmt.Sprint(completed), func(t *testing.T) {
			initial := newRepoFixture(t)
			changed := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/changed", "email.atmos.message/other"})
			oldReader := &snapshotTestReader{id: "did:example:stale-read", latest: initial.latestJSON, car: initial.car}
			oldClient := newSnapshotCacheTestClient(t, oldReader, "", "", "", initial.publicKey)
			old := readCachedSnapshot(t, oldClient)
			newReader := &snapshotTestReader{id: oldReader.id, latest: changed.latestJSON, car: changed.car}
			newClient := newSnapshotCacheTestClient(t, newReader, "", "", "", changed.publicKey)
			started, release := make(chan struct{}), make(chan struct{})
			newReader.beforeCAR = func() { close(started); <-release }
			pending := make(chan error, 1)
			err := oldClient.withSourceAuthenticatedRepository(t.Context(), func(source *SourceAuthenticatedRepository, _ ScopedDoer) error {
				if source.SnapshotID() != old.SnapshotID() {
					t.Error("old read lost its snapshot")
				}
				go func() { _, err := newClient.ReadSourceAuthenticatedRepository(t.Context()); pending <- err }()
				<-started
				if completed {
					close(release)
					if err := <-pending; err != nil {
						t.Error(err)
					}
				}
				oldReader.latest = changed.latestJSON
				after, err := oldClient.readVerifiedSourceCommit(t.Context(), &scriptedDoer{handle: oldReader.request})
				if err != nil {
					return err
				}
				if source.matchesCommit(after) {
					t.Error("trailing head did not advance")
				}
				return ErrSourceChanged
			})
			if !errors.Is(err, ErrSourceChanged) {
				t.Fatal(err)
			}
			if !completed {
				close(release)
				if err := <-pending; err != nil {
					t.Fatalf("new commit fetch failed: %v", err)
				}
			}
			newReader.beforeCAR = nil
			next := readCachedSnapshot(t, newClient)
			if next.SnapshotID() == old.SnapshotID() || newReader.cars.Load() != 1 {
				t.Fatal("new commit was not cached")
			}
		})
	}
}
