package officialspaces

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Calendar, Contacts and Personal Calendar/Sources reads keep one head check
// and one export that must match it.
func TestGroupwareReadChecksHeadOnce(t *testing.T) {
	fixture := newRepoFixture(t)
	source := &groupwareSource{latest: fixture.latestJSON, car: fixture.car}
	client := newTestClient(t, &scriptedDoer{}, source)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	client.snapshotReaderDID = "did:example:groupware-read"
	key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID}
	sourceSnapshots.invalidate(key)
	t.Cleanup(func() { sourceSnapshots.invalidate(key) })

	if _, _, err := client.ReadGroupwareSourceRecords(t.Context()); err != nil {
		t.Fatal(err)
	}
	if commits, repos := source.counts(); commits != 1 || repos != 1 {
		t.Fatalf("cold groupware read: commit checks=%d exports=%d; want 1, 1", commits, repos)
	}
	if _, _, err := client.ReadGroupwareSourceRecords(t.Context()); err != nil {
		t.Fatal(err)
	}
	if commits, repos := source.counts(); commits != 2 || repos != 1 {
		t.Fatalf("warm groupware read: commit checks=%d exports=%d; want 2, 1 (a cached read adds only the head check)", commits, repos)
	}
}

// Mailbox reads keep the trailing head check, so a cold read checks twice and
// a warm read checks once.
func TestMailboxReadKeepsTrailingHeadCheck(t *testing.T) {
	fixture := newRepoFixture(t)
	source := &groupwareSource{latest: fixture.latestJSON, car: fixture.car}
	client := newTestClient(t, &scriptedDoer{}, source)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	client.snapshotReaderDID = "did:example:mailbox-read"
	key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID}
	sourceSnapshots.invalidate(key)
	t.Cleanup(func() { sourceSnapshots.invalidate(key) })

	if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
		t.Fatal(err)
	}
	if commits, repos := source.counts(); commits != 2 || repos != 1 {
		t.Fatalf("cold mailbox read: commit checks=%d exports=%d; want 2, 1", commits, repos)
	}
	if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
		t.Fatal(err)
	}
	if commits, repos := source.counts(); commits != 3 || repos != 1 {
		t.Fatalf("warm mailbox read: commit checks=%d exports=%d; want 3, 1 (a cached read adds only the head check)", commits, repos)
	}
}

// A mailbox read that needs the trailing head check must not inherit a cold
// groupware export that started without it. The groupware export is held after
// it captured the old head; the mailbox head check returns that same old head;
// the repository then advances. Without flight isolation the mailbox read joins
// the groupware export and returns the stale snapshot. With it, the mailbox
// read exports the advanced head, sees the mismatch, and reports ErrSourceChanged.
func TestTrailingHeadCheckDoesNotInheritGroupwareExport(t *testing.T) {
	fixture := newRepoFixture(t)
	changed := newRepoFixtureForTarget(t, testSpaceURI, testDID, []string{"email.atmos.message/changed", "email.atmos.message/other"})
	if bytes.Equal(fixture.commit.Hash, changed.commit.Hash) {
		t.Fatal("fixtures must have distinct heads")
	}
	repoRelease := make(chan struct{})
	source := &groupwareSource{
		latest: fixture.latestJSON, car: fixture.car,
		repoEntered: make(chan struct{}), repoRelease: repoRelease,
	}
	client := newTestClient(t, &scriptedDoer{}, source)
	client.repoKeys = staticRepoKeyResolver{key: fixture.publicKey}
	client.snapshotReaderDID = "did:example:groupware-race"
	key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID}
	sourceSnapshots.invalidate(key)

	commitRelease := make(chan struct{})
	var releaseRepo, releaseCommit sync.Once
	t.Cleanup(func() {
		releaseCommit.Do(func() { close(commitRelease) })
		releaseRepo.Do(func() { close(repoRelease) })
		sourceSnapshots.invalidate(key)
	})

	groupware := make(chan error, 1)
	go func() {
		_, err := client.ReadGroupwareSourceRepository(t.Context())
		groupware <- err
	}()
	select {
	case <-source.repoEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("the groupware export never started")
	}

	source.holdCommits(commitRelease)
	mailbox := make(chan error, 1)
	go func() {
		_, err := client.ReadSourceAuthenticatedRepository(t.Context())
		mailbox <- err
	}()
	// The mailbox head request captured the old head before it blocked.
	waitForGroupwareCount(t, source, func(commits, repos int) bool { return commits == 2 })

	source.setRepository(changed.latestJSON, changed.car)
	releaseCommit.Do(func() { close(commitRelease) })

	// The mailbox read must start its own export instead of joining the
	// groupware flight that captured the old head.
	waitForGroupwareCount(t, source, func(commits, repos int) bool { return repos == 2 })
	releaseRepo.Do(func() { close(repoRelease) })

	if err := <-groupware; err != nil {
		t.Fatalf("groupware read: %v", err)
	}
	if err := <-mailbox; !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("mailbox read error=%v; want ErrSourceChanged after the head advanced", err)
	}
}

func waitForGroupwareCount(t *testing.T, source *groupwareSource, ready func(commits, repos int) bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		commits, repos := source.counts()
		if ready(commits, repos) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("request counts=%d/%d; condition not reached", commits, repos)
		}
		time.Sleep(time.Millisecond)
	}
}

// groupwareSource is a scripted PDS that counts head and export requests. It
// can hold head responses and the first export response.
type groupwareSource struct {
	mu      sync.Mutex
	latest  string
	car     []byte
	commits int
	repos   int

	commitGate  chan struct{}
	repoEntered chan struct{}
	repoRelease chan struct{}
	repoOnce    sync.Once
}

func (source *groupwareSource) AcquireReader(context.Context, Target) (ScopedDoer, error) {
	return &groupwareDoer{source: source}, nil
}

func (source *groupwareSource) holdCommits(gate chan struct{}) {
	source.mu.Lock()
	defer source.mu.Unlock()
	source.commitGate = gate
}

func (source *groupwareSource) setRepository(latest string, car []byte) {
	source.mu.Lock()
	defer source.mu.Unlock()
	source.latest, source.car = latest, car
}

func (source *groupwareSource) counts() (commits, repos int) {
	source.mu.Lock()
	defer source.mu.Unlock()
	return source.commits, source.repos
}

type groupwareDoer struct{ source *groupwareSource }

func (doer *groupwareDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	source := doer.source
	source.mu.Lock()
	switch endpoint {
	case getLatestCommitEndpoint:
		source.commits++
	case getRepoEndpoint:
		source.repos++
	}
	latest, car := source.latest, source.car
	commitGate := source.commitGate
	repoEntered, repoRelease := source.repoEntered, source.repoRelease
	source.mu.Unlock()
	switch endpoint {
	case getLatestCommitEndpoint:
		if commitGate != nil {
			<-commitGate
		}
		return jsonResponse(request, http.StatusOK, latest), nil
	case getRepoEndpoint:
		response := rawBytesResponse(request, http.StatusOK, "application/vnd.ipld.car", car)
		if repoEntered != nil {
			source.repoOnce.Do(func() {
				close(repoEntered)
				<-repoRelease
			})
		}
		return response, nil
	default:
		return nil, errors.New("unexpected endpoint")
	}
}

func (*groupwareDoer) Close() {}
