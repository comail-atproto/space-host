package officialspaces

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
)

type invalidatableSnapshotSource struct {
	reader        *snapshotTestReader
	invalidations int
}

func (s *invalidatableSnapshotSource) AcquireReader(context.Context, Target) (ScopedDoer, error) {
	return invalidatableSnapshotLease{&scriptedDoer{handle: s.reader.request}, s}, nil
}

type invalidatableSnapshotLease struct {
	*scriptedDoer
	source *invalidatableSnapshotSource
}

func (r invalidatableSnapshotLease) Invalidate() { r.source.invalidations++ }

func TestSnapshotCallbackVerificationFailureDropsCredential(t *testing.T) {
	fixture := newRepoFixture(t)
	source := &invalidatableSnapshotSource{reader: &snapshotTestReader{latest: fixture.latestJSON, car: fixture.car}}
	client := newSnapshotCacheTestClient(t, source, "", "", "", fixture.publicKey)
	err := client.withSourceAuthenticatedRepository(t.Context(), func(*SourceAuthenticatedRepository, ScopedDoer) error { return mailbox.ErrIntegrity })
	if !errors.Is(err, mailbox.ErrIntegrity) || source.invalidations != 1 {
		t.Fatalf("verification failure: err=%v invalidations=%d", err, source.invalidations)
	}
}

func TestSourceChangeKeepsCredential(t *testing.T) {
	fixture := newRepoFixture(t)
	source := &invalidatableSnapshotSource{reader: &snapshotTestReader{latest: fixture.latestJSON, car: fixture.car}}
	client := newSnapshotCacheTestClient(t, source, "", "", "", fixture.publicKey)
	for _, cause := range []error{ErrSourceChanged, fmt.Errorf("read: %w", ErrSourceChanged)} {
		err := client.withSourceAuthenticatedRepository(t.Context(), func(*SourceAuthenticatedRepository, ScopedDoer) error { return cause })
		if !errors.Is(err, ErrSourceChanged) || source.invalidations != 0 {
			t.Fatalf("source update invalidated credential: err=%v invalidations=%d", err, source.invalidations)
		}
	}
	for _, cause := range []error{repository.ErrUnauthorized, repository.ErrRevoked} {
		before := source.invalidations
		err := client.withSourceAuthenticatedRepository(t.Context(), func(*SourceAuthenticatedRepository, ScopedDoer) error { return cause })
		if !errors.Is(err, cause) || source.invalidations != before+1 {
			t.Fatalf("authorization failure retained credential: %v", err)
		}
	}
}

func TestVerifiedRepositoryUpdateKeepsCredential(t *testing.T) {
	fixture := newRepoFixture(t)
	changed := fixture.commit
	hash := sha256.Sum256([]byte("concurrent repository update"))
	changed.Hash = hash[:]
	changed.MAC = computeCommitMAC(changed.IKM, commitContext(testSpaceURI, testDID, changed.Revision, changed.IKM), changed.Hash)
	reader := &snapshotTestReader{latest: fixture.latestJSON, car: fixture.car}
	reader.beforeCommit = func() {
		if reader.commits.Load() == 2 {
			reader.latest = encodeLatestJSON(t, changed)
		}
	}
	source := &invalidatableSnapshotSource{reader: reader}
	client := newSnapshotCacheTestClient(t, source, "", "", "", fixture.publicKey)
	if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("concurrent update: %v", err)
	}
	if source.invalidations != 0 {
		t.Fatal("concurrent update invalidated valid credential")
	}
	reader.latest, reader.beforeCommit = fixture.latestJSON, nil
	if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
		t.Fatal(err)
	}
}
