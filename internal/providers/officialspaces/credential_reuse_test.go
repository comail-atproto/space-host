package officialspaces

import (
	"context"
	"errors"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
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
