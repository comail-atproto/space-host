package officialspaces

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

type testSnapshotReduction struct {
	bytes   int
	corrupt atomic.Bool
}

func (r *testSnapshotReduction) RetainedBytes() int { return r.bytes }
func (r *testSnapshotReduction) ValidateSeal() error {
	if r.corrupt.Load() {
		return ErrSnapshotVerification
	}
	return nil
}

func TestSnapshotReductionSharesBudgetAndLifetime(t *testing.T) {
	for _, mode := range []string{"reuse", "evict", "invalidate", "oversized", "tampered", "snapshot-tampered", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newRepoFixture(t)
			reader := &snapshotTestReader{id: "did:example:reduced-" + mode, latest: fixture.latestJSON, car: fixture.car}
			client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
			previous := sourceSnapshots
			sourceSnapshots = newSnapshotCache()
			t.Cleanup(func() { sourceSnapshots = previous })
			source := readCachedSnapshot(t, client)
			base := sourceSnapshots.bytes
			builds := 0
			var state *testSnapshotReduction
			build := func() (SnapshotReducedState, error) {
				builds++
				state = &testSnapshotReduction{bytes: 4096}
				return state, nil
			}
			if mode == "oversized" {
				sourceSnapshots.maxBytes = base + 4095
			}
			first, err := source.Reduce(t.Context(), build)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "oversized" {
				if sourceSnapshots.bytes != base || len(sourceSnapshots.entries) != 1 {
					t.Fatal("oversized reduction evicted usable snapshot")
				}
			} else if sourceSnapshots.bytes != base+4096 {
				t.Fatal("reduction not charged to snapshot budget")
			}
			switch mode {
			case "evict":
				sourceSnapshots.mu.Lock()
				sourceSnapshots.remove(sourceSnapshots.recent.Back())
				sourceSnapshots.mu.Unlock()
			case "invalidate":
				sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: reader.id})
			case "tampered":
				state.corrupt.Store(true)
			case "snapshot-tampered":
				source.repoHash[0] ^= 1
				if _, err := source.Reduce(t.Context(), build); !errors.Is(err, ErrSnapshotVerification) || sourceSnapshots.bytes != 0 {
					t.Fatal("suspect snapshot stayed cached")
				}
				return
			case "canceled":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if _, err := source.Reduce(ctx, build); !errors.Is(err, context.Canceled) {
					t.Fatal("canceled reuse succeeded")
				}
				return
			}
			next := readCachedSnapshot(t, client)
			if mode == "oversized" && reader.cars.Load() != 1 {
				t.Fatal("oversized reduction forced another export")
			}
			second, err := next.Reduce(t.Context(), build)
			if mode == "tampered" {
				if !errors.Is(err, ErrSnapshotVerification) || sourceSnapshots.bytes != 0 {
					t.Fatal("bad seal kept cached state")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "reuse" {
				if builds != 1 || first != second {
					t.Fatal("unchanged snapshot reduced twice")
				}
			} else if builds != 2 || first == second {
				t.Fatal("removed snapshot reused reduction")
			}
		})
	}
}

func TestSnapshotReductionInvalidatedDuringBuild(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:reduction-flight", latest: fixture.latestJSON, car: fixture.car}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	previous := sourceSnapshots
	sourceSnapshots = newSnapshotCache()
	t.Cleanup(func() { sourceSnapshots = previous })
	source := readCachedSnapshot(t, client)
	started, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := source.Reduce(t.Context(), func() (SnapshotReducedState, error) {
			close(started)
			<-release
			return &testSnapshotReduction{bytes: 4096}, nil
		})
		result <- err
	}()
	<-started
	sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: reader.id})
	next := readCachedSnapshot(t, client)
	newState, err := next.Reduce(t.Context(), func() (SnapshotReducedState, error) { return &testSnapshotReduction{bytes: 8192}, nil })
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	got, err := next.Reduce(t.Context(), func() (SnapshotReducedState, error) {
		t.Error("new reduction lost")
		return nil, ErrSnapshotVerification
	})
	if err != nil || got != newState || sourceSnapshots.bytes != next.RetainedBytes()+8192 {
		t.Fatal("old reduction restored invalidated entry")
	}
}

func TestSnapshotReductionSharesConcurrentWork(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:reduction-concurrent", latest: fixture.latestJSON, car: fixture.car}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	previous := sourceSnapshots
	sourceSnapshots = newSnapshotCache()
	t.Cleanup(func() { sourceSnapshots = previous })
	source := readCachedSnapshot(t, client)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	state := &testSnapshotReduction{bytes: 4096}
	build := func() (SnapshotReducedState, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return state, nil
	}
	type result struct {
		state SnapshotReducedState
		err   error
	}
	results := make(chan result, 8)
	for range 8 {
		go func() { state, err := source.Reduce(t.Context(), build); results <- result{state, err} }()
	}
	<-started
	canceled, cancel := context.WithCancel(t.Context())
	canceledResult := make(chan error, 1)
	go func() { _, err := source.Reduce(canceled, build); canceledResult <- err }()
	cancel()
	if err := <-canceledResult; !errors.Is(err, context.Canceled) {
		t.Fatal("canceled waiter succeeded")
	}
	close(release)
	for range 8 {
		got := <-results
		if got.err != nil || got.state != state {
			t.Fatalf("shared reduction failed: %v", got.err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("concurrent reductions=%d", calls.Load())
	}
}
