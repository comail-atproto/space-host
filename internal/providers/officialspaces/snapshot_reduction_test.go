package officialspaces

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ipld/go-ipld-prime/fluent"
	"github.com/ipld/go-ipld-prime/node/basicnode"
)

type testSnapshotReduction struct {
	bytes     int
	corrupt   atomic.Bool
	discarded atomic.Int32
}

func (r *testSnapshotReduction) DiscardDerivedCopies() { r.discarded.Add(1) }

func (r *testSnapshotReduction) RetainedBytes() int { return r.bytes }
func (r *testSnapshotReduction) ValidateSeal() error {
	if r.corrupt.Load() {
		return ErrSnapshotVerification
	}
	return nil
}

func TestGroupMailboxReadsShareSnapshotReduction(t *testing.T) {
	policy := encodeNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 2, func(m fluent.MapAssembler) {
		m.AssembleEntry("$type").AssignString(groupPolicyCollection)
		m.AssembleEntry("policy").CreateMap(2, func(p fluent.MapAssembler) {
			p.AssembleEntry("$type").AssignString("org.atgrp.policy")
			p.AssembleEntry("grants").CreateList(1, func(l fluent.ListAssembler) {
				l.AssembleValue().CreateMap(2, func(g fluent.MapAssembler) {
					g.AssembleEntry("role").AssignString("member")
					g.AssembleEntry("read").AssignBool(true)
				})
			})
		})
	}))
	message := encodeNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 1, func(m fluent.MapAssembler) {
		m.AssembleEntry("$type").AssignString("email.atmos.message")
	}))
	fixture := newRepoFixtureForEncodedRecords(t, testSpaceURI, testSpaceDID, map[string][]byte{
		groupPolicyCollection + "/self": policy,
		"email.atmos.message/one":       message,
	})
	reader := &snapshotTestReader{id: "did:example:group-reader", latest: fixture.latestJSON, car: fixture.car}
	client, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testSpaceDID, SpaceKey: "primary", Epoch: GroupMailboxEpoch,
		RepoSigningKeys: snapshotTestResolver{"https://spaces.example", fixture.publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord,
	}, &scriptedWriterSource{}, reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: reader.id}) })
	builds := 0
	var first SnapshotReducedState
	for range 2 {
		source := readCachedSnapshot(t, client)
		state, err := source.Reduce(t.Context(), func() (SnapshotReducedState, error) {
			builds++
			return &testSnapshotReduction{bytes: 4096}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if first != nil && state != first {
			t.Error("unchanged group snapshot lost its reduction")
		}
		first = state
	}
	if builds != 1 {
		t.Fatalf("unchanged group mailbox reduced %d times, want 1", builds)
	}
	reader.checkCounts(t, 3, 1)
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

// Derived copies, such as an unpacked mailbox, end with the cache entry's
// reduction: on eviction, invalidation (a failed or revoked read), a dropped
// reduction, or a snapshot that fails its seal.
func TestSnapshotReductionLeavingEntryDiscardsDerivedCopies(t *testing.T) {
	for _, mode := range []string{"evict", "invalidate", "discard", "snapshot-tampered", "kept"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newRepoFixture(t)
			reader := &snapshotTestReader{id: "did:example:derived-" + mode, latest: fixture.latestJSON, car: fixture.car}
			client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
			previous := sourceSnapshots
			sourceSnapshots = newSnapshotCache()
			t.Cleanup(func() { sourceSnapshots = previous })
			source := readCachedSnapshot(t, client)
			state := &testSnapshotReduction{bytes: 4096}
			if _, err := source.Reduce(t.Context(), func() (SnapshotReducedState, error) { return state, nil }); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "evict":
				sourceSnapshots.mu.Lock()
				sourceSnapshots.remove(sourceSnapshots.recent.Back())
				sourceSnapshots.mu.Unlock()
			case "invalidate":
				sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: reader.id})
			case "discard":
				source.DiscardReduction()
			case "snapshot-tampered":
				source.repoHash[0] ^= 1
				_, _ = source.Reduce(t.Context(), func() (SnapshotReducedState, error) { return state, nil })
			}
			want := int32(1)
			if mode == "kept" {
				want = 0
			}
			if got := state.discarded.Load(); got != want {
				t.Fatalf("derived copies discarded %d times, want %d", got, want)
			}
		})
	}
}
