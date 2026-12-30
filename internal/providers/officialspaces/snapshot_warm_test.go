package officialspaces

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

func TestSnapshotWarmExpiryAcrossRestarts(t *testing.T) {
	_, client, _ := warmDeltaHints(t)
	snapshot := readCachedSnapshot(t, client)
	key := snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID}
	commit := signedRepoCommit{Version: commitVersion, Revision: snapshot.revision, Hash: snapshot.repoHash}
	sourceSnapshots.invalidate(key)
	// Earlier tests' failed reads of this fixture member forgot it at real
	// time, which is after this test's fake clock starts.
	sourceSnapshots.mu.Lock()
	sourceSnapshots.tombstones = nil
	sourceSnapshots.mu.Unlock()
	for _, reverify := range []bool{false, true} {
		t.Run(fmt.Sprint(reverify), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if _, err := sourceSnapshots.getOrFetch(t.Context(), key, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
					return snapshot, nil
				}); err != nil {
					t.Fatal(err)
				}
				export := func(want bool) []byte {
					t.Helper()
					data, err := ExportSnapshotHints(4 << 20)
					if err != nil || bytes.Contains(data, []byte(key.readerDID)) != want {
						t.Fatalf("exported hint: want %t, error %v", want, err)
					}
					return data
				}
				restart := func(data []byte) {
					t.Helper()
					sourceSnapshots.invalidate(key)
					if err := ImportSnapshotHints(data); err != nil {
						t.Fatal(err)
					}
				}
				initial := export(true)
				decoded, err := warmcache.Decode(initial)
				if err != nil {
					t.Fatal(err)
				}
				var missingTimestamp []map[string]json.RawMessage
				if err := json.Unmarshal(decoded, &missingTimestamp); err != nil {
					t.Fatal(err)
				}
				for _, hint := range missingTimestamp {
					delete(hint, "LastVerified")
				}
				raw, err := json.Marshal(missingTimestamp)
				if err != nil {
					t.Fatal(err)
				}
				missing, err := warmcache.Encode(raw)
				if err != nil {
					t.Fatal(err)
				}
				restart(missing)
				export(false)
				restart(initial)
				time.Sleep(23 * time.Hour)
				young := export(true)
				restart(young)
				if reverify {
					if _, err := sourceSnapshots.getOrFetch(t.Context(), key, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
						t.Fatal("restored hint refetched")
						return nil, ErrSnapshotVerification
					}); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(time.Hour)
				restart(export(reverify))
				export(reverify)
				restart(young)
				export(false)
			})
		})
	}
}

// warmDeltaHints reads a real SDK snapshot, exports it and clears the cache,
// as a broker shutdown and restart would.
func warmDeltaHints(t *testing.T) (deltaFixture, *Client, []byte) {
	t.Helper()
	f := startDeltaFixture(t, 3)
	f.setMode(t, "base")
	client := f.client(t, true)
	readCachedSnapshot(t, client)
	data, err := ExportSnapshotHints(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID})
	return f, client, data
}

func TestSnapshotWarmRestart(t *testing.T) {
	f, client, data := warmDeltaHints(t)
	before := f.stats(t)
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	// A quiet broker saves again before any request revalidates the hints.
	data, err := ExportSnapshotHints(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID})
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	readCachedSnapshot(t, client)
	if stats := f.stats(t); stats.Latest != before.Latest+1 || stats.Repos != before.Repos {
		t.Fatalf("warm restart: before %+v after %+v", before, stats)
	}
}

func TestSnapshotWarmBudget(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:warm-budget", latest: fixture.latestJSON, car: fixture.car}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	readCachedSnapshot(t, client)
	data, err := ExportSnapshotHints(2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(reader.id)) {
		t.Fatal("export exceeded budget")
	}
}

func TestSnapshotWarmKeepsIncrementalRefresh(t *testing.T) {
	f, client, data := warmDeltaHints(t)
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	if readCachedSnapshot(t, client).setHash == nil {
		t.Fatal("lost incremental accumulator")
	}
	f.setMode(t, "normal")
	readCachedSnapshot(t, client)
	if stats := f.stats(t); stats.Repos != 0 || stats.Ops != 1 {
		t.Fatalf("warm delta refetched snapshot: %+v", stats)
	}
}

func TestSnapshotWarmTamperAndFailedRevalidation(t *testing.T) {
	f, client, data := warmDeltaHints(t)
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	client.repoKeys = nil
	if _, err := client.ReadSourceAuthenticatedRepository(t.Context()); err == nil {
		t.Fatal("accepted an unverifiable commit")
	}
	hints, err := ExportSnapshotHints(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(hints, []byte(client.snapshotReaderDID)) {
		t.Fatal("exported a hint after failed revalidation")
	}
	client = f.client(t, true)
	sourceSnapshots.invalidate(snapshotCacheKey{target: client.target, readerDID: client.snapshotReaderDID})
	tampered := bytes.Replace(data, []byte(client.snapshotReaderDID), []byte("did:example:other-reader"), 1)
	if err := ImportSnapshotHints(tampered); err == nil {
		t.Fatal("accepted corrupt store")
	}
	before := f.stats(t)
	readCachedSnapshot(t, client)
	if stats := f.stats(t); stats.Repos != before.Repos+1 {
		t.Fatalf("corrupt store served from cache: before %+v after %+v", before, stats)
	}
}

// A store written by anything holding the broker UID must still match the
// signed repository hash record by record, not just carry a consistent seal.
func TestSnapshotWarmRejectsResealedRecords(t *testing.T) {
	_, _, data := warmDeltaHints(t)
	decoded, err := warmcache.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	reseal := func(edit func(*snapshotHint)) []byte {
		var hints []snapshotHint
		if err := json.Unmarshal(decoded, &hints); err != nil || len(hints) == 0 || len(hints[0].Records) == 0 {
			t.Fatalf("hints: %v", err)
		}
		edit(&hints[0])
		h := hints[0]
		s := &SourceAuthenticatedRepository{target: h.Target, revision: h.Revision, snapshotID: h.SnapshotID, commitCID: h.CommitCID, indexCID: h.IndexCID, repoHash: h.RepoHash, records: h.Records}
		hints[0].Seal = s.snapshotSeal()
		raw, err := json.Marshal(hints)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := warmcache.Encode(raw)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	changedValue := reseal(func(h *snapshotHint) {
		h.Records[0].Value = append(append([]byte(nil), h.Records[0].Value...), 0)
	})
	if err := ImportSnapshotHints(changedValue); err == nil {
		t.Fatal("accepted a record whose value does not match its CID")
	}
	dropped := reseal(func(h *snapshotHint) {
		h.Records = h.Records[1:]
	})
	if err := ImportSnapshotHints(dropped); err == nil {
		t.Fatal("accepted records that do not match the repository hash")
	}
}

func TestSnapshotExportHoldsOnlyTheTransferBudget(t *testing.T) {
	_, client, data := warmDeltaHints(t)
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sourceSnapshots.mu.Lock()
		defer sourceSnapshots.mu.Unlock()
		for key, entry := range sourceSnapshots.entries {
			if key.target == client.target {
				sourceSnapshots.remove(entry)
			}
		}
	})
	sourceSnapshots.mu.Lock()
	original := sourceSnapshots.recent.Front().Value.(cachedSnapshot)
	for i := 0; i < 20; i++ {
		copy := original
		copy.key.readerDID = fmt.Sprintf("did:example:warm-held-%d", i)
		sourceSnapshots.entries[copy.key] = sourceSnapshots.recent.PushBack(copy)
		sourceSnapshots.bytes += copy.bytes
	}
	sourceSnapshots.mu.Unlock()
	limit := original.bytes
	held := 0
	for _, value := range snapshotExportCandidates(limit) {
		held += value.bytes
	}
	if held == 0 || held > 3*limit {
		t.Fatalf("export holds %d bytes for a %d byte budget", held, limit)
	}
	if got := snapshotExportCandidates(original.bytes - 1); len(got) != 0 {
		t.Fatalf("export holds %d entries too large to transfer", len(got))
	}
}

func TestSnapshotWarmBudgetExcludesReduction(t *testing.T) {
	_, client, data := warmDeltaHints(t)
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	source := readCachedSnapshot(t, client)
	const limit = 1 << 20
	if _, err := source.Reduce(t.Context(), func() (SnapshotReducedState, error) { return &testSnapshotReduction{bytes: 2 * limit}, nil }); err != nil {
		t.Fatal(err)
	}
	exported, err := ExportSnapshotHints(limit)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(exported, []byte(client.snapshotReaderDID)) {
		t.Fatal("reduction excluded a snapshot that fits the transfer budget")
	}
}
