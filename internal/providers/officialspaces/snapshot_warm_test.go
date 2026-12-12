package officialspaces

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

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
	sourceSnapshots.invalidate(snapshotCacheKey{client.target, client.snapshotReaderDID})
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
	sourceSnapshots.invalidate(snapshotCacheKey{client.target, client.snapshotReaderDID})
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
	sourceSnapshots.invalidate(snapshotCacheKey{client.target, client.snapshotReaderDID})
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
