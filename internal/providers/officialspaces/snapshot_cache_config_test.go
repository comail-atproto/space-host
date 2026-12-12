package officialspaces

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

func TestSnapshotCacheEnvironmentLimits(t *testing.T) {
	for _, test := range []struct {
		name, entries, bytes   string
		wantEntries, wantBytes int
	}{
		{"defaults", "", "", maxCachedSnapshots, maxCachedRecordBytes},
		{"larger", "10000", "2147483648", 10000, 2147483648},
		{"smaller", "2", "4096", 2, 4096},
		{"zero", "0", "0", maxCachedSnapshots, maxCachedRecordBytes},
		{"negative", "-1", "-1", maxCachedSnapshots, maxCachedRecordBytes},
		{"invalid", "many", "128MiB", maxCachedSnapshots, maxCachedRecordBytes},
		{"overflow", "99999999999999999999", "99999999999999999999", maxCachedSnapshots, maxCachedRecordBytes},
		{"independent", "3", "invalid", 3, maxCachedRecordBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", test.entries)
			t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", test.bytes)
			cache := newSnapshotCache()
			if cache.maxEntries != test.wantEntries || cache.maxBytes != test.wantBytes {
				t.Fatalf("cache limits=(%d,%d) want=(%d,%d)", cache.maxEntries, cache.maxBytes, test.wantEntries, test.wantBytes)
			}
		})
	}
}

func TestSnapshotCacheConfiguredEviction(t *testing.T) {
	source := &SourceAuthenticatedRepository{repoHash: make([]byte, 32)}
	commit := signedRepoCommit{Version: commitVersion, Hash: make([]byte, 32)}
	for _, test := range []struct {
		name           string
		entries, bytes int
	}{
		{"count", 2, 1 << 20},
		{"bytes", 10, 2 * source.RetainedBytes()},
		{"oversized", 10, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", fmt.Sprint(test.entries))
			t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", fmt.Sprint(test.bytes))
			cache := newSnapshotCache()
			fetches := make(map[string]int)
			read := func(id string) {
				t.Helper()
				_, err := cache.getOrFetch(t.Context(), snapshotCacheKey{readerDID: id, trailingHeadCheck: true}, commit, func(*SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
					fetches[id]++
					return source, nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			read("a")
			read("b")
			read("a") // Keep a more recent than b.
			read("c")
			read("a")
			read("b")
			wantA := 1
			if test.name == "oversized" {
				wantA = 3
			}
			if fetches["a"] != wantA || fetches["b"] != 2 {
				t.Fatalf("wrong eviction: fetches=%v", fetches)
			}
			if len(cache.entries) > test.entries || cache.bytes > test.bytes {
				t.Fatal("cache exceeded configured bounds")
			}
		})
	}
}

func TestSnapshotWarmConfiguredLimits(t *testing.T) {
	_, client, data := warmDeltaHints(t)
	decoded, err := warmcache.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	var hints []snapshotHint
	if err := json.Unmarshal(decoded, &hints); err != nil {
		t.Fatal(err)
	}
	var selected []snapshotHint
	for _, h := range hints {
		if h.Reader == client.snapshotReaderDID {
			selected = append(selected, h)
		}
	}
	if len(selected) != 1 {
		t.Fatal("missing fixture hint")
	}
	encode := func(h []snapshotHint) []byte {
		t.Helper()
		raw, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		data, err := warmcache.Encode(raw)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	data = encode(selected)
	previous := sourceSnapshots
	t.Cleanup(func() { sourceSnapshots = previous })
	// A restored snapshot must respect the same byte bound as a live fetch.
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", "2")
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", "1")
	sourceSnapshots = newSnapshotCache()
	if err := ImportSnapshotHints(data); err != warmcache.ErrInvalid {
		t.Fatalf("oversized hint: %v", err)
	}
	if len(sourceSnapshots.entries) != 0 {
		t.Fatal("oversized hint entered cache")
	}
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", "1048576")
	sourceSnapshots = newSnapshotCache()
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	if len(sourceSnapshots.entries) != 1 {
		t.Fatal("valid hint did not enter cache")
	}
	duplicate := selected[0]
	duplicate.Reader = "did:example:another-hint-reader"
	data = encode(append(selected, duplicate))
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", "1")
	sourceSnapshots = newSnapshotCache()
	if err := ImportSnapshotHints(data); err != warmcache.ErrInvalid {
		t.Fatalf("too many hints: %v", err)
	}
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES", "2")
	sourceSnapshots = newSnapshotCache()
	if err := ImportSnapshotHints(data); err != nil {
		t.Fatal(err)
	}
	if len(sourceSnapshots.entries) != 2 {
		t.Fatal("configured entry limit was not used for hints")
	}
}
