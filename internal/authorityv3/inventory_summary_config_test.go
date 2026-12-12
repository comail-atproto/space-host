package authorityv3

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

func TestInventorySummaryCacheEnvironmentLimit(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{"", inventorySummaryCacheBytes},
		{"1073741824", 1 << 30},
		{"4096", 4096},
		{"1", 1},
		{"0", inventorySummaryCacheBytes},
		{"-1", inventorySummaryCacheBytes},
		{"256MiB", inventorySummaryCacheBytes},
		{"99999999999999999999", inventorySummaryCacheBytes},
	} {
		t.Run(test.value, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_SUMMARY_CACHE_BYTES", test.value)
			cache := newInventorySummaryCache(0)
			if cache.maxBytes != test.want {
				t.Fatalf("limit=%d, want %d", cache.maxBytes, test.want)
			}
			cache.add(inventorySummaryKey{cid: "synthetic"}, cachedInventorySummary{})
			if cache.bytes.Load() > test.want {
				t.Fatal("cache exceeded its configured byte limit")
			}
		})
	}
}

func TestInventorySummaryWarmConfiguredLimit(t *testing.T) {
	shared := inventorySummaries
	t.Cleanup(func() { inventorySummaries = shared })
	hint := summaryHint{Reader: "did:example:reader", CID: "synthetic", SHA256: "digest", Versions: [][2]string{{"version", "source"}}, LastVerified: time.Now()}
	raw, err := json.Marshal([]summaryHint{hint, hint})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := warmcache.Encode(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{summaryEntryBaseBytes, 4 * summaryEntryBaseBytes} {
		inventorySummaries = newInventorySummaryCache(limit)
		err := ImportSummaryHints(encoded)
		if (err == nil) != (limit == 4*summaryEntryBaseBytes) {
			t.Fatalf("import with %d bytes: %v", limit, err)
		}
		if inventorySummaries.bytes.Load() > int64(limit) {
			t.Fatal("import exceeded its configured byte limit")
		}
	}
}
