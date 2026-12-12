package authorityv3

import (
	"encoding/json"
	"fmt"
	"strings"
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
		if err != nil {
			t.Fatalf("import with %d bytes: %v", limit, err)
		}
		if inventorySummaries.bytes.Load() > int64(limit) {
			t.Fatal("import exceeded its configured byte limit")
		}
	}
}

func TestOversizedSummaryKeepsOtherEntries(t *testing.T) {
	cache := newInventorySummaryCache(4096)
	key := inventorySummaryKey{cid: "small"}
	cache.add(key, cachedInventorySummary{})
	before := cache.bytes.Load()
	cache.add(inventorySummaryKey{cid: "large"}, cachedInventorySummary{content: parsedEmailSummary{summary: EmailSummary{Headers: map[string][]string{"x-large": {strings.Repeat("x", 5000)}}}}})
	if !cache.values.Contains(key) || cache.values.Len() != 1 || cache.bytes.Load() != before {
		t.Fatal("oversized summary evicted usable entries")
	}
}

func TestSummaryWarmImportKeepsMostRecentThatFit(t *testing.T) {
	shared := inventorySummaries
	t.Cleanup(func() { inventorySummaries = shared })
	hints := make([]summaryHint, 1025)
	for i := range hints {
		hints[i] = summaryHint{Reader: "did:example:reader", CID: fmt.Sprintf("cid-%04d", i), SHA256: "digest", Versions: [][2]string{{"version", "source"}}, LastVerified: time.Now()}
	}
	// The most recent hint cannot fit. It must not prevent smaller hints being used.
	hints[0].Summary.Headers = map[string][]string{"x-large": {strings.Repeat("x", 1<<20)}}
	raw, err := json.Marshal(hints)
	if err != nil {
		t.Fatal(err)
	}
	data, err := warmcache.Encode(raw)
	if err != nil {
		t.Fatal(err)
	}
	inventorySummaries = newInventorySummaryCache(1 << 20)
	if err := ImportSummaryHints(data); err != nil {
		t.Fatalf("lower limit rejected warm import: %v", err)
	}
	key := func(i int) inventorySummaryKey {
		return inventorySummaryKey{scope: inventorySummaryScope{reader: hints[i].Reader}, cid: hints[i].CID, sha256: hints[i].SHA256}
	}
	keys := inventorySummaries.values.Keys()
	if len(keys) == 0 || keys[len(keys)-1] != key(1) {
		t.Fatal("warm import lost recency order")
	}
	if inventorySummaries.values.Contains(key(0)) || !inventorySummaries.values.Contains(key(1)) || inventorySummaries.values.Contains(key(1024)) || inventorySummaries.bytes.Load() > 1<<20 {
		t.Fatal("warm import did not keep the most recent hints that fit")
	}
}
