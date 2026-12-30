package authorityv3

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

// A large, busy mailbox must not take the whole handover: every recently
// used mailbox first gets its newest page, then the rest is filled newest
// first.
func TestSummaryHandoverGivesEveryMailboxItsFirstPage(t *testing.T) {
	shared := inventorySummaries
	inventorySummaries = newInventorySummaryCache(64 << 20)
	t.Cleanup(func() { inventorySummaries = shared })
	scope := func(name string) inventorySummaryScope {
		did := "did:plc:" + name
		return inventorySummaryScope{target: Target{SpaceURI: "at://" + did + "/space/email.atmos.mailbox/key", RepoDID: did}, reader: did}
	}
	add := func(scope inventorySummaryScope, count int) {
		for i := range count {
			value := cachedInventorySummary{lastVerified: time.Now(), versions: []verifiedSummaryVersion{{"rkey", "source"}}}
			inventorySummaries.add(inventorySummaryKey{scope: scope, cid: fmt.Sprintf("%s-%03d", scope.reader, i), sha256: "digest", size: 1}, value)
		}
	}
	quiet, other, busy := scope("quiet"), scope("other"), scope("busyy")
	add(quiet, 100) // used longest ago
	add(other, 100)
	add(busy, 400) // most recently used
	one, err := ExportSummaryHints(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	var probe []json.RawMessage
	decoded, _ := warmcache.Decode(one)
	if json.Unmarshal(decoded, &probe) != nil || len(probe) != 600 {
		t.Fatal("not every hint exported")
	}
	// Room for the first 300 hints exported, three first pages, plus the
	// estimate the export keeps free for one more.
	limit := 2 + 4096
	for _, hint := range probe[:300] {
		limit += len(hint) + 1
	}
	data, err := ExportSummaryHints(limit)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = warmcache.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	var hints []summaryHint
	if err := json.Unmarshal(decoded, &hints); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, h := range hints {
		counts[h.Reader]++
	}
	if counts[quiet.reader] != 100 || counts[other.reader] != 100 || counts[busy.reader] < 100 || len(hints) > 310 {
		t.Fatalf("handover per mailbox: %v", counts)
	}
	// With room to spare, the busy mailbox's other summaries follow.
	all, err := ExportSummaryHints(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	decoded, _ = warmcache.Decode(all)
	hints = nil
	if err := json.Unmarshal(decoded, &hints); err != nil || len(hints) != 600 {
		t.Fatalf("full handover has %d hints: %v", len(hints), err)
	}
}
