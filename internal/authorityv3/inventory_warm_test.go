package authorityv3

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/warmcache"
)

func TestInventorySummaryWarmExpiryAcrossRestarts(t *testing.T) {
	for _, reverify := range []bool{false, true} {
		t.Run(fmt.Sprint(reverify), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				target, base := summaryInventoryBase()
				const reader = "did:example:warm-expiry"
				f := newSummaryInventoryFixture(t, target, reader, base)
				f.put("summary:expiry", "Subject: Expiry\r\n\r\nSynthetic preview")
				query := summaryInventoryQuery(target)
				page, err := inventoryPage(f.snapshot, query)
				if err != nil {
					t.Fatal(err)
				}
				scope := inventorySummaryScope{target, reader}
				if err := addInventorySummaries(t.Context(), scope, f.snapshot.inventory, page.Entries); err != nil {
					t.Fatal(err)
				}
				export := func(want bool) []byte {
					t.Helper()
					data, err := ExportSummaryHints(4 << 20)
					if err != nil || bytes.Contains(data, []byte(reader)) != want {
						t.Fatalf("exported hint: want %t, error %v", want, err)
					}
					return data
				}
				restart := func(data []byte) {
					t.Helper()
					inventorySummaries.invalidate(scope)
					if err := ImportSummaryHints(data); err != nil {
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
					f.fetches = 0
					if err := addInventorySummaries(t.Context(), scope, f.snapshot.inventory, page.Entries); err != nil || f.fetches != 0 {
						t.Fatalf("reverify restored hint: fetches %d, error %v", f.fetches, err)
					}
				}
				time.Sleep(time.Hour)
				restart(export(reverify))
				export(reverify)
				// Import must also reject an old saved generation.
				restart(young)
				export(false)
			})
		})
	}
}

func TestInventorySummaryWarmRestart(t *testing.T) {
	target, base := summaryInventoryBase()
	f := newSummaryInventoryFixture(t, target, "did:plc:warm-summary", base)
	f.put("summary:warm", "Subject: Warm\r\n\r\nVerified body")
	query := summaryInventoryQuery(target)
	first, err := f.engine.Inventory(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	data, err := ExportSummaryHints(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	scope := inventorySummaryScope{target, "did:plc:warm-summary"}
	inventorySummaries.invalidate(scope)
	if err := ImportSummaryHints(data); err != nil {
		t.Fatal(err)
	}
	// Save and restart without a request that could revalidate the hints.
	data, err = ExportSummaryHints(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	inventorySummaries.invalidate(scope)
	if err := ImportSummaryHints(data); err != nil {
		t.Fatal(err)
	}
	f.fetches = 0
	second, err := f.engine.Inventory(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	if f.fetches != 0 || second.Entries[0].EmailSummary.Subject != first.Entries[0].EmailSummary.Subject {
		t.Fatalf("restored summary: fetches=%d", f.fetches)
	}
	f.put("summary:warm", "Subject: Changed\r\n\r\nDifferent verified body")
	f.advanceSnapshot()
	third, err := f.engine.Inventory(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	if f.fetches != 1 || third.Entries[0].EmailSummary.Subject != "Changed" {
		t.Fatal("served a stale restored summary")
	}
	data, err = ExportSummaryHints(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	inventorySummaries.invalidate(scope)
	if err := ImportSummaryHints(data); err != nil {
		t.Fatal(err)
	}
	f.snapshotErr = officialspaces.ErrSnapshotVerification
	if _, err := f.engine.Inventory(t.Context(), query); err == nil {
		t.Fatal("accepted a failed snapshot check")
	}
	data, err = ExportSummaryHints(4 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(scope.reader)) {
		t.Fatal("exported a summary after failed revalidation")
	}
}

func TestSummaryCacheCountsAnEntryReaddedAfterEviction(t *testing.T) {
	cache := newInventorySummaryCache(1 << 20)
	key := inventorySummaryKey{cid: "cid", sha256: "digest"}
	cache.add(key, cachedInventorySummary{})
	value, found := cache.values.Get(key)
	if !found {
		t.Fatal("entry missing")
	}
	// Another reader's insertion evicts the entry between Get and the refresh.
	cache.values.Remove(key)
	cache.add(key, value)
	if got := cache.bytes.Load(); got != int64(value.bytes) || got == 0 {
		t.Fatalf("bytes = %d, want %d", got, value.bytes)
	}
	cache.add(key, value)
	if got := cache.bytes.Load(); got != int64(value.bytes) {
		t.Fatalf("bytes after replace = %d, want %d", got, value.bytes)
	}
}
