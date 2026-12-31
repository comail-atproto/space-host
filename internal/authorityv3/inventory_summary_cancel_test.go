package authorityv3

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// A list request that the caller gives up on still finishes its downloads and
// keeps the verified summaries, so the retry does not download them again.
func TestInventorySummariesSurviveCallerTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		target, base := summaryInventoryBase()
		const reader = "did:example:caller-timeout"
		f := newSummaryInventoryFixture(t, target, reader, base)
		f.put("summary:timeout", "Subject: Timeout\r\n\r\nSynthetic preview")
		page, err := inventoryPage(f.snapshot, summaryInventoryQuery(target))
		if err != nil {
			t.Fatal(err)
		}
		scope := inventorySummaryScope{target, reader}
		ctx, cancel := context.WithCancel(t.Context())
		read := f.snapshot.inventory.readBlobs
		f.snapshot.inventory.readBlobs = func(work context.Context, cids []string, consume func(int, string, []byte) error) error {
			cancel() // The caller leaves while the PDS is still answering.
			time.Sleep(summaryFinishGrace - time.Second)
			if work.Err() != nil {
				t.Error("download stopped when the caller left")
			}
			return read(work, cids, consume)
		}
		if err := addInventorySummaries(ctx, scope, f.snapshot.inventory, page.Entries); !errors.Is(err, context.Canceled) {
			t.Fatalf("error=%v, want the caller's cancellation", err)
		}
		f.snapshot.inventory.readBlobs, f.fetches = read, 0
		retry, err := inventoryPage(f.snapshot, summaryInventoryQuery(target))
		if err != nil {
			t.Fatal(err)
		}
		if err := addInventorySummaries(t.Context(), scope, f.snapshot.inventory, retry.Entries); err != nil || f.fetches != 0 || retry.Entries[0].EmailSummary == nil {
			t.Fatalf("retry: fetches=%d error=%v", f.fetches, err)
		}
	})
}

// The downloads stop once the grace period after the caller left is over.
func TestInventorySummaryDownloadsStopAfterGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		target, base := summaryInventoryBase()
		const reader = "did:example:caller-timeout-grace"
		f := newSummaryInventoryFixture(t, target, reader, base)
		f.put("summary:grace", "Subject: Grace\r\n\r\nSynthetic preview")
		page, err := inventoryPage(f.snapshot, summaryInventoryQuery(target))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		f.snapshot.inventory.readBlobs = func(work context.Context, _ []string, _ func(int, string, []byte) error) error {
			cancel()
			<-work.Done()
			return work.Err()
		}
		start := time.Now()
		err = addInventorySummaries(ctx, inventorySummaryScope{target, reader}, f.snapshot.inventory, page.Entries)
		if !errors.Is(err, context.Canceled) || time.Since(start) != summaryFinishGrace {
			t.Fatalf("error=%v after %v, want cancellation after %v", err, time.Since(start), summaryFinishGrace)
		}
	})
}
