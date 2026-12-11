package authorityv3

import "testing"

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
}
