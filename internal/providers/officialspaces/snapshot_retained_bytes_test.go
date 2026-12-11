package officialspaces

import "testing"

func TestSourceSnapshotRetainedBytes(t *testing.T) {
	var snapshot *SourceAuthenticatedRepository
	if snapshot.RetainedBytes() != 0 {
		t.Fatal("nil repository retains bytes")
	}
	snapshot = &SourceAuthenticatedRepository{}
	base := snapshot.RetainedBytes()
	snapshot.records = make([]SourceRecord, 1, 3)
	snapshot.records[0] = SourceRecord{Collection: "collection", RKey: "key", CID: "cid", Value: make([]byte, 0, 4096)}
	snapshot.setHash = &ltHash{}
	want := base + 3*cachedRecordSlotBytes + len("collectionkeycid") + 4096 + ltHashStateBytes
	if got := snapshot.RetainedBytes(); got != want {
		t.Fatalf("retained bytes=%d want=%d", got, want)
	}
}
