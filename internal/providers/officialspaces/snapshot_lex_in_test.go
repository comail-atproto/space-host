package officialspaces

import (
	"slices"
	"testing"
)

func TestLexRecordsInMatchesFilteredLexRecords(t *testing.T) {
	fixture := newRepoFixture(t)
	reader := &snapshotTestReader{id: "did:example:lex-in", latest: fixture.latestJSON, car: fixture.car}
	client := newSnapshotCacheTestClient(t, reader, "", "", "", fixture.publicKey)
	source := readCachedSnapshot(t, client)
	all, err := source.LexRecords()
	if err != nil || len(all) == 0 {
		t.Fatalf("all records: %v", err)
	}
	collection := all[len(all)-1].Collection
	var want []SourceAuthenticatedRecord
	for _, record := range all {
		if record.Collection == collection {
			want = append(want, record)
		}
	}
	got, err := source.LexRecordsIn(collection, "missing.collection")
	if err != nil || !slices.EqualFunc(got, want, func(a, b SourceAuthenticatedRecord) bool {
		return a.Collection == b.Collection && a.RKey == b.RKey && string(a.Value) == string(b.Value)
	}) {
		t.Fatalf("got %d records, want %d: %v", len(got), len(want), err)
	}
	if none, err := source.LexRecordsIn(); err != nil || len(none) != 0 {
		t.Fatal("no collections returned records")
	}
	source.repoHash[0] ^= 1
	if _, err := source.LexRecordsIn(collection); err == nil {
		t.Fatal("changed snapshot converted")
	}
}
