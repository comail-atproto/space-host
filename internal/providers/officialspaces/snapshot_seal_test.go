package officialspaces

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func sealSnapshotFixture() *SourceAuthenticatedRepository {
	source := &SourceAuthenticatedRepository{target: Target{Origin: "https://example.test", SpaceURI: "at://did:example:mail/space/mail/primary", RepoDID: "did:example:mail", Epoch: PinnedEpoch}, revision: "revision", snapshotID: "snapshot", commitCID: "commit", indexCID: "index", repoHash: make([]byte, 32), records: make([]SourceRecord, 6000)}
	for i := range source.records {
		source.records[i] = SourceRecord{Collection: "email.atmos.message", RKey: "synthetic-key", CID: "synthetic-cid", Value: []byte("synthetic record")}
	}
	return source
}

func TestSourceSnapshotSealEncoding(t *testing.T) {
	source := sealSnapshotFixture()
	if source.snapshotSeal() != source.unbufferedSnapshotSeal() {
		t.Fatal("snapshot seal bytes changed")
	}
}

func BenchmarkSourceSnapshotSeal(b *testing.B) {
	source := sealSnapshotFixture()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		_ = source.snapshotSeal()
	}
}

func (r *SourceAuthenticatedRepository) unbufferedSnapshotSeal() [sha256.Size]byte {
	hash := sha256.New()
	writeSnapshotField(hash, "comail-official-source-snapshot-v1")
	writeSnapshotField(hash, r.target.Origin)
	writeSnapshotField(hash, r.target.SpaceURI)
	writeSnapshotField(hash, r.target.RepoDID)
	writeSnapshotField(hash, r.target.Epoch)
	writeSnapshotField(hash, r.revision)
	writeSnapshotField(hash, r.snapshotID)
	writeSnapshotField(hash, r.commitCID)
	writeSnapshotField(hash, r.indexCID)
	var repoHashSize [8]byte
	binary.BigEndian.PutUint64(repoHashSize[:], uint64(len(r.repoHash)))
	_, _ = hash.Write(repoHashSize[:])
	_, _ = hash.Write(r.repoHash)
	var count [8]byte
	binary.BigEndian.PutUint64(count[:], uint64(len(r.records)))
	_, _ = hash.Write(count[:])
	for _, record := range r.records {
		writeSnapshotField(hash, record.Collection)
		writeSnapshotField(hash, record.RKey)
		writeSnapshotField(hash, record.CID)
		var valueSize [8]byte
		binary.BigEndian.PutUint64(valueSize[:], uint64(len(record.Value)))
		_, _ = hash.Write(valueSize[:])
		_, _ = hash.Write(record.Value)
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}
