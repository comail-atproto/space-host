package officialspaces

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
	"github.com/ipfs/go-cid"
)

type snapshotHint struct {
	Target                                    Target
	Reader                                    string
	TrailingHeadCheck                         bool
	Revision, SnapshotID, CommitCID, IndexCID string
	RepoHash                                  []byte
	Records                                   []SourceRecord
	Seal                                      [sha256.Size]byte
	Accumulator                               bool
	LastVerified                              time.Time
}

// ExportSnapshotHints carries restored hints forward, still subject to a fresh
// commit check before use. Snapshots whose records cannot be rechecked against
// the signed repository hash (group projections and older epochs) are excluded.
// The most recently used entries get the transfer budget first.
func ExportSnapshotHints(limit int) ([]byte, error) {
	var out bytes.Buffer
	if err := WriteSnapshotHints(&out, limit); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// WriteSnapshotHints streams the same section to w.
func WriteSnapshotHints(w io.Writer, limit int) error {
	if limit > warmcache.MaxPlainBytes/2 {
		limit = warmcache.MaxPlainBytes / 2
	}
	section := warmcache.NewSection(w)
	size := 2
	// Cached repositories are immutable. Copy references under the lock, then
	// validate and encode without delaying request lookups or insertions.
	values := snapshotExportCandidates(limit)
	for _, value := range values {
		s := value.snapshot
		if value.bytes > limit-size || !s.valid() {
			continue
		}
		data, err := json.Marshal(snapshotHint{s.target, value.key.readerDID, value.key.trailingHeadCheck, s.revision, s.snapshotID, s.commitCID, s.indexCID, s.repoHash, s.records, s.seal, true, value.lastVerified})
		if err != nil {
			return err
		}
		if size+len(data)+1 > limit {
			continue
		}
		if err := section.Add(data); err != nil {
			return err
		}
		size += len(data) + 1
	}
	return section.Close()
}

// snapshotExportCandidates returns the most recently used snapshots that could
// be exported, holding at most twice the transfer budget. The export keeps
// these alive while it encodes, even if requests evict them meanwhile, so it
// must not reference the whole cache.
func snapshotExportCandidates(limit int) []cachedSnapshot {
	sourceSnapshots.mu.Lock()
	defer sourceSnapshots.mu.Unlock()
	var values []cachedSnapshot
	held := 0
	for entry := sourceSnapshots.recent.Front(); entry != nil && held < 2*limit; entry = entry.Next() {
		value := entry.Value.(cachedSnapshot)
		// Export holds and serializes only the snapshot, never its reduction.
		value.bytes = value.snapshot.RetainedBytes()
		value.reduced = nil
		if warmcache.HintExpired(value.lastVerified) || value.snapshot.setHash == nil || value.bytes > limit {
			continue
		}
		values = append(values, value)
		held += value.bytes
	}
	return values
}

func ImportSnapshotHints(data []byte) error {
	decoded, err := warmcache.Decode(data)
	if err != nil {
		return err
	}
	var hints []snapshotHint
	if json.Unmarshal(decoded, &hints) != nil || len(hints) > sourceSnapshots.maxEntries {
		return warmcache.ErrInvalid
	}
	values := make([]cachedSnapshot, 0, len(hints))
	total := 0
	for _, h := range hints {
		if warmcache.HintExpired(h.LastVerified) {
			continue
		}
		s := &SourceAuthenticatedRepository{target: h.Target, revision: h.Revision, snapshotID: h.SnapshotID, commitCID: h.CommitCID, indexCID: h.IndexCID, repoHash: h.RepoHash, records: h.Records, seal: h.Seal}
		if h.Reader == "" || !s.valid() || len(h.Records) > maxRepoRecords {
			return warmcache.ErrInvalid
		}
		// Recheck every record against its CID and the signed repository hash,
		// so a restored hint holds only data a fresh commit check can vouch for.
		if !h.Accumulator {
			return warmcache.ErrInvalid
		}
		hash := newLtHash()
		for _, record := range h.Records {
			recordCID, err := cid.Decode(record.CID)
			if err != nil || recordCID.String() != record.CID || !validDeltaValue(record.Collection, recordCID, record.Value) {
				return warmcache.ErrInvalid
			}
			hash.add(record.Collection + "/" + record.RKey + "/" + record.CID)
		}
		digest := hash.digest()
		if !bytes.Equal(digest[:], h.RepoHash) {
			return warmcache.ErrInvalid
		}
		s.setHash = hash
		size := s.RetainedBytes()
		total += size
		if total > sourceSnapshots.maxBytes {
			return warmcache.ErrInvalid
		}
		values = append(values, cachedSnapshot{key: snapshotCacheKey{target: h.Target, readerDID: h.Reader, trailingHeadCheck: h.TrailingHeadCheck}, snapshot: s, bytes: size, lastVerified: h.LastVerified})
	}
	sourceSnapshots.mu.Lock()
	defer sourceSnapshots.mu.Unlock()
	for i := len(values) - 1; i >= 0; i-- {
		value := values[i]
		if sourceSnapshots.entries[value.key] != nil || sourceSnapshots.inFlight(value.key) || sourceSnapshots.forgottenSince(value.key, value.lastVerified) {
			continue
		}
		sourceSnapshots.entries[value.key] = sourceSnapshots.recent.PushFront(value)
		sourceSnapshots.bytes += value.bytes
		for len(sourceSnapshots.entries) > sourceSnapshots.maxEntries || sourceSnapshots.bytes > sourceSnapshots.maxBytes {
			sourceSnapshots.remove(sourceSnapshots.recent.Back())
		}
	}
	return nil
}
