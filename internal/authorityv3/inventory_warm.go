package authorityv3

import (
	"encoding/json"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

type summaryHint struct {
	Target              Target
	Reader, CID, SHA256 string
	Size                int64
	Summary             EmailSummary
	LogicalThreadID     bool
	Versions            [][2]string
	LastVerified        time.Time
}

// ExportSummaryHints carries restored hints forward. Current snapshot, blob
// fingerprint and message version checks still gate their use.
func ExportSummaryHints(limit int) ([]byte, error) {
	if limit > warmcache.CacheBytes {
		limit = warmcache.CacheBytes
	}
	entries := make([]json.RawMessage, 0)
	size := 2
	keys := inventorySummaries.values.Keys() // Oldest first.
	for i := len(keys) - 1; i >= 0; i-- {
		key := keys[i]
		value, ok := inventorySummaries.values.Peek(key)
		if !ok || warmcache.HintExpired(value.lastVerified) || value.bytes > limit-size {
			continue
		}
		h := summaryHint{Target: key.scope.target, Reader: key.scope.reader, CID: key.cid, SHA256: key.sha256, Size: key.size, Summary: value.content.summary, LogicalThreadID: value.content.logicalThreadID, LastVerified: value.lastVerified}
		for _, v := range value.versions {
			if len(h.Versions) == maxSummaryVersionAliases {
				break
			}
			h.Versions = append(h.Versions, [2]string{v.rkey, v.sourceKey})
		}
		data, err := json.Marshal(h)
		if err != nil {
			return nil, err
		}
		if size+len(data)+1 > limit {
			continue
		}
		entries = append(entries, data)
		size += len(data) + 1
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return nil, err
	}
	return warmcache.Encode(data)
}

// Imported summaries are still gated by the current source snapshot and exact
// blob fingerprint and message version in addInventorySummaries.
func ImportSummaryHints(data []byte) error {
	decoded, err := warmcache.Decode(data)
	if err != nil {
		return err
	}
	var hints []summaryHint
	if json.Unmarshal(decoded, &hints) != nil {
		return warmcache.ErrInvalid
	}
	for _, h := range hints {
		if h.Reader == "" || h.CID == "" || h.SHA256 == "" || len(h.Versions) == 0 || len(h.Versions) > maxSummaryVersionAliases {
			return warmcache.ErrInvalid
		}
	}
	imported := make([]inventorySummaryKey, 0)
	// Exports are newest first. Keep live entries and newer imported hints
	// when the next hint does not fit the remaining budget.
	for _, h := range hints {
		if warmcache.HintExpired(h.LastVerified) {
			continue
		}
		key := inventorySummaryKey{inventorySummaryScope{h.Target, h.Reader}, h.CID, h.SHA256, h.Size}
		if inventorySummaries.values.Contains(key) {
			continue
		}
		value := cachedInventorySummary{content: parsedEmailSummary{h.Summary, h.LogicalThreadID}, lastVerified: h.LastVerified}
		for _, v := range h.Versions {
			value.versions = append(value.versions, verifiedSummaryVersion{v[0], v[1]})
		}
		if int64(inventorySummaryBytes(key, value)) > inventorySummaries.maxBytes-inventorySummaries.bytes.Load() {
			continue
		}
		inventorySummaries.add(key, value)
		imported = append(imported, key)
	}
	// Restore export order in the LRU after selecting the hints that fit.
	for i := len(imported) - 1; i >= 0; i-- {
		inventorySummaries.values.Get(imported[i])
	}
	return nil
}
