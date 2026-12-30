package authorityv3

import (
	"bytes"
	"encoding/json"
	"io"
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

// summaryHintsFirstPage is one mail list page, the most a list needs at once.
const summaryHintsFirstPage = 100

// ExportSummaryHints carries restored hints forward. Current snapshot, blob
// fingerprint and message version checks still gate their use.
func ExportSummaryHints(limit int) ([]byte, error) {
	var out bytes.Buffer
	if err := WriteSummaryHints(&out, limit); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// WriteSummaryHints streams the same section to w.
func WriteSummaryHints(w io.Writer, limit int) error {
	if limit > warmcache.MaxPlainBytes/2 {
		limit = warmcache.MaxPlainBytes / 2
	}
	section := warmcache.NewSection(w)
	size := 2
	keys := inventorySummaries.values.Keys() // Oldest first.
	// First give every recently used mailbox its newest page, so one large
	// mailbox can't take the budget from the others. Then fill what is left,
	// newest first.
	taken := make([]bool, len(keys))
	perScope := make(map[inventorySummaryScope]int)
	for _, firstPage := range []bool{true, false} {
		for i := len(keys) - 1; i >= 0; i-- {
			key := keys[i]
			if taken[i] || (firstPage && perScope[key.scope] >= summaryHintsFirstPage) {
				continue
			}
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
				return err
			}
			if size+len(data)+1 > limit {
				continue
			}
			taken[i] = true
			perScope[key.scope]++
			if err := section.Add(data); err != nil {
				return err
			}
			size += len(data) + 1
		}
	}
	return section.Close()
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
	// Exports put every mailbox's newest page first, then the rest newest
	// first. Keep live entries and earlier hints when the next hint does not
	// fit the remaining budget.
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
