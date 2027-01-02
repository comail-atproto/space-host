package authorityv3

import (
	"context"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	inventorySummaryVersion = 1
	// Bound cached summaries for all readers by estimated heap bytes. A summary
	// with typical delivery headers uses about 7 KiB; one with thousands of
	// tiny headers can use about 300 KiB, so an entry count cannot bound memory.
	inventorySummaryCacheBytes = 256 << 20
	// Bound non-interactive (background and delivery) cached summaries so
	// offline scans neither evict open tabs nor fill a multi-GiB cache budget.
	maxBackgroundSummaryBytes = 64 << 20
	// Fixed per-entry cost: the LRU node, map slot, key and summary structs.
	summaryEntryBaseBytes = 1 << 10
	// Per-item costs: a map slot with its value slice, a string header and an
	// address struct with room for slice growth.
	summaryHeaderBytes  = 112
	summaryStringBytes  = 16
	summaryAddressBytes = 64
)

type inventorySource struct {
	// Includes the verified repository captured by readBlobs.
	retainedBytes int
	messages      []mailboxstate.MessageVersion
	readBlobs     func(context.Context, []string, func(int, string, []byte) error) error
}

type inventorySummaryScope struct {
	target Target
	reader string
}

// inventorySummaryRead is one read at a time. The short read of the newest
// inbox mail and the list of deleted mail do not wait for a read of the whole
// mailbox, or make one wait.
type inventorySummaryRead struct {
	scope       inventorySummaryScope
	newestInbox bool
	deleted     bool
}

type inventorySummaryKey struct {
	scope       inventorySummaryScope
	cid, sha256 string
	size        int64
}

type verifiedSummaryVersion struct {
	rkey, sourceKey string
}

type cachedInventorySummary struct {
	content      parsedEmailSummary
	versions     []verifiedSummaryVersion
	bytes        int
	lastVerified time.Time
}

var inventorySummaries = newInventorySummaryCache(0)

type inventorySummaryCache struct {
	values             *lru.Cache[inventorySummaryKey, cachedInventorySummary]
	background         *lru.Cache[inventorySummaryKey, cachedInventorySummary]
	maxBytes           int64
	backgroundMaxBytes int64
	bytes              atomic.Int64
	backgroundBytes    atomic.Int64
	writeMu            sync.Mutex
	mu                 sync.Mutex
	active             map[inventorySummaryRead]chan struct{}
	// scopes lists each mailbox's cached blobs, so dropping one mailbox does
	// not copy and scan every key in the cache.
	scopeMu sync.Mutex
	scopes  map[inventorySummaryScope]map[summaryBlob]struct{}
}

// summaryBlob is an inventorySummaryKey without its scope.
type summaryBlob struct {
	cid, sha256 string
	size        int64
}

// SummaryCacheMaxBytes returns the configured inventory summary cache byte limit.
func SummaryCacheMaxBytes() int64 {
	return int64(summaryCacheLimit())
}

func summaryCacheLimit() int {
	maxBytes, err := strconv.Atoi(os.Getenv("COMAIL_SPACES_SUMMARY_CACHE_BYTES"))
	if err != nil || maxBytes <= 0 {
		return inventorySummaryCacheBytes
	}
	return maxBytes
}

func newInventorySummaryCache(maxBytes int) *inventorySummaryCache {
	if maxBytes <= 0 {
		maxBytes = summaryCacheLimit()
	}
	bgMaxBytes := min(int64(maxBytes)/2, maxBackgroundSummaryBytes)
	cache := &inventorySummaryCache{
		maxBytes:           int64(maxBytes),
		backgroundMaxBytes: bgMaxBytes,
		active:             make(map[inventorySummaryRead]chan struct{}),
		scopes:             make(map[inventorySummaryScope]map[summaryBlob]struct{}),
	}
	evict := func(background bool) func(inventorySummaryKey, cachedInventorySummary) {
		return func(key inventorySummaryKey, value cachedInventorySummary) {
			cache.bytes.Add(-int64(value.bytes))
			if background {
				cache.backgroundBytes.Add(-int64(value.bytes))
			}
			cache.scopeMu.Lock()
			blobs := cache.scopes[key.scope]
			delete(blobs, summaryBlob{key.cid, key.sha256, key.size})
			if len(blobs) == 0 {
				delete(cache.scopes, key.scope)
			}
			cache.scopeMu.Unlock()
		}
	}
	// Every entry is estimated at no less than summaryEntryBaseBytes, so the
	// byte bound is always reached before this entry count.
	cache.values, _ = lru.NewWithEvict(max(1, maxBytes/summaryEntryBaseBytes), evict(false))
	cache.background, _ = lru.NewWithEvict(max(1, int(bgMaxBytes/summaryEntryBaseBytes)), evict(true))
	return cache
}

func (cache *inventorySummaryCache) recordScope(key inventorySummaryKey) {
	cache.scopeMu.Lock()
	blobs := cache.scopes[key.scope]
	if blobs == nil {
		blobs = make(map[summaryBlob]struct{})
		cache.scopes[key.scope] = blobs
	}
	blobs[summaryBlob{key.cid, key.sha256, key.size}] = struct{}{}
	cache.scopeMu.Unlock()
}

// lookup returns a cached summary and whether it currently sits in the
// background tier. Interactive hits bump recency in values; background hits
// peek values so they do not disturb open-tab LRU order.
func (cache *inventorySummaryCache) lookup(key inventorySummaryKey, interactive bool) (cachedInventorySummary, bool, bool) {
	if interactive {
		if value, ok := cache.values.Get(key); ok {
			return value, false, true
		}
		if value, ok := cache.background.Peek(key); ok {
			return value, true, true
		}
		return cachedInventorySummary{}, false, false
	}
	if value, ok := cache.values.Peek(key); ok {
		return value, false, true
	}
	if value, ok := cache.background.Get(key); ok {
		return value, true, true
	}
	return cachedInventorySummary{}, false, false
}

// promote moves an existing background entry to the interactive tier under
// writeMu, optionally advancing its lastVerified timestamp. If the entry was
// already evicted or forgotten, promote does nothing so forgotten summaries
// cannot be resurrected and newer updates are not clobbered.
func (cache *inventorySummaryCache) promote(key inventorySummaryKey, verifiedAt time.Time) bool {
	cache.writeMu.Lock()
	defer cache.writeMu.Unlock()
	if current, ok := cache.values.Peek(key); ok {
		if !verifiedAt.IsZero() && verifiedAt.After(current.lastVerified) {
			current.lastVerified = verifiedAt
			cache.addInteractiveLocked(key, current)
		}
		return true
	}
	current, ok := cache.background.Peek(key)
	if !ok || int64(current.bytes) > cache.maxBytes {
		return false
	}
	if !verifiedAt.IsZero() && verifiedAt.After(current.lastVerified) {
		current.lastVerified = verifiedAt
	}
	cache.addInteractiveLocked(key, current)
	return true
}

// refreshVerified advances lastVerified on an entry that is still cached under
// writeMu without resurrecting an evicted or forgotten entry.
func (cache *inventorySummaryCache) refreshVerified(key inventorySummaryKey, verifiedAt time.Time, interactive bool) {
	cache.writeMu.Lock()
	defer cache.writeMu.Unlock()
	if current, ok := cache.values.Peek(key); ok {
		if verifiedAt.After(current.lastVerified) {
			current.lastVerified = verifiedAt
			cache.addInteractiveLocked(key, current)
		}
		return
	}
	if interactive {
		return
	}
	if current, ok := cache.background.Peek(key); ok && verifiedAt.After(current.lastVerified) {
		current.lastVerified = verifiedAt
		cache.addBackgroundLocked(key, current)
	}
}

func (cache *inventorySummaryCache) peek(key inventorySummaryKey) (cachedInventorySummary, bool) {
	if value, ok := cache.values.Peek(key); ok {
		return value, true
	}
	return cache.background.Peek(key)
}

func (cache *inventorySummaryCache) put(key inventorySummaryKey, value cachedInventorySummary, interactive bool) {
	if interactive {
		cache.add(key, value)
		return
	}
	cache.addBackground(key, value)
}

func (cache *inventorySummaryCache) add(key inventorySummaryKey, value cachedInventorySummary) {
	value.content.summary.compact()
	value.bytes = inventorySummaryBytes(key, value)
	if int64(value.bytes) > cache.maxBytes {
		return
	}
	cache.writeMu.Lock()
	defer cache.writeMu.Unlock()
	cache.addInteractiveLocked(key, value)
}

func (cache *inventorySummaryCache) addInteractiveLocked(key inventorySummaryKey, value cachedInventorySummary) {
	// Replacing a value does not call the eviction callback, so remove it first.
	cache.background.Remove(key)
	cache.values.Remove(key)
	cache.recordScope(key)
	cache.bytes.Add(int64(value.bytes))
	cache.values.Add(key, value)
	for cache.bytes.Load() > cache.maxBytes {
		if _, _, ok := cache.background.RemoveOldest(); ok {
			continue
		}
		if _, _, ok := cache.values.RemoveOldest(); !ok {
			break
		}
	}
}

func (cache *inventorySummaryCache) addBackground(key inventorySummaryKey, value cachedInventorySummary) {
	value.content.summary.compact()
	value.bytes = inventorySummaryBytes(key, value)
	cache.writeMu.Lock()
	defer cache.writeMu.Unlock()
	// If an open tab already holds this summary, update it without demoting it.
	if cache.values.Contains(key) {
		if int64(value.bytes) <= cache.maxBytes {
			cache.addInteractiveLocked(key, value)
		}
		return
	}
	cache.addBackgroundLocked(key, value)
}

func (cache *inventorySummaryCache) addBackgroundLocked(key inventorySummaryKey, value cachedInventorySummary) {
	cache.background.Remove(key)
	interactiveBytes := cache.bytes.Load() - cache.backgroundBytes.Load()
	bgLimit := min(cache.backgroundMaxBytes, max(int64(0), cache.maxBytes-interactiveBytes))
	if int64(value.bytes) > bgLimit {
		return
	}
	cache.recordScope(key)
	cache.bytes.Add(int64(value.bytes))
	cache.backgroundBytes.Add(int64(value.bytes))
	cache.background.Add(key, value)
	for cache.backgroundBytes.Load() > bgLimit || cache.bytes.Load() > cache.maxBytes {
		if _, _, ok := cache.background.RemoveOldest(); !ok {
			break
		}
	}
}

func inventorySummaryBytes(key inventorySummaryKey, value cachedInventorySummary) int {
	size := summaryEntryBaseBytes + len(key.cid) + len(key.sha256) + value.content.summary.estimatedBytes()
	for _, version := range value.versions {
		size += 2*summaryStringBytes + len(version.rkey) + len(version.sourceKey)
	}
	return size
}

// Serialize each reader's opt-in pages, including their current-commit checks.
// Overlapping requests reuse results only after the first page is verified.
func (cache *inventorySummaryCache) acquire(ctx context.Context, read inventorySummaryRead) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cache.mu.Lock()
		done, active := cache.active[read]
		if !active {
			done = make(chan struct{})
			cache.active[read] = done
		}
		cache.mu.Unlock()
		if !active {
			return func() {
				cache.mu.Lock()
				delete(cache.active, read)
				close(done)
				cache.mu.Unlock()
			}, nil
		}
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Summaries hold subjects and senders, so they end when the member's access
// does, together with the cached snapshots they came from.
func init() {
	officialspaces.OnForget(func(scope officialspaces.ForgetScope) {
		inventorySummaries.forget(scope)
		forgetSubmissionIndexes(scope)
	})
}

func (cache *inventorySummaryCache) forget(scope officialspaces.ForgetScope) {
	cache.scopeMu.Lock()
	var matched []inventorySummaryScope
	for cached := range cache.scopes {
		if scope.Matches(cached.target.Origin, cached.target.SpaceURI, cached.target.RepoDID, cached.reader) {
			matched = append(matched, cached)
		}
	}
	cache.scopeMu.Unlock()
	for _, cached := range matched {
		cache.drop(cached)
	}
}

func (cache *inventorySummaryCache) invalidate(scope inventorySummaryScope) {
	if scope.reader == "" {
		return
	}
	cache.drop(scope)
}

func (cache *inventorySummaryCache) drop(scope inventorySummaryScope) {
	cache.writeMu.Lock()
	defer cache.writeMu.Unlock()
	cache.scopeMu.Lock()
	blobs := make([]summaryBlob, 0, len(cache.scopes[scope]))
	for blob := range cache.scopes[scope] {
		blobs = append(blobs, blob)
	}
	cache.scopeMu.Unlock()
	// Removing an entry updates the index, so scopeMu is not held here.
	for _, blob := range blobs {
		key := inventorySummaryKey{scope, blob.cid, blob.sha256, blob.size}
		cache.values.Remove(key)
		cache.background.Remove(key)
	}
}

func liveInventoryEntry(entry InventoryEntry) bool {
	return !entry.State.Tombstone && !entry.State.DeletePending
}

// summaryFinishGrace is how long a summary read keeps going after its caller
// has left. A cold mailbox list downloads every listed message; when webmail
// timed out first, its retry started those downloads again from nothing.
const summaryFinishGrace = 30 * time.Second

func addInventorySummaries(ctx context.Context, scope inventorySummaryScope, source *inventorySource, entries []InventoryEntry) error {
	if source == nil || source.readBlobs == nil {
		return mailbox.ErrIntegrity
	}
	records := make(map[string]*mailbox.MessageRecord, len(source.messages))
	for i := range source.messages {
		message := &source.messages[i]
		records[message.RKey] = &message.Record
	}

	interactive := spacesdk.WorkClass(ctx) == spacesdk.Interactive
	missing := make(map[string][]int)
	keys := make([]inventorySummaryKey, len(entries))
	for i := range entries {
		entry := &entries[i]
		if !liveInventoryEntry(*entry) && entry.DeletedAt == "" {
			continue
		}
		version := entry.Message
		record, found := records[version.RKey]
		if !found || record.LogicalMessageID != version.LogicalMessageID || record.SourceKey != version.SourceKey ||
			record.SHA256 != version.SHA256 || record.Size != version.Size {
			return mailbox.ErrIntegrity
		}
		key := inventorySummaryKey{scope, record.Raw.Ref.Link, record.SHA256, record.Size}
		keys[i] = key
		if scope.reader != "" {
			cached, fromBackground, found := inventorySummaries.lookup(key, interactive)
			if found && slices.Contains(cached.versions, verifiedSummaryVersion{version.RKey, version.SourceKey}) {
				// Hints expire a day after their last check, so an hourly refresh
				// is enough. Promote and refresh atomically under writeMu only
				// after verifying the version alias matches.
				now := time.Now()
				refresh := now.Sub(cached.lastVerified) >= time.Hour
				switch {
				case interactive && fromBackground:
					var verifiedAt time.Time
					if refresh {
						verifiedAt = now
					}
					inventorySummaries.promote(key, verifiedAt)
				case refresh:
					inventorySummaries.refreshVerified(key, now, interactive)
				}
				entry.EmailSummary = cached.content.forEntry(version.LogicalMessageID)
				continue
			}
		}
		missing[key.cid] = append(missing[key.cid], i)
	}
	if len(missing) == 0 {
		return ctx.Err()
	}
	cids := make([]string, 0, len(missing))
	for cid := range missing {
		cids = append(cids, cid)
	}
	sort.Strings(cids)

	// Each concurrent callback owns its index. Cache and publish only after all
	// callbacks and the transport's final commit check succeed.
	staged := make([]cachedInventorySummary, len(cids))
	lost := make([]bool, len(cids))
	// The read still ends with its commit check, and only then is anything
	// cached. The caller that left gets its own error below.
	work, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(summaryFinishGrace, stop) })()
	err := source.readBlobs(work, cids, func(index int, cid string, data []byte) error {
		if index < 0 || index >= len(cids) || cids[index] != cid {
			return mailbox.ErrIntegrity
		}
		result := &staged[index]
		if data == nil {
			lost[index] = true
			return nil
		}
		for _, i := range missing[cid] {
			version := entries[i].Message
			if err := mailbox.ValidateStoredMessage(scope.target.RepoDID, version.RKey, *records[version.RKey], data); err != nil {
				return mailbox.ErrIntegrity
			}
			result.versions = append(result.versions, verifiedSummaryVersion{version.RKey, version.SourceKey})
		}
		var err error
		result.content, err = summarizeEmail(data)
		return err
	})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	missingCount := 0
	for index, cid := range cids {
		result := staged[index]
		if lost[index] {
			// The PDS lost this content. The row stays, and is not cached, so
			// that content which comes back is shown.
			missingCount++
			for _, i := range missing[cid] {
				entries[i].EmailSummary = missingContentSummary().forEntry(entries[i].Message.LogicalMessageID)
			}
			continue
		}
		if len(result.versions) == 0 {
			return mailbox.ErrIntegrity
		}
		for _, i := range missing[cid] {
			entries[i].EmailSummary = result.content.forEntry(entries[i].Message.LogicalMessageID)
		}
		if scope.reader == "" {
			continue
		}
		key := keys[missing[cid][0]]
		if previous, found := inventorySummaries.peek(key); found {
			// Bound the number of version aliases retained for a single blob.
			for _, version := range previous.versions {
				if len(result.versions) == maxSummaryVersionAliases {
					break
				}
				if !slices.Contains(result.versions, version) {
					result.versions = append(result.versions, version)
				}
			}
		}
		result.lastVerified = time.Now()
		inventorySummaries.put(key, result, interactive)
	}
	if missingCount > 0 {
		slog.Warn("message content missing on the PDS", "count", missingCount)
	}
	return ctx.Err()
}

// missingContentSummary fills the row of a message whose content the PDS no
// longer has. Released readers refuse a page with a live row that has none.
func missingContentSummary() parsedEmailSummary {
	return parsedEmailSummary{logicalThreadID: true, summary: EmailSummary{
		From: []EmailAddress{}, To: []EmailAddress{}, Cc: []EmailAddress{}, Bcc: []EmailAddress{},
		Preview: "The content of this message is missing on the server that stores it.", Headers: map[string][]string{},
	}}
}

type parsedEmailSummary struct {
	summary         EmailSummary
	logicalThreadID bool
}

func (parsed parsedEmailSummary) forEntry(logicalID string) *EmailSummary {
	summary := parsed.summary
	if parsed.logicalThreadID {
		summary.ThreadID = logicalID
	}
	return &summary
}

// compact copies every string and slice to its exact size. Parsed strings can
// be short pieces of a whole message or of a long padded header, and would
// otherwise keep that larger allocation alive in the cache.
func (summary *EmailSummary) compact() {
	summary.ThreadID, summary.SentAt = strings.Clone(summary.ThreadID), strings.Clone(summary.SentAt)
	summary.Subject, summary.Preview = strings.Clone(summary.Subject), strings.Clone(summary.Preview)
	for _, list := range []*[]EmailAddress{&summary.From, &summary.To, &summary.Cc, &summary.Bcc} {
		if *list == nil {
			continue
		}
		addresses := make([]EmailAddress, len(*list))
		for i, address := range *list {
			addresses[i] = EmailAddress{Email: strings.Clone(address.Email), Name: strings.Clone(address.Name)}
		}
		*list = addresses
	}
	if summary.Headers == nil {
		return
	}
	headers := make(map[string][]string, len(summary.Headers))
	for name, values := range summary.Headers {
		copied := make([]string, len(values))
		for i, value := range values {
			copied[i] = strings.Clone(value)
		}
		headers[strings.Clone(name)] = copied
	}
	summary.Headers = headers
}

func (summary *EmailSummary) estimatedBytes() int {
	size := 4*summaryStringBytes + len(summary.ThreadID) + len(summary.SentAt) + len(summary.Subject) + len(summary.Preview)
	for _, list := range [][]EmailAddress{summary.From, summary.To, summary.Cc, summary.Bcc} {
		for _, address := range list {
			size += summaryAddressBytes + len(address.Email) + len(address.Name)
		}
	}
	for name, values := range summary.Headers {
		size += summaryHeaderBytes + len(name)
		for _, value := range values {
			size += summaryStringBytes + len(value)
		}
	}
	return size
}
