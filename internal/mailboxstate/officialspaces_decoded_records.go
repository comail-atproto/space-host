package mailboxstate

import (
	"bytes"
	"os"
	"slices"
	"strconv"
	"sync"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	lru "github.com/hashicorp/golang-lru/v2"
)

// A rebuild after a mailbox changed decodes every record again, although
// most of them are the same records as before. Decoding is a pure function
// of a record's bytes, and the reducer checks that those bytes hash to the
// record's CID before it looks here, so a record with the same collection
// and CID always decodes to the same value. Keep recent decodes, within a
// byte budget, and hand each use its own copy: the reducer may reuse a
// record's slices. Every check and reduction step after decoding still runs.
// Entries also end when the member is forgotten (officialspaces.Forget).
const defaultDecodedRecordBytes = 32 << 20

type decodedRecordKey struct {
	repoDID, collection, cid string
}

type decodedRecordCache struct {
	mu       sync.Mutex
	values   *lru.Cache[decodedRecordKey, decodedRecord]
	bytes    int
	maxBytes int
}

type decodedRecord struct {
	value any
	size  int
}

var decodedRecords = newDecodedRecordCache(decodedRecordLimit())

// DecodedRecordMaxBytes returns the configured decoded record cache byte limit.
func DecodedRecordMaxBytes() int64 { return int64(decodedRecordLimit()) }

func decodedRecordLimit() int {
	value, err := strconv.Atoi(os.Getenv("COMAIL_SPACES_DECODED_RECORD_BYTES"))
	if err != nil || value < 0 {
		return defaultDecodedRecordBytes
	}
	return value
}

func newDecodedRecordCache(maxBytes int) *decodedRecordCache {
	cache := &decodedRecordCache{maxBytes: maxBytes}
	// The count bound only keeps the list small; bytes are the real bound.
	cache.values, _ = lru.NewWithEvict(max(1, maxBytes/64), func(_ decodedRecordKey, value decodedRecord) {
		cache.bytes -= value.size
	})
	return cache
}

func init() {
	officialspaces.OnForget(func(scope officialspaces.ForgetScope) { decodedRecords.forget(scope.DID) })
}

func (cache *decodedRecordCache) forget(did string) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for _, key := range cache.values.Keys() {
		if key.repoDID == did {
			cache.values.Remove(key)
		}
	}
}

func (cache *decodedRecordCache) get(key decodedRecordKey) (any, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	value, ok := cache.values.Get(key)
	return value.value, ok
}

func (cache *decodedRecordCache) put(key decodedRecordKey, value any, size int) {
	if size > cache.maxBytes {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.values.Remove(key)
	cache.bytes += size
	cache.values.Add(key, decodedRecord{value: value, size: size})
	for cache.bytes > cache.maxBytes {
		if _, _, ok := cache.values.RemoveOldest(); !ok {
			return
		}
	}
}

// decodeCached returns decode(source.Value), from the cache when the same
// record was decoded before. Only successful decodes are kept.
func decodeCached[T any](repoDID string, source officialspaces.SourceRecord, decode func([]byte) (T, error), clone func(T) T) (T, error) {
	key := decodedRecordKey{repoDID: repoDID, collection: source.Collection, cid: source.CID}
	if value, ok := decodedRecords.get(key); ok {
		if typed, ok := value.(T); ok {
			return clone(typed), nil
		}
	}
	value, err := decode(source.Value)
	if err != nil {
		return value, err
	}
	decodedRecords.put(key, clone(value), 256+2*len(source.Value))
	return value, nil
}

func cloneMessageRecord(record mailbox.MessageRecord) mailbox.MessageRecord {
	record.References = slices.Clone(record.References)
	return record
}

func cloneRevisionRecord(record RevisionRecord) RevisionRecord {
	record.Parents = slices.Clone(record.Parents)
	record.MailboxIDs = slices.Clone(record.MailboxIDs)
	record.Keywords = slices.Clone(record.Keywords)
	if record.DeletePending != nil {
		pending := *record.DeletePending
		record.DeletePending = &pending
	}
	return record
}

func cloneFolderRevisionRecord(record FolderRevisionRecord) FolderRevisionRecord {
	record.Parents = slices.Clone(record.Parents)
	return record
}

func sameValue[T any](value T) T { return value }

// recordJSON is officialRecordJSON's JSON value alone, for caching.
func recordJSON(encoded []byte) ([]byte, error) {
	value, _, err := officialRecordJSON(encoded)
	return value, err
}

func cloneBytes(value []byte) []byte { return bytes.Clone(value) }
