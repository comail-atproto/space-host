package authorityv3

import (
	"container/list"
	"sync"
	"time"
)

// All engines share this budget, including the source held by summary readers.
const inventoryContinuationCacheBytes = 64 << 20

// InventoryContinuationMaxBytes returns the continuation cache byte bound.
func InventoryContinuationMaxBytes() int64 { return inventoryContinuationCacheBytes }

var inventoryContinuations inventoryContinuationCache

type inventoryContinuationCache struct {
	mu     sync.Mutex
	oldest list.List
	bytes  int
	timer  *time.Timer
}

type verifiedInventory struct {
	snapshot Snapshot
	at       time.Time
	entry    *list.Element
}

type inventoryContinuation struct {
	engine  *OfficialEngine
	bytes   int
	expires time.Time
}

func (cache *inventoryContinuationCache) keep(engine *OfficialEngine, snapshot Snapshot) {
	size := inventoryContinuationBytes(snapshot)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if engine.inventoryRead != nil {
		cache.remove(engine.inventoryRead.entry)
	}
	if snapshot.SnapshotID != "" && size <= inventoryContinuationCacheBytes {
		for cache.bytes+size > inventoryContinuationCacheBytes {
			cache.remove(cache.oldest.Front())
		}
		at := engine.clock()
		entry := cache.oldest.PushBack(inventoryContinuation{engine, size, time.Now().Add(inventoryContinuationReuse)})
		engine.inventoryRead = &verifiedInventory{snapshot: snapshot, at: at, entry: entry}
		cache.bytes += size
	}
	cache.schedule()
}

// Only the oldest deadline needs a timer. Idle engines release their snapshot
// without another request, and continuation reads never extend its lifetime.
func (cache *inventoryContinuationCache) schedule() {
	if cache.timer != nil {
		cache.timer.Stop()
		cache.timer = nil
	}
	if first := cache.oldest.Front(); first != nil {
		cache.timer = time.AfterFunc(time.Until(first.Value.(inventoryContinuation).expires), cache.expire)
	}
}

func (cache *inventoryContinuationCache) expire() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for first := cache.oldest.Front(); first != nil; first = cache.oldest.Front() {
		if time.Now().Before(first.Value.(inventoryContinuation).expires) {
			break
		}
		cache.remove(first)
	}
	cache.schedule()
}

func (cache *inventoryContinuationCache) remove(entry *list.Element) {
	value := cache.oldest.Remove(entry).(inventoryContinuation)
	value.engine.inventoryRead = nil
	cache.bytes -= value.bytes
}

// Conservative heap estimate: 512 bytes per struct slot and 32 per string
// slot cover headers, allocation rounding and spare slice capacity. Shared
// strings are charged each time. Raw message capacity is charged in full.
func inventoryContinuationBytes(snapshot Snapshot) int {
	size := 1024 + len(snapshot.Revision) + len(snapshot.SnapshotID) + len(snapshot.ManifestSHA256)
	target := snapshot.Target
	size += len(target.ProviderID) + len(target.Origin) + len(target.SpaceURI) + len(target.RepoDID) + len(target.Epoch) + len(target.AuthorityCertificateSHA256) + len(target.AuthorityCertificateGeneration)
	size += 512 * (cap(snapshot.Folders) + cap(snapshot.States) + cap(snapshot.Messages))
	for _, folder := range snapshot.Folders {
		size += len(folder.FolderID) + len(folder.SnapshotID) + len(folder.Name) + len(folder.Role) + len(folder.HeadsDigest) + len(folder.StateDigest) + len(folder.InitialName) + continuationStringsBytes(folder.Heads)
	}
	for _, state := range snapshot.States {
		size += len(state.LogicalMessageID) + len(state.SnapshotID) + len(state.Version) + len(state.HeadsDigest) + len(state.StateDigest) + len(state.DeletedAt)
		size += continuationStringsBytes(state.MailboxIDs) + continuationStringsBytes(state.Keywords) + continuationStringsBytes(state.Heads)
		for key, value := range state.MembershipEpochs {
			size += 128 + len(key) + len(value)
		}
	}
	for _, message := range snapshot.Messages {
		size += len(message.DeliveredAt) + len(message.URI) + len(message.RKey) + len(message.Fingerprint) + len(message.LogicalMessageID) + len(message.SourceKey) + len(message.SHA256) + cap(message.Raw)
	}
	if source := snapshot.inventory; source != nil {
		size += source.retainedBytes + 512*cap(source.messages)
		for _, message := range source.messages {
			record := message.Record
			size += len(message.RKey) + len(message.CID) + len(record.Type) + len(record.Raw.Type) + len(record.Raw.Ref.Link) + len(record.Raw.MIMEType) + len(record.SHA256) + len(record.DeliveryFingerprint) + len(record.LogicalMessageID) + len(record.SourceKey) + len(record.InitialMailbox) + len(record.DeliveredAt) + len(record.SourceMessageID) + len(record.MessageDate) + len(record.InReplyTo) + continuationStringsBytes(record.References)
		}
	}
	return size
}

func continuationStringsBytes(values []string) int {
	size := 32 * cap(values)
	for _, value := range values {
		size += len(value)
	}
	return size
}
