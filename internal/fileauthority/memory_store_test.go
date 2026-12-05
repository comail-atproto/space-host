package fileauthority

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

type memoryStore struct {
	records         map[string]MetadataRecord
	blobs           map[string][]byte
	complete        bool
	writeOrder      []string
	createOrder     []string
	readRecordCalls int
	readBlobCalls   int
	targets         []Target
	inventoryHook   func()
	writeHook       func()
}

// memoryStore is a synthetic contract double. It does not establish a
// provider's authentication, privacy, or durability properties.
func newMemoryStore() *memoryStore {
	return &memoryStore{records: map[string]MetadataRecord{}, blobs: map[string][]byte{}, complete: true}
}

func (store *memoryStore) ConfirmPrivateBytes(_ context.Context, target Target) error {
	store.targets = append(store.targets, target)
	return nil
}
func (store *memoryStore) WritePrivate(_ context.Context, target Target, data []byte, mimeType string, _ int64) (Blob, error) {
	if store.writeHook != nil {
		store.writeHook()
	}
	store.targets = append(store.targets, target)
	digest := sha256.Sum256(data)
	cid := "private-" + hex.EncodeToString(digest[:])
	store.blobs[cid] = append([]byte(nil), data...)
	store.writeOrder = append(store.writeOrder, cid)
	return Blob{CID: cid, MIMEType: mimeType, Size: int64(len(data))}, nil
}
func (store *memoryStore) CreateMetadata(_ context.Context, target Target, record MetadataRecord, _ int64) error {
	store.targets = append(store.targets, target)
	if _, exists := store.records[record.Key]; exists {
		return ErrConflict
	}
	store.records[record.Key] = MetadataRecord{Key: record.Key, Value: append([]byte(nil), record.Value...)}
	store.createOrder = append(store.createOrder, record.Key)
	return nil
}
func (store *memoryStore) ReadMetadata(_ context.Context, target Target, key string) (MetadataRecord, error) {
	store.targets = append(store.targets, target)
	store.readRecordCalls++
	record, exists := store.records[key]
	if !exists {
		return MetadataRecord{}, ErrNotFound
	}
	record.Value = append([]byte(nil), record.Value...)
	return record, nil
}
func (store *memoryStore) Inventory(_ context.Context, target Target, _ int, _ int64) (Inventory, error) {
	if store.inventoryHook != nil {
		store.inventoryHook()
	}
	store.targets = append(store.targets, target)
	records := make([]MetadataRecord, 0, len(store.records))
	for _, record := range store.records {
		record.Value = append([]byte(nil), record.Value...)
		records = append(records, record)
	}
	return Inventory{Records: records, Complete: store.complete}, nil
}
func (store *memoryStore) ReadPrivate(_ context.Context, target Target, cid string, _ int64) ([]byte, error) {
	store.targets = append(store.targets, target)
	store.readBlobCalls++
	data, exists := store.blobs[cid]
	if !exists {
		return nil, ErrNotFound
	}
	return append([]byte(nil), data...), nil
}
