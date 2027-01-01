// Package fileauthority defines the actor-private canonical file contract.
package fileauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	ContractVersion     = "private-file-authority-v1"
	PersonalSpaceType   = "email.atmos.filePersonal"
	FileCollection      = PersonalSpaceType + ".file"
	TombstoneCollection = PersonalSpaceType + ".tombstone"
	ChunkCollection     = PersonalSpaceType + ".chunk"
	ManifestCollection  = PersonalSpaceType + ".manifest"
	DirectoryMIMEType   = "inode/directory"

	// MaxFileBytes and MaxSourceRecordBytes also bound the record-chunk transport.
	MaxFileBytes = 35 << 20
	// MaxFiles is a count guard, not a promise that full-size files fit the source.
	MaxFiles             = 10_000
	MaxSourceRecordBytes = 48 << 20
)

var (
	ErrTarget     = errors.New("fileauthority: target binding mismatch")
	ErrInvalid    = errors.New("fileauthority: invalid record")
	ErrIntegrity  = errors.New("fileauthority: integrity check failed")
	ErrConflict   = errors.New("fileauthority: conflicting operation")
	ErrTombstoned = errors.New("fileauthority: file is tombstoned")
	ErrTooLarge   = errors.New("fileauthority: configured size limit exceeded")
	// ErrFull means that the member's Space has no room for the file.
	ErrFull = fmt.Errorf("%w: no room left", ErrTooLarge)
	// ErrNeedsUploadPermission means that the file fits as soon as the member's
	// sign-in has the upload permission.
	ErrNeedsUploadPermission   = fmt.Errorf("%w without the upload permission", ErrFull)
	ErrPrivateBytesUnavailable = errors.New("fileauthority: private byte authority is unavailable")
	ErrNotFound                = errors.New("fileauthority: record or byte is missing")
)

// Target is an exact actor-owned Space binding. It intentionally cannot name a
// different authority or repository: personal files have one actor audience.
type Target struct {
	Origin   string
	ActorDID string
	SpaceKey string
	SpaceURI string
}

func NewTarget(origin, actorDID, spaceKey string) (Target, error) {
	clean, err := cleanOrigin(origin)
	if err != nil {
		return Target{}, ErrTarget
	}
	actor, err := syntax.ParseDID(actorDID)
	if err != nil {
		return Target{}, ErrTarget
	}
	key, err := syntax.ParseRecordKey(spaceKey)
	if err != nil || key.String() == "*" {
		return Target{}, ErrTarget
	}
	return Target{Origin: clean, ActorDID: actor.String(), SpaceKey: key.String(), SpaceURI: "at://" + actor.String() + "/space/" + PersonalSpaceType + "/" + key.String()}, nil
}

func (target Target) valid() bool {
	expected, err := NewTarget(target.Origin, target.ActorDID, target.SpaceKey)
	return err == nil && expected == target
}

// Limits must be explicitly enabled. ConfirmPrivateBytes enforces the store
// activation gate; qualifying provider privacy remains an operational requirement.
type Limits struct {
	Enabled           bool
	HierarchyWrites   bool
	MaxFileBytes      int64
	MaxFiles          int
	MaxInventoryBytes int64
}

func (limits Limits) normalize() (Limits, error) {
	if !limits.Enabled {
		return Limits{}, ErrPrivateBytesUnavailable
	}
	if limits.MaxFileBytes == 0 {
		limits.MaxFileBytes = MaxFileBytes
	}
	if limits.MaxFiles == 0 {
		limits.MaxFiles = MaxFiles
	}
	if limits.MaxInventoryBytes == 0 {
		limits.MaxInventoryBytes = MaxSourceRecordBytes
	}
	if limits.MaxFileBytes < 1 || limits.MaxFileBytes > MaxFileBytes || limits.MaxFiles < 1 || limits.MaxFiles > MaxFiles || limits.MaxInventoryBytes < 1 || limits.MaxInventoryBytes > MaxSourceRecordBytes {
		return Limits{}, ErrInvalid
	}
	return limits, nil
}

type Blob struct {
	CID      string `json:"cid"`
	MIMEType string `json:"mimeType"`
	Size     int64  `json:"size"`
}

type File struct {
	Type        string   `json:"$type"`
	FileID      string   `json:"fileId"`
	RevisionID  string   `json:"revisionId"`
	OperationID string   `json:"operationId"`
	Name        string   `json:"name"`
	MIMEType    string   `json:"mimeType"`
	Blob        Blob     `json:"blob"`
	SHA256      string   `json:"sha256"`
	Size        int64    `json:"size"`
	Parents     []string `json:"parents"`
	ParentID    string   `json:"parentId,omitempty"`
}

type tombstone struct {
	Type          string   `json:"$type"`
	FileID        string   `json:"fileId"`
	OperationID   string   `json:"operationId"`
	ExpectedHeads []string `json:"expectedHeads"`
}

type PutRequest struct {
	FileID      string
	OperationID string
	Name        string
	MIMEType    string
	Bytes       []byte
	// SameContent keeps the content of the one parent. Bytes is then empty.
	SameContent bool
	Parents     []string
	ParentID    string
}

// content identifies what a new version holds.
type content struct {
	sha256 string
	size   int64
}

type TombstoneRequest struct {
	FileID        string
	OperationID   string
	ExpectedHeads []string
}

type MetadataRecord struct {
	Key   string
	Value json.RawMessage
}

// ValidateMetadataRecord verifies the profile's canonical append-only file or
// tombstone record before an adapter sends it to a provider.
func ValidateMetadataRecord(record MetadataRecord) error {
	if record.Key == "" {
		return ErrInvalid
	}
	kind, err := recordType(record.Value)
	if err != nil {
		return ErrInvalid
	}
	switch kind {
	case FileCollection:
		var file File
		limits := Limits{MaxFileBytes: MaxFileBytes, MaxFiles: MaxFiles, MaxInventoryBytes: MaxSourceRecordBytes}
		if !canonicalUnmarshal(record.Value, &file) || record.Key != file.RevisionID || !validFile(file, limits) {
			return ErrInvalid
		}
	case TombstoneCollection:
		var value tombstone
		if !canonicalUnmarshal(record.Value, &value) || record.Key != tombstoneID(value.FileID) || !validTombstone(value) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// Inventory is deliberately a complete-set contract. A paginated or filtered
// provider response must never be converted to Inventory with Complete true.
type Inventory struct {
	Records  []MetadataRecord
	Complete bool
	// Stored lists the private bytes for ReportCleanup. Nil means that the
	// store did not list them, or that a byte record is damaged.
	Stored map[string]StoredFile
}

// Store is the narrow storage capability needed by the canonical profile.
// Metadata is append-only; CreateMetadata must return ErrConflict when a key
// already exists. Writes must leave deletionReserve bytes free in the source
// record budget. Bytes must never be read through a public blob
// endpoint; an authenticated Space blob read is allowed.
type Store interface {
	WritePrivate(ctx context.Context, target Target, data []byte, mimeType string, deletionReserve int64) (Blob, error)
	CreateMetadata(ctx context.Context, target Target, record MetadataRecord, deletionReserve int64) error
	ReadMetadata(context.Context, Target, string) (MetadataRecord, error)
	Inventory(context.Context, Target, int, int64) (Inventory, error)
	ReadPrivate(context.Context, Target, string, int64) ([]byte, error)
}

// PrivateByteStore requires a separate activation gate for private bytes.
// Metadata privacy alone is insufficient; the gate is not provider proof.
type PrivateByteStore interface {
	Store
	ConfirmPrivateBytes(context.Context, Target) error
}

type Authority struct {
	target Target
	store  PrivateByteStore
	limits Limits

	cleanup *cleanupReporter
}

// writerLocks coordinates authorities in this process by their exact private
// Space target. It prevents a pair of otherwise-valid preflights from
// acknowledging an inventory that exceeds the configured bounds. Providers
// still need compare-and-swap or equivalent coordination across processes.
var writerLocks = struct {
	sync.Mutex
	byTarget map[Target]*sync.RWMutex
}{byTarget: make(map[Target]*sync.RWMutex)}

func targetLock(target Target) *sync.RWMutex {
	writerLocks.Lock()
	defer writerLocks.Unlock()
	lock := writerLocks.byTarget[target]
	if lock == nil {
		lock = &sync.RWMutex{}
		writerLocks.byTarget[target] = lock
	}
	return lock
}

func New(target Target, store Store, limits Limits) (*Authority, error) {
	if !target.valid() {
		return nil, ErrTarget
	}
	normalized, err := limits.normalize()
	if err != nil {
		return nil, err
	}
	private, ok := store.(PrivateByteStore)
	if !ok || private == nil {
		return nil, ErrPrivateBytesUnavailable
	}
	if err := private.ConfirmPrivateBytes(context.Background(), target); err != nil {
		return nil, ErrPrivateBytesUnavailable
	}
	return &Authority{target: target, store: private, limits: normalized}, nil
}

func StableFileID(actorDID, sourceKey string) string {
	return stableID("file", actorDID, sourceKey)
}

func StableOperationID(fileID, requestKey string) string {
	return stableID("op", fileID, requestKey)
}

func stableID(prefix string, fields ...string) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("comail-" + ContractVersion + "\x00" + prefix))
	for _, field := range fields {
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(field))
	}
	return prefix + "-" + hex.EncodeToString(hash.Sum(nil))
}

func revisionID(fileID, operationID string) string { return stableID("revision", fileID, operationID) }
func tombstoneID(fileID string) string             { return stableID("tombstone", fileID) }

func (authority *Authority) Put(ctx context.Context, request PutRequest) (File, error) {
	if err := authority.valid(); err != nil {
		return File{}, err
	}
	lock := targetLock(authority.target)
	lock.Lock()
	defer lock.Unlock()
	if err := authority.validatePut(request); err != nil {
		return File{}, err
	}
	holds := content{sha256Hex(request.Bytes), int64(len(request.Bytes))}
	var parent File
	if request.SameContent {
		var err error
		if parent, err = authority.parentOf(ctx, request); err != nil {
			return File{}, err
		}
		holds = content{parent.SHA256, parent.Size}
	}
	revision := revisionID(request.FileID, request.OperationID)
	if existing, err := authority.store.ReadMetadata(ctx, authority.target, revision); err == nil {
		var file File
		if fileType, _ := recordType(existing.Value); fileType != FileCollection {
			return File{}, ErrIntegrity
		}
		if existing.Key != revision || !canonicalUnmarshal(existing.Value, &file) || !validFile(file, authority.limits) {
			return File{}, ErrIntegrity
		}
		if !matchesPut(file, request, holds) {
			return File{}, ErrConflict
		}
		expected, err := canonicalRecord(revision, file)
		if err != nil {
			return File{}, ErrIntegrity
		}
		if err := authority.readBackPut(ctx, expected, file, request); err != nil {
			return File{}, err
		}
		return file, nil
	} else if !errors.Is(err, ErrNotFound) {
		return File{}, err
	}
	state, err := authority.recover(ctx)
	if err != nil {
		return File{}, err
	}
	if state.Tombstoned[request.FileID] {
		return File{}, ErrTombstoned
	}
	if !sameStrings(state.Heads[request.FileID], normalizeStrings(request.Parents)) {
		return File{}, ErrConflict
	}
	deletionReserve, err := authority.preflightFile(state, request, holds)
	if err != nil {
		return File{}, err
	}
	blob := parent.Blob
	if !request.SameContent {
		if blob, err = authority.store.WritePrivate(ctx, authority.target, request.Bytes, request.MIMEType, deletionReserve); err != nil {
			return File{}, err
		}
		if err := validateBlob(blob, request.Bytes, request.MIMEType); err != nil {
			return File{}, ErrIntegrity
		}
	}
	file := File{Type: FileCollection, FileID: request.FileID, RevisionID: revisionID(request.FileID, request.OperationID), OperationID: request.OperationID, Name: request.Name, MIMEType: request.MIMEType, Blob: blob, SHA256: holds.sha256, Size: holds.size, Parents: normalizeStrings(request.Parents), ParentID: request.ParentID}
	record, err := canonicalRecord(file.RevisionID, file)
	if err != nil {
		return File{}, ErrInvalid
	}
	if err := authority.createOrMatch(ctx, record, deletionReserve); err != nil {
		return File{}, err
	}
	if err := authority.readBackPut(ctx, record, file, request); err != nil {
		return File{}, err
	}
	if _, err := authority.recover(ctx); err != nil {
		return File{}, err
	}
	return file, nil
}

// parentOf reads the version whose content a new version keeps.
func (authority *Authority) parentOf(ctx context.Context, request PutRequest) (File, error) {
	record, err := authority.store.ReadMetadata(ctx, authority.target, request.Parents[0])
	if errors.Is(err, ErrNotFound) {
		return File{}, ErrConflict
	}
	if err != nil {
		return File{}, err
	}
	var file File
	if !canonicalUnmarshal(record.Value, &file) || record.Key != file.RevisionID || !validFile(file, authority.limits) {
		return File{}, ErrIntegrity
	}
	if file.RevisionID != request.Parents[0] || file.FileID != request.FileID || file.MIMEType != request.MIMEType {
		return File{}, ErrConflict
	}
	return file, nil
}

func matchesPut(file File, request PutRequest, holds content) bool {
	return file.FileID == request.FileID && file.OperationID == request.OperationID && file.Name == request.Name && file.MIMEType == request.MIMEType && file.Size == holds.size && file.SHA256 == holds.sha256 && sameStrings(file.Parents, request.Parents) && file.ParentID == request.ParentID
}

func (authority *Authority) Tombstone(ctx context.Context, request TombstoneRequest) error {
	if err := authority.valid(); err != nil {
		return err
	}
	lock := targetLock(authority.target)
	lock.Lock()
	defer lock.Unlock()
	if !validID(request.FileID, "file") || !validID(request.OperationID, "op") || !validIDs(request.ExpectedHeads, "revision") {
		return ErrInvalid
	}
	recordKey := tombstoneID(request.FileID)
	value := tombstone{Type: TombstoneCollection, FileID: request.FileID, OperationID: request.OperationID, ExpectedHeads: normalizeStrings(request.ExpectedHeads)}
	record, err := canonicalRecord(recordKey, value)
	if err != nil {
		return ErrInvalid
	}
	if existing, readErr := authority.store.ReadMetadata(ctx, authority.target, recordKey); readErr == nil {
		if !sameRecord(existing, record) {
			return ErrConflict
		}
		return authority.readBackTombstone(ctx, record, value)
	} else if !errors.Is(readErr, ErrNotFound) {
		return readErr
	}
	state, err := authority.recover(ctx)
	if err != nil {
		return err
	}
	if state.Tombstoned[request.FileID] {
		return ErrConflict
	}
	for _, entries := range state.Files {
		for _, entry := range entries {
			if slices.Contains(state.Heads[entry.FileID], entry.RevisionID) && entry.ParentID == request.FileID {
				return ErrConflict
			}
		}
	}
	if len(value.ExpectedHeads) == 0 {
		return ErrInvalid
	}
	if heads, exists := state.Heads[request.FileID]; !exists || len(heads) == 0 {
		return ErrNotFound
	} else if !sameStrings(heads, value.ExpectedHeads) {
		return ErrConflict
	}
	if state.recordCount >= authority.limits.MaxFiles*2 || state.inventoryBytes+int64(len(record.Key)+len(record.Value)) > authority.limits.MaxInventoryBytes {
		return ErrFull
	}
	if err := authority.createOrMatch(ctx, record, 0); err != nil {
		return err
	}
	return authority.readBackTombstone(ctx, record, value)
}

type State struct {
	Files          map[string][]File
	Heads          map[string][]string
	Tombstoned     map[string]bool
	recordCount    int
	inventoryBytes int64

	stored map[string]StoredFile
	unused map[string][]string
}

func (authority *Authority) Recover(ctx context.Context) (State, error) {
	if err := authority.valid(); err != nil {
		return State{}, err
	}
	lock := targetLock(authority.target)
	lock.RLock()
	defer lock.RUnlock()
	state, err := authority.recover(ctx)
	if err == nil && authority.cleanup != nil {
		authority.cleanup.run(ctx, authority.target, state)
	}
	return state, err
}

// Download only serves a current revision head. It holds the target's
// read lock while it rebuilds the file state and verifies the blob size,
// media type, and SHA-256 before returning bytes.
func (authority *Authority) Download(ctx context.Context, fileID, revision string) (File, []byte, error) {
	if err := authority.valid(); err != nil {
		return File{}, nil, err
	}
	if !validID(fileID, "file") || !validID(revision, "revision") {
		return File{}, nil, ErrInvalid
	}
	lock := targetLock(authority.target)
	lock.RLock()
	defer lock.RUnlock()
	state, err := authority.recover(ctx)
	if err != nil {
		return File{}, nil, err
	}
	if !slices.Contains(state.Heads[fileID], revision) {
		return File{}, nil, ErrNotFound
	}
	for _, file := range state.Files[fileID] {
		if file.RevisionID != revision {
			continue
		}
		data, err := authority.store.ReadPrivate(ctx, authority.target, file.Blob.CID, authority.limits.MaxFileBytes)
		if limited := repository.RateLimit(err); limited != nil {
			clear(data)
			return File{}, nil, limited
		}
		if err != nil || validateBlob(file.Blob, data, file.MIMEType) != nil || sha256Hex(data) != file.SHA256 {
			clear(data)
			return File{}, nil, ErrIntegrity
		}
		return file, data, nil
	}
	return File{}, nil, ErrIntegrity
}

// Target exposes the fixed binding for API construction, never request selection.
func (authority *Authority) Target() Target {
	if authority == nil {
		return Target{}
	}
	return authority.target
}

func (authority *Authority) recover(ctx context.Context) (State, error) {
	inventory, err := authority.store.Inventory(ctx, authority.target, authority.limits.MaxFiles*2, authority.limits.MaxInventoryBytes)
	if err != nil {
		return State{}, err
	}
	if !inventory.Complete || len(inventory.Records) > authority.limits.MaxFiles*2 {
		return State{}, ErrIntegrity
	}
	state := State{Files: map[string][]File{}, Heads: map[string][]string{}, Tombstoned: map[string]bool{}}
	files := map[string]File{}
	tombstones := map[string]tombstone{}
	var inventoryBytes int64
	for _, record := range inventory.Records {
		inventoryBytes += int64(len(record.Key) + len(record.Value))
		if inventoryBytes > authority.limits.MaxInventoryBytes || record.Key == "" {
			return State{}, ErrIntegrity
		}
		if _, exists := files[record.Key]; exists {
			return State{}, ErrIntegrity
		}
		if _, exists := tombstones[record.Key]; exists {
			return State{}, ErrIntegrity
		}
		kind, err := recordType(record.Value)
		if err != nil {
			return State{}, ErrIntegrity
		}
		if !AllowedCollection(kind) {
			return State{}, ErrIntegrity
		}
		switch kind {
		case FileCollection:
			var file File
			if !canonicalUnmarshal(record.Value, &file) || record.Key != file.RevisionID || !validFile(file, authority.limits) {
				return State{}, ErrIntegrity
			}
			files[record.Key] = file
		case TombstoneCollection:
			var value tombstone
			if !canonicalUnmarshal(record.Value, &value) || record.Key != tombstoneID(value.FileID) || !validTombstone(value) {
				return State{}, ErrIntegrity
			}
			tombstones[record.Key] = value
		default:
			return State{}, ErrIntegrity
		}
	}
	state.recordCount = len(inventory.Records)
	state.inventoryBytes = inventoryBytes
	for revision, file := range files {
		for _, parent := range file.Parents {
			parentFile, ok := files[parent]
			if !ok || parentFile.FileID != file.FileID || parent == revision {
				return State{}, ErrIntegrity
			}
		}
		state.Files[file.FileID] = append(state.Files[file.FileID], file)
	}
	for fileID, entries := range state.Files {
		roots := 0
		parented := map[string]bool{}
		for _, entry := range entries {
			if len(entry.Parents) == 0 {
				roots++
			}
			for _, parent := range entry.Parents {
				parented[parent] = true
			}
		}
		for _, entry := range entries {
			if !parented[entry.RevisionID] {
				state.Heads[fileID] = append(state.Heads[fileID], entry.RevisionID)
			}
		}
		sort.Strings(state.Heads[fileID])
		slices.SortFunc(entries, func(a, b File) int { return strings.Compare(a.RevisionID, b.RevisionID) })
		state.Files[fileID] = entries
		if roots != 1 || !acyclicFileHistory(entries, files) {
			return State{}, ErrIntegrity
		}
	}
	if !validHierarchy(state) {
		return State{}, ErrIntegrity
	}
	for _, value := range tombstones {
		if !sameStrings(state.Heads[value.FileID], value.ExpectedHeads) {
			return State{}, ErrIntegrity
		}
		state.Tombstoned[value.FileID] = true
		delete(state.Files, value.FileID)
		delete(state.Heads, value.FileID)
	}
	if len(state.Files) > authority.limits.MaxFiles {
		return State{}, ErrIntegrity
	}
	if !validHierarchy(state) {
		return State{}, ErrIntegrity
	}
	if inventory.Stored != nil {
		state.stored, state.unused = inventory.Stored, unusedBytes(files, state, inventory.Stored)
	}
	return state, nil
}

func acyclicFileHistory(entries []File, files map[string]File) bool {
	state := make(map[string]uint8, len(entries))
	var visit func(string) bool
	visit = func(revision string) bool {
		switch state[revision] {
		case 1:
			return false
		case 2:
			return true
		}
		state[revision] = 1
		for _, parent := range files[revision].Parents {
			if !visit(parent) {
				return false
			}
		}
		state[revision] = 2
		return true
	}
	for _, entry := range entries {
		if !visit(entry.RevisionID) {
			return false
		}
	}
	return true
}

func (authority *Authority) valid() error {
	if authority == nil || authority.store == nil || !authority.target.valid() {
		return ErrTarget
	}
	return nil
}

func (authority *Authority) validatePut(request PutRequest) error {
	if request.SameContent && (len(request.Bytes) != 0 || len(request.Parents) != 1) {
		return ErrInvalid
	}
	if !validID(request.FileID, "file") || !validID(request.OperationID, "op") || revisionID(request.FileID, request.OperationID) == "" || !validName(request.Name) || !validMIMEType(request.MIMEType) || int64(len(request.Bytes)) > authority.limits.MaxFileBytes || !validIDs(request.Parents, "revision") || request.ParentID != "" && !validID(request.ParentID, "file") || request.MIMEType == DirectoryMIMEType && len(request.Bytes) != 0 {
		if int64(len(request.Bytes)) > authority.limits.MaxFileBytes {
			return ErrTooLarge
		}
		return ErrInvalid
	}
	return nil
}

func (authority *Authority) preflightFile(state State, request PutRequest, holds content) (int64, error) {
	if !authority.limits.HierarchyWrites && (request.ParentID != "" || request.MIMEType == DirectoryMIMEType || holds.size == 0) {
		return 0, ErrInvalid
	}
	for _, previous := range state.Files[request.FileID] {
		if !authority.limits.HierarchyWrites && previous.ParentID != "" {
			return 0, ErrInvalid
		}
		if (previous.MIMEType == DirectoryMIMEType) != (request.MIMEType == DirectoryMIMEType) {
			return 0, ErrConflict
		}
	}
	if !validFileParent(state, request.FileID, request.ParentID) {
		return 0, ErrConflict
	}
	for id, history := range state.Files {
		if id == request.FileID {
			continue
		}
		for _, file := range history {
			if slices.Contains(state.Heads[id], file.RevisionID) && file.ParentID == request.ParentID && file.Name == request.Name {
				return 0, ErrConflict
			}
		}
	}
	if _, exists := state.Files[request.FileID]; !exists && len(state.Files) >= authority.limits.MaxFiles {
		return 0, ErrFull
	}
	// Put replaces all current heads of this file with its new revision.
	heads := maps.Clone(state.Heads)
	heads[request.FileID] = []string{revisionID(request.FileID, request.OperationID)}
	if state.recordCount+1+len(heads) > authority.limits.MaxFiles*2 {
		return 0, ErrFull
	}
	estimate := File{Type: FileCollection, FileID: request.FileID, RevisionID: revisionID(request.FileID, request.OperationID), OperationID: request.OperationID, Name: request.Name, MIMEType: request.MIMEType, Blob: Blob{CID: strings.Repeat("z", 512), MIMEType: request.MIMEType, Size: holds.size}, SHA256: holds.sha256, Size: holds.size, Parents: normalizeStrings(request.Parents), ParentID: request.ParentID}
	// Operation IDs have a fixed encoded size. Use the validated request ID
	// to measure each live file's canonical deletion record.
	reserved := int64(0)
	for fileID, expectedHeads := range heads {
		deletion, err := canonicalRecord(tombstoneID(fileID), tombstone{Type: TombstoneCollection, FileID: fileID, OperationID: request.OperationID, ExpectedHeads: expectedHeads})
		if err != nil {
			return 0, ErrIntegrity
		}
		reserved += int64(len(deletion.Key) + len(deletion.Value))
	}
	record, err := canonicalRecord(estimate.RevisionID, estimate)
	if err != nil || state.inventoryBytes+reserved+int64(len(record.Key)+len(record.Value)) > authority.limits.MaxInventoryBytes {
		return 0, ErrFull
	}
	return reserved, nil
}

func (authority *Authority) createOrMatch(ctx context.Context, expected MetadataRecord, deletionReserve int64) error {
	err := authority.store.CreateMetadata(ctx, authority.target, expected, deletionReserve)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrConflict) {
		return err
	}
	actual, readErr := authority.store.ReadMetadata(ctx, authority.target, expected.Key)
	if readErr != nil || !sameRecord(actual, expected) {
		return ErrConflict
	}
	return nil
}

// readBackPut reads new content back too. Kept content was read back when it was saved.
func (authority *Authority) readBackPut(ctx context.Context, expected MetadataRecord, file File, request PutRequest) error {
	if !request.SameContent {
		return authority.readBackFile(ctx, expected, file)
	}
	actual, err := authority.store.ReadMetadata(ctx, authority.target, expected.Key)
	if err != nil || !sameRecord(actual, expected) {
		return ErrIntegrity
	}
	return nil
}

func (authority *Authority) readBackFile(ctx context.Context, expected MetadataRecord, file File) error {
	actual, err := authority.store.ReadMetadata(ctx, authority.target, expected.Key)
	if err != nil || !sameRecord(actual, expected) {
		return ErrIntegrity
	}
	data, err := authority.store.ReadPrivate(ctx, authority.target, file.Blob.CID, authority.limits.MaxFileBytes)
	if err != nil || validateBlob(file.Blob, data, file.MIMEType) != nil || sha256Hex(data) != file.SHA256 {
		clear(data)
		return ErrIntegrity
	}
	clear(data)
	return nil
}

func (authority *Authority) readBackTombstone(ctx context.Context, expected MetadataRecord, value tombstone) error {
	actual, err := authority.store.ReadMetadata(ctx, authority.target, expected.Key)
	if err != nil || !sameRecord(actual, expected) {
		return ErrIntegrity
	}
	state, err := authority.recover(ctx)
	if err != nil || !state.Tombstoned[value.FileID] {
		return ErrIntegrity
	}
	return nil
}

func canonicalRecord(key string, value any) (MetadataRecord, error) {
	encoded, err := canonicalJSON(value)
	if err != nil || len(encoded) == 0 {
		return MetadataRecord{}, ErrInvalid
	}
	return MetadataRecord{Key: key, Value: encoded}, nil
}

func canonicalUnmarshal(raw json.RawMessage, output any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(output) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return false
	}
	encoded, err := canonicalJSON(output)
	return err == nil && bytes.Equal(encoded, raw)
}

func canonicalJSON(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return nil, ErrInvalid
	}
	return json.Marshal(decoded)
}

func recordType(raw json.RawMessage) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var object map[string]json.RawMessage
	if decoder.Decode(&object) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return "", ErrInvalid
	}
	value, ok := object["$type"]
	var kind string
	if !ok || json.Unmarshal(value, &kind) != nil {
		return "", ErrInvalid
	}
	return kind, nil
}

func validFile(file File, limits Limits) bool {
	return file.Type == FileCollection && validID(file.FileID, "file") && validID(file.RevisionID, "revision") && file.RevisionID == revisionID(file.FileID, file.OperationID) && validID(file.OperationID, "op") && validName(file.Name) && validMIMEType(file.MIMEType) && file.Size >= 0 && file.Size <= limits.MaxFileBytes && validBlobID(file.Blob.CID) && file.Blob.Size == file.Size && file.Blob.MIMEType == file.MIMEType && validSHA256(file.SHA256) && validIDs(file.Parents, "revision") && (file.ParentID == "" || validID(file.ParentID, "file")) && (file.MIMEType != DirectoryMIMEType || file.Size == 0 && file.SHA256 == sha256Hex(nil))
}

func validTombstone(value tombstone) bool {
	return value.Type == TombstoneCollection && validID(value.FileID, "file") && validID(value.OperationID, "op") && len(value.ExpectedHeads) > 0 && validIDs(value.ExpectedHeads, "revision")
}

func validateBlob(blob Blob, data []byte, mimeType string) error {
	if !validBlobID(blob.CID) || !validMIMEType(blob.MIMEType) || blob.MIMEType != mimeType || blob.Size != int64(len(data)) {
		return ErrIntegrity
	}
	return nil
}

func validBlobID(value string) bool {
	if value == "" || len(value) > 512 {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("-._~", character)) {
			return false
		}
	}
	return true
}

func validMIMEType(value string) bool {
	mediaType, params, err := mime.ParseMediaType(value)
	return err == nil && mediaType == value && len(params) == 0 && len(value) <= 255 && strings.Contains(value, "/")
}

func validName(value string) bool {
	return value != "" && len(value) <= 255 && !strings.ContainsAny(value, "\x00\r\n/")
}

func validID(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix+"-") || len(value) != len(prefix)+1+sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, prefix+"-"))
	return err == nil
}

func validIDs(values []string, prefix string) bool {
	if len(values) > MaxFiles {
		return false
	}
	return slices.Equal(values, normalizeStrings(values)) && func() bool {
		for _, value := range values {
			if !validID(value, prefix) {
				return false
			}
		}
		return true
	}()
}

func normalizeStrings(values []string) []string {
	// Record lists are always arrays, including the root revision's empty
	// parent set. Private source DAG-CBOR intentionally has no null JSON form.
	result := append([]string{}, values...)
	sort.Strings(result)
	return slices.Compact(result)
}

func sameStrings(left, right []string) bool {
	return slices.Equal(normalizeStrings(left), normalizeStrings(right))
}
func sameRecord(left, right MetadataRecord) bool {
	return left.Key == right.Key && bytes.Equal(left.Value, right.Value)
}
func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func cleanOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.ForceQuery {
		return "", fmt.Errorf("invalid origin")
	}
	// The provider transport still requires its explicit AllowHTTP test option.
	ip := net.ParseIP(parsed.Hostname())
	loopback := parsed.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopback) {
		return "", fmt.Errorf("invalid origin")
	}
	if parsed.String() != raw {
		return "", fmt.Errorf("noncanonical origin")
	}
	return raw, nil
}

// Namespace validates one exact permanent file Space URI.
func Namespace(space string) string {
	if !strings.HasPrefix(space, "at://") || strings.ContainsAny(space, "?# \t\r\n") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(space, "at://"), "/")
	if len(parts) != 4 || parts[1] != "space" || parts[3] == "*" || parts[2] != PersonalSpaceType {
		return ""
	}
	if _, err := syntax.ParseDID(parts[0]); err != nil {
		return ""
	}
	if _, err := syntax.ParseRecordKey(parts[3]); err != nil {
		return ""
	}
	return parts[2]
}
func AllowedCollection(collection string) bool {
	return collection == FileCollection || collection == TombstoneCollection || collection == ChunkCollection || collection == ManifestCollection
}
