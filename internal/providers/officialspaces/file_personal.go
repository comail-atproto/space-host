package officialspaces

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sort"
	"strings"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	cidlib "github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

// FilePersonalPinnedEpoch is the separate record-chunk wire profile for
// actor-private files. It is not a claim that an operator has qualified the
// profile's private-byte behavior on a live provider.
const FilePersonalPinnedEpoch = "spaces-alpha-20261015-file-personal-record-chunks-v1"

const (
	fileChunkBytes    = 192 << 10
	maxFileBytes      = fileauthority.MaxFileBytes
	maxFileChunkCount = (maxFileBytes + fileChunkBytes - 1) / fileChunkBytes
	// The authenticated source reader retains at most 64 MiB of records. File
	// records are base64 JSON (and therefore no smaller in DAG-CBOR), so leave
	// room for canonical file metadata and source framing before any write.
	maxFileSourceRecordBytes = fileauthority.MaxSourceRecordBytes
	fileMetadataReservation  = 1 << 20
	// The upload permission names only this type, whatever the file holds.
	fileBlobUploadType = "application/octet-stream"
)

// FilePersonalConfig keeps the file profile separate from mailbox and calendar
// transport configuration. PrivateByteTransportQualified is default-off. It
// may be enabled only after the configured provider has completed the required
// independent privacy and recovery qualification.
type FilePersonalConfig struct {
	Config
	PrivateByteTransportQualified bool
	// CleanupReport adds the stored bytes to each file list. It is default-off.
	CleanupReport bool
}

// FilePersonalClient exposes the private file transport. It never reads from a
// public blob endpoint.
type FilePersonalClient struct {
	client                        *Client
	privateByteTransportQualified bool
	cleanupReport                 bool
}

// NewFilePersonal constructs an actor-owned file transport with a dedicated
// Space type, epoch, collections, and record validator.
func NewFilePersonal(config FilePersonalConfig, writer WriterSource, reader CredentialSource) (*FilePersonalClient, error) {
	if config.SpaceAuthorityDID != config.RepoDID || config.ApplicationRecordValidator == nil {
		return nil, repository.ErrTarget
	}
	validate := config.ApplicationRecordValidator
	config.ApplicationRecordValidator = func(repoDID, collection, rkey string, value json.RawMessage) error {
		if err := validateFilePersonalRecord(collection, rkey, value); err != nil {
			return err
		}
		return validate(repoDID, collection, rkey, value)
	}
	if config.Epoch != FilePersonalPinnedEpoch {
		return nil, repository.ErrTarget
	}
	c, err := newClient(config.Config, writer, reader, config.Epoch)
	if err != nil {
		return nil, err
	}
	return &FilePersonalClient{client: c, privateByteTransportQualified: config.PrivateByteTransportQualified, cleanupReport: config.CleanupReport}, nil
}

func (c *FilePersonalClient) Target() Target { return c.client.Target() }
func (c *FilePersonalClient) ValidateApplicationCreate(create Create) error {
	return c.client.ValidateApplicationCreate(create)
}

// NewStore binds an authority store to the exact actor-owned file Space.
func (c *FilePersonalClient) NewStore(target fileauthority.Target) (*FileStore, error) {
	if c == nil || c.client == nil {
		return nil, fileauthority.ErrTarget
	}
	spaceKey, ok := parseFilePersonalTarget(c.client.target)
	if !ok {
		return nil, fileauthority.ErrTarget
	}
	expected, err := fileauthority.NewTarget(c.client.target.Origin, c.client.target.RepoDID, spaceKey)
	if err != nil || target != expected {
		return nil, fileauthority.ErrTarget
	}
	return &FileStore{client: c, target: target}, nil
}

func parseFilePersonalTarget(target Target) (string, bool) {
	if !ValidFilePersonalTarget(target.SpaceURI, target.Epoch) {
		return "", false
	}
	return strings.CutPrefix(target.SpaceURI, "at://"+target.RepoDID+"/space/"+fileauthority.Namespace(target.SpaceURI)+"/")
}

// FileStore implements the private-byte Store contract with append-only
// authenticated Space records. It is enabled only by the explicit provider
// qualification gate in FilePersonalConfig.
type FileStore struct {
	client *FilePersonalClient
	target fileauthority.Target
}

var _ fileauthority.PrivateByteStore = (*FileStore)(nil)

func (s *FileStore) ConfirmPrivateBytes(_ context.Context, target fileauthority.Target) error {
	if !s.isQualified(target) {
		return fileauthority.ErrPrivateBytesUnavailable
	}
	return nil
}

func (s *FileStore) WritePrivate(ctx context.Context, target fileauthority.Target, data []byte, mimeType string, deletionReserve int64) (fileauthority.Blob, error) {
	if !s.matchesTarget(target) {
		return fileauthority.Blob{}, fileauthority.ErrTarget
	}
	if !s.isQualified(target) {
		return fileauthority.Blob{}, fileauthority.ErrPrivateBytesUnavailable
	}
	if !validFileMIMEType(mimeType) || deletionReserve < 0 {
		return fileauthority.Blob{}, fileauthority.ErrInvalid
	}
	if len(data) > maxFileBytes {
		return fileauthority.Blob{}, fileauthority.ErrTooLarge
	}
	digest := fileSHA256(data)
	key := manifestRKey(digest, mimeType)
	saved := fileauthority.Blob{CID: key, MIMEType: mimeType, Size: int64(len(data))}
	records, err := s.readSource(ctx)
	if err != nil {
		return fileauthority.Blob{}, err
	}
	needsPermission := false
	// An existing manifest decides the format, so equal bytes never get two.
	if raw, exists := records[recordPath(fileauthority.ManifestCollection, key)]; exists {
		var manifest fileManifest
		if !canonicalFileJSON(raw, &manifest) || !validFileManifest(key, manifest) {
			return fileauthority.Blob{}, fileauthority.ErrConflict
		}
		if manifest.Raw != nil {
			return saved, nil
		}
	} else if len(data) > 0 {
		written, granted, err := s.writeBlob(ctx, records, data, digest, mimeType, deletionReserve)
		if err != nil {
			return fileauthority.Blob{}, err
		}
		if written {
			return saved, nil
		}
		needsPermission = !granted
	}
	refs := make([]fileChunkRef, 0, (len(data)+fileChunkBytes-1)/fileChunkBytes)
	creates := make([]fileCreate, 0, cap(refs)+1)
	seen := make(map[string]bool, cap(refs))
	for offset := 0; offset < len(data); offset += fileChunkBytes {
		end := offset + fileChunkBytes
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		digest := fileSHA256(chunk)
		record := fileChunk{Type: fileauthority.ChunkCollection, SHA256: digest, Size: len(chunk), DataBase64: base64.RawStdEncoding.EncodeToString(chunk)}
		raw, err := canonicalFileJSONValue(record)
		if err != nil {
			return fileauthority.Blob{}, fileauthority.ErrInvalid
		}
		if !seen[digest] {
			creates = append(creates, fileCreate{collection: fileauthority.ChunkCollection, rkey: chunkRKey(digest), value: raw})
			seen[digest] = true
		}
		refs = append(refs, fileChunkRef{RKey: chunkRKey(digest), SHA256: digest, Size: len(chunk)})
	}
	manifest := fileManifest{Type: fileauthority.ManifestCollection, SHA256: digest, Size: int64(len(data)), MIMEType: mimeType, Chunks: refs}
	rawManifest, err := canonicalFileJSONValue(manifest)
	if err != nil {
		return fileauthority.Blob{}, fileauthority.ErrInvalid
	}
	creates = append(creates, fileCreate{collection: fileauthority.ManifestCollection, rkey: key, value: rawManifest})
	pending, err := planCreates(records, creates, fileMetadataReservation+deletionReserve)
	if needsPermission && errors.Is(err, fileauthority.ErrFull) {
		return fileauthority.Blob{}, fileauthority.ErrNeedsUploadPermission
	}
	if err != nil {
		return fileauthority.Blob{}, err
	}
	// Three 192 KiB chunks, base64 encoded, fit the provider's 1 MB request
	// bound. Publish the manifest only after every chunk has been confirmed.
	chunks := make([]fileCreate, 0, len(pending))
	writeManifest := false
	for _, create := range pending {
		if create.collection == fileauthority.ChunkCollection {
			chunks = append(chunks, create)
		} else {
			writeManifest = true
		}
	}
	for start := 0; start < len(chunks); start += 3 {
		end := min(start+3, len(chunks))
		if end-start == 1 {
			chunk := chunks[start]
			if err := s.createExactRaw(ctx, chunk.collection, chunk.rkey, chunk.value); err != nil {
				return fileauthority.Blob{}, err
			}
			continue
		}
		batch := make([]Create, 0, end-start)
		for _, chunk := range chunks[start:end] {
			batch = append(batch, Create{Collection: chunk.collection, RKey: chunk.rkey, Value: chunk.value})
		}
		if _, err := s.client.client.CreateBatch(ctx, batch); errors.Is(err, repository.ErrExists) {
			// A retry or concurrent upload can already own part of this batch.
			// Confirm exact bytes individually before publishing any reference.
			for _, chunk := range chunks[start:end] {
				if err := s.createExactRaw(ctx, chunk.collection, chunk.rkey, chunk.value); err != nil {
					return fileauthority.Blob{}, err
				}
			}
		} else if err != nil {
			return fileauthority.Blob{}, err
		}
	}
	if writeManifest {
		if err := s.createExactRaw(ctx, fileauthority.ManifestCollection, key, rawManifest); err != nil {
			return fileauthority.Blob{}, err
		}
	}
	return saved, nil
}

// writeBlob uploads the file and then publishes the manifest that references
// it. Nothing is written when the member did not grant the upload permission or
// the PDS takes no blob of this size. An upload without a manifest stays
// unreferenced.
func (s *FileStore) writeBlob(ctx context.Context, records map[string]json.RawMessage, data []byte, digest, mimeType string, deletionReserve int64) (written, granted bool, err error) {
	manifest := fileManifest{Type: fileauthority.ManifestCollection, SHA256: digest, Size: int64(len(data)), MIMEType: mimeType, Chunks: []fileChunkRef{}}
	client := s.client.client
	// Without room for this small manifest, the permission would not help.
	if _, err := planCreates(records, nil, fileMetadataReservation+deletionReserve); err != nil {
		return false, false, err
	}
	err = client.withWriter(ctx, func(writer ScopedDoer) error {
		grant, ok := writer.(interface{ FileBlobUploadGranted() bool })
		if granted = ok && grant.FileBlobUploadGranted(); !granted {
			return nil
		}
		blob, err := client.uploadBlob(ctx, writer, data, fileBlobUploadType)
		var refused *ProviderError
		if errors.As(err, &refused) && refused.Status == http.StatusRequestEntityTooLarge {
			return nil
		}
		if errors.Is(err, mailbox.ErrIntegrity) || err == nil && !validFileBlob(blob, manifest) {
			return fileauthority.ErrIntegrity
		}
		manifest.Raw = &blob
		return err
	})
	if err != nil || manifest.Raw == nil {
		return false, granted, err
	}
	raw, err := canonicalFileJSONValue(manifest)
	if err != nil {
		return false, granted, fileauthority.ErrInvalid
	}
	if err := s.createExactRaw(ctx, fileauthority.ManifestCollection, manifestRKey(digest, mimeType), raw); err != nil {
		return false, granted, err
	}
	return true, granted, nil
}

func (s *FileStore) CreateMetadata(ctx context.Context, target fileauthority.Target, record fileauthority.MetadataRecord, deletionReserve int64) error {
	if !s.matchesTarget(target) {
		return fileauthority.ErrTarget
	}
	if !s.isQualified(target) {
		return fileauthority.ErrPrivateBytesUnavailable
	}
	if err := fileauthority.ValidateMetadataRecord(record); err != nil {
		return err
	}
	kind, _ := fileRecordType(record.Value)
	if !fileauthority.AllowedCollection(kind) {
		return fileauthority.ErrTarget
	}
	pending, err := s.preflightCreates(ctx, []fileCreate{{collection: kind, rkey: record.Key, value: record.Value}}, deletionReserve)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	return s.createExactRaw(ctx, kind, record.Key, record.Value)
}

func (s *FileStore) ReadMetadata(ctx context.Context, target fileauthority.Target, key string) (fileauthority.MetadataRecord, error) {
	if !s.matchesTarget(target) {
		return fileauthority.MetadataRecord{}, fileauthority.ErrTarget
	}
	if !s.isQualified(target) {
		return fileauthority.MetadataRecord{}, fileauthority.ErrPrivateBytesUnavailable
	}
	records, err := s.readSource(ctx)
	if err != nil {
		return fileauthority.MetadataRecord{}, err
	}
	for _, collection := range []string{fileauthority.FileCollection, fileauthority.TombstoneCollection} {
		if value, ok := records[recordPath(collection, key)]; ok {
			return fileauthority.MetadataRecord{Key: key, Value: append(json.RawMessage(nil), value...)}, nil
		}
	}
	return fileauthority.MetadataRecord{}, fileauthority.ErrNotFound
}

func (s *FileStore) Inventory(ctx context.Context, target fileauthority.Target, maxRecords int, maxBytes int64) (fileauthority.Inventory, error) {
	if !s.matchesTarget(target) || maxRecords < 1 || maxBytes < 1 {
		return fileauthority.Inventory{}, fileauthority.ErrTarget
	}
	if !s.isQualified(target) {
		return fileauthority.Inventory{}, fileauthority.ErrPrivateBytesUnavailable
	}
	records, err := s.readSource(ctx)
	if err != nil {
		return fileauthority.Inventory{}, err
	}
	keys := make([]string, 0)
	for path := range records {
		collection, _, _ := strings.Cut(path, "\x00")
		if collection == fileauthority.FileCollection || collection == fileauthority.TombstoneCollection {
			keys = append(keys, path)
		}
	}
	sort.Strings(keys)
	if len(keys) > maxRecords {
		return fileauthority.Inventory{}, fileauthority.ErrIntegrity
	}
	result := make([]fileauthority.MetadataRecord, 0, len(keys))
	var total int64
	for _, path := range keys {
		_, key, _ := strings.Cut(path, "\x00")
		value := records[path]
		total += int64(len(key) + len(value))
		if total > maxBytes {
			return fileauthority.Inventory{}, fileauthority.ErrIntegrity
		}
		result = append(result, fileauthority.MetadataRecord{Key: key, Value: append(json.RawMessage(nil), value...)})
	}
	inventory := fileauthority.Inventory{Records: result, Complete: true}
	if s.client.cleanupReport {
		inventory.Stored = storedFiles(records)
	}
	return inventory, nil
}

// storedFiles sizes each manifest with its chunks or blob. It returns nil when
// any manifest is damaged or names a missing chunk.
func storedFiles(records map[string]json.RawMessage) map[string]fileauthority.StoredFile {
	stored := map[string]fileauthority.StoredFile{}
	for path, raw := range records {
		collection, key, _ := strings.Cut(path, "\x00")
		if collection != fileauthority.ManifestCollection {
			continue
		}
		var manifest fileManifest
		if !canonicalFileJSON(raw, &manifest) || !validFileManifest(key, manifest) {
			return nil
		}
		file := fileauthority.StoredFile{RecordBytes: int64(len(raw)), Parts: map[string]int64{}}
		if manifest.Raw != nil {
			file.BlobBytes = manifest.Size
		}
		for _, reference := range manifest.Chunks {
			chunk, ok := records[recordPath(fileauthority.ChunkCollection, reference.RKey)]
			if !ok {
				return nil
			}
			file.Parts[reference.RKey] = int64(len(chunk))
		}
		stored[key] = file
	}
	return stored
}

func (s *FileStore) ReadPrivate(ctx context.Context, target fileauthority.Target, ref string, maxBytes int64) ([]byte, error) {
	if !s.matchesTarget(target) || maxBytes < 1 || !validManifestRKey(ref) {
		return nil, fileauthority.ErrTarget
	}
	if !s.isQualified(target) {
		return nil, fileauthority.ErrPrivateBytesUnavailable
	}
	records, err := s.readSource(ctx)
	if err != nil {
		return nil, err
	}
	raw, ok := records[recordPath(fileauthority.ManifestCollection, ref)]
	if !ok {
		return nil, fileauthority.ErrNotFound
	}
	var manifest fileManifest
	if !canonicalFileJSON(raw, &manifest) || !validFileManifest(ref, manifest) || manifest.Size > maxBytes {
		return nil, fileauthority.ErrIntegrity
	}
	if manifest.Raw != nil {
		return s.readBlob(ctx, manifest)
	}
	data := make([]byte, 0, manifest.Size)
	for _, reference := range manifest.Chunks {
		raw, ok := records[recordPath(fileauthority.ChunkCollection, reference.RKey)]
		if !ok {
			return nil, fileauthority.ErrIntegrity
		}
		var chunk fileChunk
		if !canonicalFileJSON(raw, &chunk) || !validFileChunk(reference.RKey, chunk) || chunk.SHA256 != reference.SHA256 || chunk.Size != reference.Size {
			return nil, fileauthority.ErrIntegrity
		}
		decoded, decodeErr := base64.RawStdEncoding.DecodeString(chunk.DataBase64)
		if decodeErr != nil || len(decoded) != chunk.Size || fileSHA256(decoded) != chunk.SHA256 || len(data)+len(decoded) > int(maxBytes) {
			clear(decoded)
			return nil, fileauthority.ErrIntegrity
		}
		data = append(data, decoded...)
		clear(decoded)
	}
	if int64(len(data)) != manifest.Size || fileSHA256(data) != manifest.SHA256 {
		clear(data)
		return nil, fileauthority.ErrIntegrity
	}
	return data, nil
}

// readBlob reads a blob that the authenticated manifest references. The read
// uses the Space endpoint with the file Space credential, never a public one.
func (s *FileStore) readBlob(ctx context.Context, manifest fileManifest) ([]byte, error) {
	client := s.client.client
	var data []byte
	err := client.withReader(ctx, func(credential ScopedDoer) error {
		query := targetQuery(client.target)
		query.Set("cid", manifest.Raw.Ref.Link)
		response, err := client.request(ctx, credential, http.MethodGet, getBlobEndpoint, query, nil, "", "*/*")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		// Hash checks identify the bytes, so the media type header is not trusted.
		data, err = io.ReadAll(io.LimitReader(response.Body, manifest.Size+1))
		if err != nil {
			return errors.New("officialspaces: read file blob")
		}
		if int64(len(data)) != manifest.Size || fileSHA256(data) != manifest.SHA256 {
			return fileauthority.ErrIntegrity
		}
		return nil
	})
	if err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

func (s *FileStore) matchesTarget(target fileauthority.Target) bool {
	return s != nil && s.client != nil && target == s.target
}

func (s *FileStore) isQualified(target fileauthority.Target) bool {
	return s.matchesTarget(target) && s.client.privateByteTransportQualified
}

func (s *FileStore) createExactRaw(ctx context.Context, collection, rkey string, value json.RawMessage) error {
	if err := validateFilePersonalRecord(collection, rkey, value); err != nil {
		return fileauthority.ErrInvalid
	}
	_, err := s.client.client.CreateBatch(ctx, []Create{{Collection: collection, RKey: rkey, Value: value}})
	if err == nil {
		return nil
	}
	if !errors.Is(err, repository.ErrExists) {
		return err
	}
	existing, readErr := s.client.client.InspectRecord(ctx, collection, rkey)
	normalized, normalizeErr := canonicalFileJSONValue(existing.Value)
	if readErr != nil || normalizeErr != nil || !bytes.Equal(normalized, value) {
		return fileauthority.ErrConflict
	}
	return nil
}

type fileCreate struct {
	collection string
	rkey       string
	value      json.RawMessage
}

func (s *FileStore) preflightCreates(ctx context.Context, creates []fileCreate, reserve int64) ([]fileCreate, error) {
	records, err := s.readSource(ctx)
	if err != nil {
		return nil, err
	}
	return planCreates(records, creates, reserve)
}

// planCreates drops records that already match and checks the source budget.
func planCreates(records map[string]json.RawMessage, creates []fileCreate, reserve int64) ([]fileCreate, error) {
	pending := make([]fileCreate, 0, len(creates))
	var total int64
	for _, value := range records {
		total += int64(len(value))
	}
	for _, create := range creates {
		if err := validateFilePersonalRecord(create.collection, create.rkey, create.value); err != nil {
			return nil, fileauthority.ErrInvalid
		}
		path := recordPath(create.collection, create.rkey)
		if existing, exists := records[path]; exists {
			if !bytes.Equal(existing, create.value) {
				return nil, fileauthority.ErrConflict
			}
			continue
		}
		total += int64(len(create.value))
		records[path] = create.value
		pending = append(pending, create)
	}
	if len(creates) > 0 && len(pending) == 0 {
		reserve = 0
	}
	if !fileSourceFits(total, reserve) {
		return nil, fileauthority.ErrFull
	}
	return pending, nil
}

func fileSourceFits(records, reserve int64) bool {
	return records >= 0 && reserve >= 0 && records <= maxFileSourceRecordBytes && reserve <= maxFileSourceRecordBytes-records
}

func (s *FileStore) readSource(ctx context.Context) (map[string]json.RawMessage, error) {
	target, source, err := s.client.client.ReadSourceAuthenticatedRecords(ctx)
	if err != nil {
		if !errors.Is(err, ErrUnwrittenRepository) {
			return nil, err
		}
		empty, emptyErr := s.client.ReadEmptyFileSource(ctx)
		if limited := repository.RateLimit(emptyErr); limited != nil {
			return nil, limited
		}
		if emptyErr != nil || empty == nil || empty.ValidateSeal() != nil || empty.Target() != s.client.Target() {
			return nil, fileauthority.ErrIntegrity
		}
		return map[string]json.RawMessage{}, nil
	}
	if target != s.client.Target() {
		return nil, fileauthority.ErrTarget
	}
	records := make(map[string]json.RawMessage, len(source))
	for _, record := range source {
		// The CAR verifies signatures, CIDs, completeness and allowed collections.
		// Byte payload semantics belong to the selected download, not every file.
		kind, err := fileRecordType(record.Value)
		if err != nil || kind != record.Collection || !fileauthority.AllowedCollection(record.Collection) {
			return nil, fileauthority.ErrIntegrity
		}
		path := recordPath(record.Collection, record.RKey)
		if _, exists := records[path]; exists {
			return nil, fileauthority.ErrIntegrity
		}
		records[path] = append(json.RawMessage(nil), record.Value...)
	}
	return records, nil
}

type fileChunk struct {
	Type       string `json:"$type"`
	SHA256     string `json:"sha256"`
	Size       int    `json:"size"`
	DataBase64 string `json:"dataBase64"`
}

type fileChunkRef struct {
	RKey   string `json:"rkey"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type fileManifest struct {
	Type     string         `json:"$type"`
	SHA256   string         `json:"sha256"`
	Size     int64          `json:"size"`
	MIMEType string         `json:"mimeType"`
	Chunks   []fileChunkRef `json:"chunks"`
	// Raw holds the bytes as one private PDS blob in place of chunks.
	Raw *mailbox.BlobRef `json:"raw,omitempty"`
}

func validateFilePersonalRecord(collection, rkey string, raw json.RawMessage) error {
	kind, err := fileRecordType(raw)
	if err != nil || kind != collection {
		return fileauthority.ErrInvalid
	}
	switch collection {
	case fileauthority.FileCollection:
		if err := fileauthority.ValidateMetadataRecord(fileauthority.MetadataRecord{Key: rkey, Value: raw}); err != nil {
			return err
		}
		var file fileauthority.File
		if !canonicalFileJSON(raw, &file) || !validManifestRKey(file.Blob.CID) {
			return fileauthority.ErrInvalid
		}
	case fileauthority.TombstoneCollection:
		return fileauthority.ValidateMetadataRecord(fileauthority.MetadataRecord{Key: rkey, Value: raw})
	case fileauthority.ChunkCollection:
		var chunk fileChunk
		if !canonicalFileJSON(raw, &chunk) || !validFileChunk(rkey, chunk) {
			return fileauthority.ErrInvalid
		}
	case fileauthority.ManifestCollection:
		var manifest fileManifest
		if !canonicalFileJSON(raw, &manifest) || !validFileManifest(rkey, manifest) {
			return fileauthority.ErrInvalid
		}
	default:
		return fileauthority.ErrInvalid
	}
	return nil
}

func canonicalFileJSON(raw json.RawMessage, output any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(output) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	encoded, err := canonicalFileJSONValue(output)
	return err == nil && bytes.Equal(encoded, raw)
}

func canonicalFileJSONValue(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, fileauthority.ErrInvalid
	}
	return json.Marshal(decoded)
}

func validFileChunk(rkey string, value fileChunk) bool {
	decoded, err := base64.RawStdEncoding.DecodeString(value.DataBase64)
	if err != nil || base64.RawStdEncoding.EncodeToString(decoded) != value.DataBase64 {
		return false
	}
	return value.Type == fileauthority.ChunkCollection && validChunkRKey(rkey) && value.Size > 0 && value.Size <= fileChunkBytes && len(decoded) == value.Size && validFileSHA256(value.SHA256) && value.SHA256 == fileSHA256(decoded) && rkey == chunkRKey(value.SHA256)
}

func validFileManifest(rkey string, value fileManifest) bool {
	if value.Type != fileauthority.ManifestCollection || !validManifestRKey(rkey) || value.Size < 0 || value.Size > maxFileBytes || !validFileMIMEType(value.MIMEType) || value.Chunks == nil || len(value.Chunks) > maxFileChunkCount || !validFileSHA256(value.SHA256) || rkey != manifestRKey(value.SHA256, value.MIMEType) || value.Size == 0 && value.SHA256 != fileSHA256(nil) {
		return false
	}
	if value.Raw != nil {
		return len(value.Chunks) == 0 && value.Size > 0 && validFileBlob(*value.Raw, value)
	}
	var size int64
	for _, reference := range value.Chunks {
		if !validChunkRKey(reference.RKey) || !validFileSHA256(reference.SHA256) || reference.RKey != chunkRKey(reference.SHA256) || reference.Size < 1 || reference.Size > fileChunkBytes {
			return false
		}
		size += int64(reference.Size)
	}
	return size == value.Size
}

// validFileBlob binds the blob CID to the manifest's own hash and size. The blob
// media type is separate because a PDS can detect a type from the bytes.
func validFileBlob(blob mailbox.BlobRef, manifest fileManifest) bool {
	if blob.Type != "blob" || blob.Size != manifest.Size || !validFileMIMEType(blob.MIMEType) || !validRawCID(blob.Ref.Link) {
		return false
	}
	parsed, err := cidlib.Decode(blob.Ref.Link)
	if err != nil {
		return false
	}
	digest, err := multihash.Decode(parsed.Hash())
	return err == nil && hex.EncodeToString(digest.Digest) == manifest.SHA256
}

func fileRecordType(raw json.RawMessage) (string, error) {
	var record struct {
		Type string `json:"$type"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&record) != nil || decoder.Decode(new(any)) != io.EOF || record.Type == "" {
		return "", fileauthority.ErrInvalid
	}
	return record.Type, nil
}

func validFileMIMEType(value string) bool {
	mediaType, params, err := mime.ParseMediaType(value)
	return err == nil && mediaType == value && len(params) == 0 && len(value) <= 255 && strings.Contains(value, "/")
}

func fileSHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func validFileSHA256(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func chunkRKey(digest string) string { return "chunk-" + digest }
func manifestRKey(digest, mimeType string) string {
	digest = fileSHA256([]byte("comail-file-manifest-v1\x00" + digest + "\x00" + mimeType))
	return "manifest-" + digest
}
func validChunkRKey(value string) bool {
	return len(value) == len("chunk-")+sha256.Size*2 && validFileSHA256(strings.TrimPrefix(value, "chunk-"))
}
func validManifestRKey(value string) bool {
	return len(value) == len("manifest-")+sha256.Size*2 && validFileSHA256(strings.TrimPrefix(value, "manifest-"))
}
func recordPath(collection, rkey string) string { return collection + "\x00" + rkey }

func ValidFilePersonalTarget(space, epoch string) bool {
	return epoch == FilePersonalPinnedEpoch && fileauthority.Namespace(space) == fileauthority.PersonalSpaceType
}
