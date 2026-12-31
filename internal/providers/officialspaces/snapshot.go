package officialspaces

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/repoverify"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/ipfs/go-cid"
	"github.com/ipld/go-ipld-prime/datamodel"
	cidlink "github.com/ipld/go-ipld-prime/linking/cid"
	"github.com/multiformats/go-multihash"
)

const (
	commitVersion          = 1
	commitContextDomain    = "atproto-space-v1"
	signedCommitType       = "com.atproto.space.defs#signedCommit"
	ltHashStateBytes       = repoverify.StateBytes
	maxCBORNestingDepth    = repoverify.MaxCBORNestingDepth
	maxCBORDataItems       = repoverify.MaxCBORDataItems
	maxCARHeaderBytes      = 64 * 1024
	maxCommitBlockBytes    = 64 * 1024
	maxIndexBlockBytes     = 64 * 1024 * 1024
	maxRecordBlockBytes    = 1 * 1024 * 1024
	maxRetainedRecordBytes = 64 * 1024 * 1024
	maxRepoRecords         = 100_000
)

var (
	ErrSnapshotVerification = errors.New("officialspaces: source snapshot verification failed")
	ErrReadUnavailable      = errors.New("officialspaces: snapshot read unavailable")
	ErrReadFailed           = errors.New("officialspaces: snapshot read failed")
	// These fixed errors retain the read boundary without retaining private causes.
	ErrReadCredential           = fmt.Errorf("%w: acquire read credential", ErrReadFailed)
	ErrReadTransport            = fmt.Errorf("%w: authenticated read transport", ErrReadFailed)
	ErrReadResponseVerification = fmt.Errorf("%w: authenticated response", ErrSnapshotVerification)
	// ErrSourceChanged means two individually verified reads disagree. It does
	// not classify malformed commits, signatures, targets, or bytes as transient.
	ErrSourceChanged = fmt.Errorf("%w: source changed during read", ErrSnapshotVerification)
	// ErrUnwrittenRepository identifies only a first getLatestCommit response
	// carrying the alpha's exact RepoNotFound code. A freshly created Space has
	// no signed commit until its first record write.
	ErrUnwrittenRepository = errors.New("officialspaces: repository has no commit")
)

// repoSigningKeyResolver is intentionally narrower than the credential-key
// resolver. Official repo commits are signed by the member's exact #atproto
// key, never the authority's optional #atproto_space key.
type repoSigningKeyResolver interface {
	ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error)
}

type signedRepoCommit struct {
	verified  bool
	Repo      string
	Space     string
	Version   int64
	Hash      []byte
	IKM       []byte
	Signature []byte
	MAC       []byte
	Revision  string
}

type strictJSONBytes []byte

func (value *strictJSONBytes) UnmarshalJSON(encoded []byte) error {
	var envelope struct {
		Bytes string `json:"$bytes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || envelope.Bytes == "" {
		return errors.New("invalid lex bytes")
	}
	decoded, err := base64.RawStdEncoding.DecodeString(envelope.Bytes)
	if err != nil || base64.RawStdEncoding.EncodeToString(decoded) != envelope.Bytes {
		return errors.New("invalid lex bytes")
	}
	*value = append((*value)[:0], decoded...)
	return nil
}

type indexedRecord struct {
	collection string
	rkey       string
	cid        cid.Cid
	value      []byte
}

// SourceRecord is one immutable defensive copy from a stable, exact-origin
// PDS read. Value is canonical DAG-CBOR, not JSON.
type SourceRecord struct {
	Collection string
	RKey       string
	CID        string
	Value      []byte
}

// SourceAuthenticatedRecord is the strict Lex JSON form of one record from a
// stable source-authenticated repository acquisition.
type SourceAuthenticatedRecord struct {
	Collection string
	RKey       string
	Value      json.RawMessage
}

// SourceAuthenticatedRepository is an opaque capability derived from a verified
// repository read at the exact authenticated PDS source.
type SourceAuthenticatedRepository struct {
	cache        *snapshotCache
	cacheKey     snapshotCacheKey
	cachedSource *SourceAuthenticatedRepository
	target       Target
	revision     string
	snapshotID   string
	commitCID    string
	indexCID     string
	repoHash     []byte
	records      []SourceRecord
	setHash      *ltHash
	seal         [sha256.Size]byte
}

// SourceMetadata is the identity of one sealed snapshot.
type SourceMetadata struct {
	Target     Target
	Revision   string
	SnapshotID string
	CommitCID  string
	IndexCID   string
}

// Metadata checks the seal once for every identity field. Each single-field
// accessor checks it again, and each check hashes every record.
func (r *SourceAuthenticatedRepository) Metadata() (SourceMetadata, error) {
	if !r.valid() {
		return SourceMetadata{}, ErrSnapshotVerification
	}
	return SourceMetadata{Target: r.target, Revision: r.revision, SnapshotID: r.snapshotID, CommitCID: r.commitCID, IndexCID: r.indexCID}, nil
}

// Inventory is Metadata with a copy of the records, under the same seal check.
func (r *SourceAuthenticatedRepository) Inventory() (SourceMetadata, []SourceRecord, error) {
	meta, err := r.Metadata()
	if err != nil {
		return SourceMetadata{}, nil, err
	}
	return meta, cloneSourceRecords(r.records), nil
}

func (r *SourceAuthenticatedRepository) Target() Target {
	if !r.valid() {
		return Target{}
	}
	return r.target
}

func (r *SourceAuthenticatedRepository) Revision() string {
	if !r.valid() {
		return ""
	}
	return r.revision
}

func (r *SourceAuthenticatedRepository) SnapshotID() string {
	if !r.valid() {
		return ""
	}
	return r.snapshotID
}

func (r *SourceAuthenticatedRepository) CommitCID() string {
	if !r.valid() {
		return ""
	}
	return r.commitCID
}

func (r *SourceAuthenticatedRepository) IndexCID() string {
	if !r.valid() {
		return ""
	}
	return r.indexCID
}

func (r *SourceAuthenticatedRepository) Records() []SourceRecord {
	if !r.valid() {
		return nil
	}
	return cloneSourceRecords(r.records)
}

// ValidateSeal checks only that this in-memory capability has not been
// mutated since its authenticated source read. It does not contact the PDS,
// re-resolve the DID, or independently prove authorship.
func (r *SourceAuthenticatedRepository) ValidateSeal() error {
	if !r.valid() {
		return ErrSnapshotVerification
	}
	return nil
}

func (r *SourceAuthenticatedRepository) String() string {
	return "officialspaces.SourceAuthenticatedRepository(redacted)"
}

func (r *SourceAuthenticatedRepository) GoString() string { return r.String() }

func (r *SourceAuthenticatedRepository) valid() bool {
	return r != nil && r.snapshotID != "" && r.commitCID != "" && r.indexCID != "" &&
		len(r.repoHash) == sha256.Size && supportsSourceEpoch(r.target.Epoch) && r.seal == r.snapshotSeal()
}

func (r *SourceAuthenticatedRepository) snapshotSeal() [sha256.Size]byte {
	sourceSealChecks.Add(1)
	hash := sha256.New()
	writer := bufio.NewWriterSize(hash, 4096)
	writeSnapshotField(writer, "comail-official-source-snapshot-v1")
	writeSnapshotField(writer, r.target.Origin)
	writeSnapshotField(writer, r.target.SpaceURI)
	writeSnapshotField(writer, r.target.RepoDID)
	writeSnapshotField(writer, r.target.Epoch)
	writeSnapshotField(writer, r.revision)
	writeSnapshotField(writer, r.snapshotID)
	writeSnapshotField(writer, r.commitCID)
	writeSnapshotField(writer, r.indexCID)
	writeSnapshotSize(writer, uint64(len(r.repoHash)))
	_, _ = writer.Write(r.repoHash)
	writeSnapshotSize(writer, uint64(len(r.records)))
	for _, record := range r.records {
		writeSnapshotField(writer, record.Collection)
		writeSnapshotField(writer, record.RKey)
		writeSnapshotField(writer, record.CID)
		writeSnapshotSize(writer, uint64(len(record.Value)))
		_, _ = writer.Write(record.Value)
	}
	_ = writer.Flush()
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func writeSnapshotField(writer io.Writer, value string) {
	writeSnapshotSize(writer, uint64(len(value)))
	_, _ = io.WriteString(writer, value)
}

func writeSnapshotSize(writer io.Writer, size uint64) {
	if buffered, ok := writer.(*bufio.Writer); ok {
		if buffered.Available() < 8 {
			_ = buffered.Flush()
		}
		_, _ = buffered.Write(binary.BigEndian.AppendUint64(buffered.AvailableBuffer(), size))
	} else {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], size)
		_, _ = writer.Write(encoded[:])
	}
}

func cloneSourceRecords(input []SourceRecord) []SourceRecord {
	result := make([]SourceRecord, len(input))
	for index, record := range input {
		result[index] = record
		result[index].Value = append([]byte(nil), record.Value...)
	}
	return result
}

// CurrentSourceSnapshotID checks the signed repository head with a fresh reader.
// The ID can only identify previously verified data for the same target and reader.
func (c *Client) CurrentSourceSnapshotID(ctx context.Context) (string, error) {
	if err := c.validateRepoSourceOrigin(ctx); err != nil {
		return "", err
	}
	var id string
	err := c.withReader(ctx, func(reader ScopedDoer) error {
		head, err := c.readVerifiedSourceCommit(ctx, reader)
		if err != nil {
			return err
		}
		id = sourceSnapshotID(c.target, head)
		return nil
	})
	return id, normalizeSnapshotError(err)
}

// ReadSourceAuthenticatedRepository checks the current commit under a fresh
// scoped credential. A changed head must agree with the verified repository
// read, whether it comes from an incremental refresh or a full export.
func (c *Client) ReadSourceAuthenticatedRepository(ctx context.Context) (*SourceAuthenticatedRepository, error) {
	var source *SourceAuthenticatedRepository
	err := c.withSourceAuthenticatedRepository(ctx, func(snapshot *SourceAuthenticatedRepository, _ ScopedDoer) error {
		source = snapshot
		return nil
	})
	return source, err
}

func (c *Client) withSourceAuthenticatedRepository(ctx context.Context, read func(*SourceAuthenticatedRepository, ScopedDoer) error) error {
	return c.readSourceAuthenticated(ctx, true, nil, nil, read)
}

// ReadGroupwareSourceRepository checks the signed head once, then returns the
// export only when it carries exactly that head. Calendar, Contacts and
// Personal Calendar/Sources are not part of the authority-v3 mailbox
// validation contract, so they do not need the trailing head check that proves
// a stable latest/CAR/latest read. Files and mailbox recovery keep that check.
func (c *Client) ReadGroupwareSourceRepository(ctx context.Context) (*SourceAuthenticatedRepository, error) {
	var source *SourceAuthenticatedRepository
	err := c.readSourceAuthenticated(ctx, false, nil, nil, func(snapshot *SourceAuthenticatedRepository, _ ScopedDoer) error {
		source = snapshot
		return nil
	})
	return source, err
}

// readSourceAuthenticated is the shared source read path. trailingHeadCheck
// keeps the second head check that mailbox recovery certifies; Calendar,
// Contacts and Personal Calendar/Sources pass false because they are not part
// of that contract.
//
// early, if set, runs alongside the first head check with the snapshot the
// cache holds, which that check has not confirmed yet. It may only start work
// whose result read re-checks against the confirmed snapshot.
func (c *Client) readSourceAuthenticated(ctx context.Context, trailingHeadCheck bool, early func(*SourceAuthenticatedRepository, ScopedDoer), prefetch func(ScopedDoer), read func(*SourceAuthenticatedRepository, ScopedDoer) error) error {
	key := snapshotCacheKey{target: c.target, readerDID: c.snapshotReaderDID, trailingHeadCheck: trailingHeadCheck}
	stopOrigin := messageread.Start(ctx, messageread.Origin)
	originErr := c.validateRepoSourceOrigin(ctx)
	stopOrigin()
	if originErr != nil {
		sourceSnapshots.invalidate(key)
		forgetAfterReadError(c.target, key.readerDID, originErr)
		return originErr
	}
	var readErr error
	var result *SourceAuthenticatedRepository
	var cacheRead bool
	err := c.withReader(ctx, func(credential ScopedDoer) error {
		// Keep the credential open until both the snapshot and any blob read
		// started for this request have finished.
		var pending sync.WaitGroup
		defer pending.Wait()
		if early != nil && key.readerDID != "" {
			if cached := sourceSnapshots.peek(key); cached != nil {
				handle := *cached
				handle.cache, handle.cacheKey, handle.cachedSource = sourceSnapshots, key, cached
				pending.Go(func() { early(&handle, credential) })
			}
		}
		stopCommit := messageread.Start(ctx, messageread.CommitFirst)
		before, err := c.readVerifiedSourceCommit(messageread.WithWorkerWait(ctx), credential)
		stopCommit()
		if err != nil {
			// RepoNotFound is the semantic unwritten-repository signal. The
			// experimental providers in the certification matrix currently map it
			// to either XRPC's usual 400 or HTTP's resource-oriented 404.
			if isRepoNotFound(err) {
				return fmt.Errorf("%w: %w", ErrUnwrittenRepository, err)
			}
			return err
		}
		if prefetch != nil {
			pending.Go(func() { prefetch(credential) })
		}
		if key.readerDID == "" {
			result, err = c.fetchSourceSnapshot(ctx, credential, before, trailingHeadCheck)
		} else {
			cacheRead = true
			result, err = sourceSnapshots.getOrFetch(ctx, key, before, func(previous *SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
				return c.refreshSourceSnapshot(ctx, credential, before, previous, trailingHeadCheck)
			})
		}
		pending.Wait()
		if err != nil {
			return err
		}
		// Give the callback its own handle; accessors copy the backing records.
		handle := *result
		if cacheRead {
			handle.cache, handle.cacheKey, handle.cachedSource = sourceSnapshots, key, result
		}
		readErr = read(&handle, credential)
		invalidateFailedReader(credential, readErr)
		return nil
	})
	if err != nil {
		if !cacheRead {
			sourceSnapshots.invalidate(key)
		}
		forgetAfterReadError(c.target, key.readerDID, err)
		return normalizeSnapshotError(err)
	}
	forgetAfterReadError(c.target, key.readerDID, readErr)
	return readErr
}

// SharesSnapshot reports whether both handles read the same cached snapshot.
func (s *SourceAuthenticatedRepository) SharesSnapshot(other *SourceAuthenticatedRepository) bool {
	return s != nil && other != nil && s.cachedSource != nil && s.cachedSource == other.cachedSource
}

func (c *Client) fetchSourceSnapshot(ctx context.Context, credential ScopedDoer, before signedRepoCommit, trailingHeadCheck bool) (*SourceAuthenticatedRepository, error) {
	carSnapshot, err := c.readSourceCAR(ctx, credential)
	if err != nil {
		return nil, err
	}
	// The export's signed commit is verified against the PDS origin, the index
	// set hash and this reader's key. It must be exactly the head checked just
	// before the export, so the export cannot add authority of its own.
	if !sameRepoState(before, carSnapshot.commit) {
		return nil, ErrSourceChanged
	}
	if trailingHeadCheck {
		after, err := c.readVerifiedSourceCommit(ctx, credential)
		if err != nil {
			return nil, err
		}
		if !sameRepoState(carSnapshot.commit, after) {
			return nil, ErrSourceChanged
		}
	}

	records := make([]SourceRecord, len(carSnapshot.records))
	for index, record := range carSnapshot.records {
		records[index] = SourceRecord{
			Collection: record.collection, RKey: record.rkey,
			CID: record.cid.String(), Value: append([]byte(nil), record.value...),
		}
	}
	snapshot := newSourceSnapshot(c.target, carSnapshot.commit, carSnapshot.commitCID, carSnapshot.indexCID, records, carSnapshot.setHash)
	if c.target.Epoch == GroupMailboxEpoch {
		return groupSnapshot(snapshot)
	}
	return snapshot, nil
}

func newSourceSnapshot(target Target, commit signedRepoCommit, commitCID, indexCID cid.Cid, records []SourceRecord, setHash *ltHash) *SourceAuthenticatedRepository {
	result := &SourceAuthenticatedRepository{
		target: target, revision: commit.Revision, snapshotID: sourceSnapshotID(target, commit),
		commitCID: commitCID.String(), indexCID: indexCID.String(),
		repoHash: bytes.Clone(commit.Hash), records: records, setHash: setHash,
	}
	result.seal = result.snapshotSeal()
	return result
}

func providerErrorIs(err error, status int, code string) bool {
	var providerErr *ProviderError
	return errors.As(err, &providerErr) && providerErr.Status == status && providerErr.Code == code
}

// ReadSourceAuthenticatedRecords returns one defensive record inventory from
// one stable source-authenticated repository acquisition. It is intended for
// bounded historical lookups that must not exchange a fresh delegated reader
// for every record in an immutable graph.
func (c *Client) ReadSourceAuthenticatedRecords(ctx context.Context) (Target, []SourceAuthenticatedRecord, error) {
	return readSourceRecords(ctx, c.target, c.ReadSourceAuthenticatedRepository)
}

// ReadGroupwareSourceRecords is the Calendar, Contacts and Personal
// Calendar/Sources counterpart of ReadSourceAuthenticatedRecords: one
// signed-head check and one matching export.
func (c *Client) ReadGroupwareSourceRecords(ctx context.Context) (Target, []SourceAuthenticatedRecord, error) {
	return readSourceRecords(ctx, c.target, c.ReadGroupwareSourceRepository)
}

func readSourceRecords(ctx context.Context, target Target, read func(context.Context) (*SourceAuthenticatedRepository, error)) (Target, []SourceAuthenticatedRecord, error) {
	source, err := read(ctx)
	if err != nil {
		return Target{}, nil, err
	}
	if source.ValidateSeal() != nil || source.Target() != target {
		return Target{}, nil, ErrSnapshotVerification
	}
	records, err := source.LexRecords()
	if err != nil {
		return Target{}, nil, err
	}
	return source.Target(), records, nil
}

// LexRecordsIn is LexRecords for the named collections only. It converts and
// copies only those records, which matters when a caller needs a few
// collections of a large mailbox.
func (r *SourceAuthenticatedRepository) LexRecordsIn(collections ...string) ([]SourceAuthenticatedRecord, error) {
	if !r.valid() {
		return nil, ErrSnapshotVerification
	}
	result := make([]SourceAuthenticatedRecord, 0)
	for _, record := range r.records {
		if !slices.Contains(collections, record.Collection) {
			continue
		}
		encoded, err := lexRecordJSON(record.Value)
		if err != nil {
			return nil, err
		}
		result = append(result, SourceAuthenticatedRecord{Collection: record.Collection, RKey: record.RKey, Value: encoded})
	}
	if !r.valid() {
		return nil, ErrSnapshotVerification
	}
	return result, nil
}

func lexRecordJSON(value []byte) ([]byte, error) {
	node, err := decodeCanonicalDAGCBOR(value)
	if err != nil || node.Kind() != datamodel.Kind_Map {
		return nil, ErrSnapshotVerification
	}
	lex, err := sourceNodeToLexJSON(node, 0)
	if err != nil {
		return nil, ErrSnapshotVerification
	}
	encoded, err := json.Marshal(lex)
	if err != nil || len(encoded) > maxRecordBlockBytes {
		return nil, ErrSnapshotVerification
	}
	return encoded, nil
}

// LexRecords returns defensive Lex JSON values from this authenticated source.
// Conversion preserves the source boundary; it does not validate app semantics.
func (r *SourceAuthenticatedRepository) LexRecords() ([]SourceAuthenticatedRecord, error) {
	if r.ValidateSeal() != nil {
		return nil, ErrSnapshotVerification
	}
	records := r.Records()
	result := make([]SourceAuthenticatedRecord, len(records))
	for index, record := range records {
		encoded, err := lexRecordJSON(record.Value)
		if err != nil {
			return nil, err
		}
		result[index] = SourceAuthenticatedRecord{
			Collection: record.Collection, RKey: record.RKey, Value: encoded,
		}
	}
	if r.ValidateSeal() != nil {
		return nil, ErrSnapshotVerification
	}
	return result, nil
}

func sourceNodeToLexJSON(node datamodel.Node, depth int) (any, error) {
	if node == nil || depth > maxCBORNestingDepth {
		return nil, ErrSnapshotVerification
	}
	switch node.Kind() {
	case datamodel.Kind_Map:
		result := make(map[string]any, node.Length())
		iterator := node.MapIterator()
		for !iterator.Done() {
			keyNode, valueNode, err := iterator.Next()
			if err != nil {
				return nil, ErrSnapshotVerification
			}
			key, err := keyNode.AsString()
			if err != nil {
				return nil, ErrSnapshotVerification
			}
			value, err := sourceNodeToLexJSON(valueNode, depth+1)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		return result, nil
	case datamodel.Kind_List:
		result := make([]any, 0, node.Length())
		iterator := node.ListIterator()
		for !iterator.Done() {
			_, valueNode, err := iterator.Next()
			if err != nil {
				return nil, ErrSnapshotVerification
			}
			value, err := sourceNodeToLexJSON(valueNode, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case datamodel.Kind_Null:
		return nil, nil
	case datamodel.Kind_Bool:
		return node.AsBool()
	case datamodel.Kind_Int:
		return node.AsInt()
	case datamodel.Kind_String:
		return node.AsString()
	case datamodel.Kind_Link:
		link, err := node.AsLink()
		if err != nil {
			return nil, ErrSnapshotVerification
		}
		var linkCID cid.Cid
		switch value := link.(type) {
		case cidlink.Link:
			linkCID = value.Cid
		case *cidlink.Link:
			linkCID = value.Cid
		default:
			return nil, ErrSnapshotVerification
		}
		if !linkCID.Defined() {
			return nil, ErrSnapshotVerification
		}
		return map[string]string{"$link": linkCID.String()}, nil
	default:
		return nil, ErrSnapshotVerification
	}
}

func (r *SourceAuthenticatedRepository) matchesCommit(commit signedRepoCommit) bool {
	return r != nil && commit.Version == commitVersion && commit.Revision == r.revision &&
		len(r.repoHash) == sha256.Size && hmac.Equal(commit.Hash, r.repoHash)
}

func (c *Client) validateRepoSourceOrigin(ctx context.Context) error {
	if c.repoKeys == nil {
		return fmt.Errorf("%w: repo signing-key resolver is unavailable", ErrSnapshotVerification)
	}
	return CheckRepoOrigin(ctx, c.repoKeys, c.target.RepoDID, c.origin)
}

// RepoSourceResolver finds the PDS that a DID document names.
type RepoSourceResolver = repoSigningKeyResolver

// CheckRepoOrigin returns TargetMismatch("repo_pds_origin") when the member's
// DID document names another PDS than origin, the member's stored PDS.
func CheckRepoOrigin(ctx context.Context, resolver RepoSourceResolver, did, origin string) error {
	origin, err := cleanOrigin(origin, true)
	if err != nil {
		return repository.TargetMismatch("repo_pds_endpoint")
	}
	repoDID, err := syntax.ParseDID(did)
	if err != nil {
		return fmt.Errorf("%w: invalid repo DID", ErrSnapshotVerification)
	}
	repoHost, _, err := resolver.ResolveRepoSource(ctx, repoDID, false)
	if err != nil {
		return fmt.Errorf("%w: resolve repo PDS", ErrSnapshotVerification)
	}
	cleanRepoHost, err := cleanOrigin(repoHost, true)
	if err != nil {
		return repository.TargetMismatch("repo_pds_endpoint")
	}
	if cleanRepoHost != origin {
		// The member's DID document names a different PDS than the stored binding.
		return repository.TargetMismatch("repo_pds_origin")
	}
	return nil
}

func (c *Client) readSourceCommit(ctx context.Context, credential ScopedDoer) (signedRepoCommit, error) {
	response, err := c.request(ctx, credential, http.MethodGet, getLatestCommitEndpoint, targetQuery(c.target), nil, "", "application/json")
	if err != nil {
		return signedRepoCommit{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return signedRepoCommit{}, decodeProviderError(response)
	}
	if verified, ok := response.Body.(*spacesdk.CommitBody); ok {
		return sdkSourceCommit(verified.Commit()), nil
	}
	var output struct {
		Commit struct {
			Type          string          `json:"$type"`
			Version       int64           `json:"ver"`
			Hash          strictJSONBytes `json:"hash"`
			IKM           strictJSONBytes `json:"ikm"`
			Signature     strictJSONBytes `json:"sig"`
			MAC           strictJSONBytes `json:"mac"`
			Revision      string          `json:"rev"`
			HabitatSigned json.RawMessage `json:"habitatSigned"`
		} `json:"commit"`
	}
	if err := decodeStrictBounded(response.Body, maxCommitBytes, &output); err != nil {
		return signedRepoCommit{}, fmt.Errorf("%w: invalid latest commit", ErrSnapshotVerification)
	}
	// A Lexicon ref to an object is unambiguous without $type. Preserve
	// compatibility with providers that emitted the legacy discriminator, but
	// reject any conflicting value rather than silently accepting another type.
	if len(output.Commit.HabitatSigned) != 0 && (c.target.Epoch != HabitatPinnedEpoch || string(output.Commit.HabitatSigned) != "false") {
		return signedRepoCommit{}, fmt.Errorf("%w: unsupported commit signer", ErrSnapshotVerification)
	}
	if output.Commit.Type != "" && output.Commit.Type != c.endpoint(signedCommitType) {
		return signedRepoCommit{}, fmt.Errorf("%w: invalid latest commit type", ErrSnapshotVerification)
	}
	return signedRepoCommit{
		Version: output.Commit.Version, Hash: append([]byte(nil), output.Commit.Hash...),
		IKM: append([]byte(nil), output.Commit.IKM...), Signature: append([]byte(nil), output.Commit.Signature...),
		MAC: append([]byte(nil), output.Commit.MAC...), Revision: output.Commit.Revision,
	}, nil
}

func (c *Client) readVerifiedSourceCommit(ctx context.Context, credential ScopedDoer) (signedRepoCommit, error) {
	commit, err := c.readSourceCommit(ctx, credential)
	if err != nil {
		return signedRepoCommit{}, err
	}
	return commit, verifyCommitConsistency(ctx, commit, c.target, c.repoKeys)
}

func sdkSourceCommit(commit spacesdk.Commit) signedRepoCommit {
	return signedRepoCommit{verified: true, Version: commit.Version, Repo: commit.Repo, Space: commit.Space, Revision: commit.Revision, Hash: commit.Data}
}

func (c *Client) readSourceCAR(ctx context.Context, credential ScopedDoer) (verifiedCAR, error) {
	if c.target.Epoch != HabitatPinnedEpoch {
		return c.readStockRepository(ctx, credential)
	}
	query := targetQuery(c.target)
	response, err := c.request(ctx, credential, http.MethodGet, getRepoEndpoint, query, nil, "", "application/vnd.ipld.car")
	if err != nil {
		return verifiedCAR{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return verifiedCAR{}, decodeProviderError(response)
	}
	mediaType, _, parseErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if parseErr != nil || !strings.EqualFold(mediaType, "application/vnd.ipld.car") {
		return verifiedCAR{}, fmt.Errorf("%w: repo export media type mismatch", ErrSnapshotVerification)
	}
	limited := &io.LimitedReader{R: response.Body, N: maxRepoStreamBytes + 1}
	snapshot, err := verifyFullSourceCAR(ctx, limited, c.target, c.repoKeys)
	if err != nil {
		return verifiedCAR{}, err
	}
	if limited.N <= 0 {
		return verifiedCAR{}, fmt.Errorf("%w: repo export exceeds safety bound", ErrSnapshotVerification)
	}
	return snapshot, nil
}

func sameRepoState(left, right signedRepoCommit) bool {
	return left.Version == right.Version && left.Revision == right.Revision && hmac.Equal(left.Hash, right.Hash)
}

type verifiedCAR struct {
	commit    signedRepoCommit
	commitCID cid.Cid
	indexCID  cid.Cid
	records   []indexedRecord
	setHash   *ltHash
}

func verifyFullSourceCAR(ctx context.Context, input io.Reader, target Target, resolver repoSigningKeyResolver) (verifiedCAR, error) {
	reader := bufio.NewReaderSize(input, 64*1024)
	headerBytes, err := readCARSection(reader, maxCARHeaderBytes)
	if err != nil {
		return verifiedCAR{}, fmt.Errorf("%w: invalid CAR header", ErrSnapshotVerification)
	}
	commitRoot, indexRoot, err := parseCARHeader(headerBytes)
	if err != nil {
		return verifiedCAR{}, err
	}

	commitCID, commitBytes, err := readCARBlock(reader, maxCommitBlockBytes)
	if err != nil || !commitCID.Equals(commitRoot) {
		return verifiedCAR{}, fmt.Errorf("%w: commit block must lead CAR", ErrSnapshotVerification)
	}
	commit, err := parseSignedCommitForEpoch(commitBytes, target.Epoch)
	if err != nil {
		return verifiedCAR{}, err
	}
	if err := verifyCommitConsistency(ctx, commit, target, resolver); err != nil {
		return verifiedCAR{}, err
	}

	indexCID, indexBytes, err := readCARBlock(reader, maxIndexBlockBytes)
	if err != nil || !indexCID.Equals(indexRoot) {
		return verifiedCAR{}, fmt.Errorf("%w: index block must follow commit", ErrSnapshotVerification)
	}
	entries, setHash, err := parseRepoIndexForEpoch(indexBytes, target.Epoch)
	if err != nil {
		return verifiedCAR{}, err
	}
	if !hmac.Equal(setHash[:], commit.Hash) {
		return verifiedCAR{}, fmt.Errorf("%w: index set hash did not match commit", ErrSnapshotVerification)
	}
	// Habitat orders value blocks lexically; the official alpha follows the
	// canonical CBOR map's length-first order. The index remains canonical in both.
	if target.Epoch == HabitatPinnedEpoch {
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].collection+"/"+entries[i].rkey < entries[j].collection+"/"+entries[j].rkey
		})
	}

	records := make([]indexedRecord, 0, len(entries))
	retainedBytes := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return verifiedCAR{}, err
		}
		blockCID, value, err := readCARBlock(reader, maxRecordBlockBytes)
		if err != nil || !blockCID.Equals(entry.cid) {
			return verifiedCAR{}, fmt.Errorf("%w: record block order or CID mismatch", ErrSnapshotVerification)
		}
		node, err := decodeCanonicalDAGCBOR(value)
		if err != nil || !recordTypeMatchesNode(node, entry.collection) {
			return verifiedCAR{}, fmt.Errorf("%w: record block is not canonical path-matching data", ErrSnapshotVerification)
		}
		retainedBytes += len(value)
		if retainedBytes > maxRetainedRecordBytes {
			return verifiedCAR{}, fmt.Errorf("%w: retained record bytes exceeded limit", ErrSnapshotVerification)
		}
		entry.value = append([]byte(nil), value...)
		records = append(records, entry)
	}
	if _, err := readCARSection(reader, maxRecordBlockBytes); !errors.Is(err, io.EOF) {
		return verifiedCAR{}, fmt.Errorf("%w: CAR contains extra or malformed blocks", ErrSnapshotVerification)
	}
	return verifiedCAR{commit: commit, commitCID: commitCID, indexCID: indexCID, records: records}, nil
}

func parseCARHeader(encoded []byte) (cid.Cid, cid.Cid, error) {
	node, err := decodeCanonicalDAGCBOR(encoded)
	if err != nil || node.Kind() != datamodel.Kind_Map || node.Length() != 2 || !exactMapKeys(node, "roots", "version") {
		return cid.Undef, cid.Undef, fmt.Errorf("%w: malformed CAR header", ErrSnapshotVerification)
	}
	versionNode, _ := node.LookupByString("version")
	version, err := versionNode.AsInt()
	if err != nil || version != 1 {
		return cid.Undef, cid.Undef, fmt.Errorf("%w: unsupported CAR version", ErrSnapshotVerification)
	}
	roots, _ := node.LookupByString("roots")
	if roots.Kind() != datamodel.Kind_List || roots.Length() != 2 {
		return cid.Undef, cid.Undef, fmt.Errorf("%w: CAR must have two ordered roots", ErrSnapshotVerification)
	}
	first, _ := roots.LookupByIndex(0)
	second, _ := roots.LookupByIndex(1)
	commitCID, okCommit := nodeCID(first)
	indexCID, okIndex := nodeCID(second)
	if !okCommit || !okIndex || !validDAGCBORCID(commitCID) || !validDAGCBORCID(indexCID) {
		return cid.Undef, cid.Undef, fmt.Errorf("%w: invalid CAR roots", ErrSnapshotVerification)
	}
	return commitCID, indexCID, nil
}

func parseSignedCommitForEpoch(encoded []byte, epoch string) (signedRepoCommit, error) {
	node, err := decodeCanonicalDAGCBOR(encoded)
	if err != nil {
		return signedRepoCommit{}, fmt.Errorf("%w: non-canonical signed commit: %v", ErrSnapshotVerification, err)
	}
	keys := []string{"ver", "hash", "ikm", "sig", "mac", "rev"}
	if epoch == HabitatPinnedEpoch {
		keys = append(keys, "habitatSigned")
	}
	if !supportsSourceEpoch(epoch) || node.Kind() != datamodel.Kind_Map || node.Length() != int64(len(keys)) || !exactMapKeys(node, keys...) {
		return signedRepoCommit{}, fmt.Errorf("%w: malformed signed commit map", ErrSnapshotVerification)
	}
	if epoch == HabitatPinnedEpoch {
		signerNode, _ := node.LookupByString("habitatSigned")
		hostSigned, err := signerNode.AsBool()
		if err != nil || hostSigned {
			return signedRepoCommit{}, fmt.Errorf("%w: unsupported commit signer", ErrSnapshotVerification)
		}
	}
	versionNode, _ := node.LookupByString("ver")
	version, err := versionNode.AsInt()
	if err != nil {
		return signedRepoCommit{}, fmt.Errorf("%w: malformed signed commit version", ErrSnapshotVerification)
	}
	result := signedRepoCommit{Version: version}
	for name, destination := range map[string]*[]byte{
		"hash": &result.Hash, "ikm": &result.IKM, "sig": &result.Signature, "mac": &result.MAC,
	} {
		value, _ := node.LookupByString(name)
		decoded, err := value.AsBytes()
		if err != nil {
			return signedRepoCommit{}, fmt.Errorf("%w: malformed signed commit bytes", ErrSnapshotVerification)
		}
		*destination = append([]byte(nil), decoded...)
	}
	revisionNode, _ := node.LookupByString("rev")
	result.Revision, err = revisionNode.AsString()
	if err != nil {
		return signedRepoCommit{}, fmt.Errorf("%w: malformed signed commit revision", ErrSnapshotVerification)
	}
	return result, nil
}

func parseRepoIndexForEpoch(encoded []byte, epoch string) ([]indexedRecord, [sha256.Size]byte, error) {
	node, err := decodeCanonicalDAGCBOR(encoded)
	if err != nil || node.Kind() != datamodel.Kind_Map || node.Length() > maxRepoRecords {
		return nil, [sha256.Size]byte{}, fmt.Errorf("%w: malformed or oversized repo index", ErrSnapshotVerification)
	}
	entries := make([]indexedRecord, 0, node.Length())
	setHash := newLtHash()
	iterator := node.MapIterator()
	for !iterator.Done() {
		keyNode, valueNode, err := iterator.Next()
		if err != nil {
			return nil, [sha256.Size]byte{}, fmt.Errorf("%w: malformed repo index entry", ErrSnapshotVerification)
		}
		path, err := keyNode.AsString()
		if err != nil {
			return nil, [sha256.Size]byte{}, fmt.Errorf("%w: non-string repo path", ErrSnapshotVerification)
		}
		collection, rkey, ok := parseRecordPath(path)
		recordCID, cidOK := nodeCID(valueNode)
		if !ok || !allowedCollectionForEpoch(collection, epoch) || !cidOK || !validDAGCBORCID(recordCID) {
			return nil, [sha256.Size]byte{}, fmt.Errorf("%w: invalid repo index path or CID", ErrSnapshotVerification)
		}
		entries = append(entries, indexedRecord{collection: collection, rkey: rkey, cid: recordCID})
		setHash.add(path + "/" + recordCID.String())
	}
	return entries, setHash.digest(), nil
}

func parseRecordPath(path string) (string, string, bool) {
	collection, rkey, found := strings.Cut(path, "/")
	if !found || collection == "" || rkey == "" || strings.Contains(rkey, "/") {
		return "", "", false
	}
	if _, err := syntax.ParseNSID(collection); err != nil {
		return "", "", false
	}
	if _, err := syntax.ParseRecordKey(rkey); err != nil {
		return "", "", false
	}
	return collection, rkey, true
}

func verifyCommitConsistency(ctx context.Context, commit signedRepoCommit, target Target, resolver repoSigningKeyResolver) error {
	if _, err := syntax.ParseTID(commit.Revision); err != nil {
		return fmt.Errorf("%w: malformed commit revision", ErrSnapshotVerification)
	}
	if commit.verified {
		if commit.Version != 1 || len(commit.Hash) != sha256.Size || commit.Repo != target.RepoDID || commit.Space != target.SpaceURI {
			return ErrSnapshotVerification
		}
		return nil
	}
	if commit.Version != commitVersion || len(commit.Hash) != sha256.Size || len(commit.IKM) != sha256.Size ||
		len(commit.MAC) != sha256.Size || len(commit.Signature) != 64 || resolver == nil {
		return fmt.Errorf("%w: malformed commit", ErrSnapshotVerification)
	}
	did, err := syntax.ParseDID(target.RepoDID)
	if err != nil || !supportsSourceEpoch(target.Epoch) || target.SpaceURI == "" || len(target.SpaceURI) > 0xffff || len(target.RepoDID) > 0xffff || len(commit.Revision) > 0xffff {
		return fmt.Errorf("%w: commit target mismatch", ErrSnapshotVerification)
	}
	if target.Epoch != HabitatPinnedEpoch {
		if ctx == nil || ctx.Err() != nil {
			return ErrSnapshotVerification
		}
		origin, key, err := resolver.ResolveRepoSource(ctx, did, true)
		if err != nil || key == nil || !exactStockOrigin(origin, target.Origin) || ctx.Err() != nil {
			return ErrSnapshotVerification
		}
		wire := map[string]any{"ver": commit.Version, "rev": commit.Revision}
		for name, value := range map[string][]byte{"hash": commit.Hash, "ikm": commit.IKM, "sig": commit.Signature, "mac": commit.MAC} {
			wire[name] = map[string]string{"$bytes": base64.RawStdEncoding.EncodeToString(value)}
		}
		encoded, _ := json.Marshal(wire)
		input := legacyCommitInput{target: target, signingKey: key.DIDKey(), encoded: string(encoded)}
		if verifiedLegacyCommits.contains(input) {
			return nil
		}
		var valid bool
		if spacesdk.Call(ctx, map[string]any{"action": "legacyCommit", "space": target.SpaceURI, "repo": target.RepoDID, "signingKey": input.signingKey, "commit": input.encoded}, nil, &valid) != nil || !valid {
			return ErrSnapshotVerification
		}
		verifiedLegacyCommits.add(input)
		return nil
	}
	contextBytes := commitContext(target.SpaceURI, target.RepoDID, commit.Revision, commit.IKM)
	// Habitat uses HKDF Extract + Expand, with SHA-256 and no salt.
	extract := hmac.New(sha256.New, make([]byte, sha256.Size))
	_, _ = extract.Write(commit.IKM)
	wantMAC := computeCommitMAC(extract.Sum(nil), contextBytes, commit.Hash)
	if !hmac.Equal(wantMAC, commit.MAC) {
		return fmt.Errorf("%w: commit MAC mismatch", ErrSnapshotVerification)
	}
	repoHost, key, err := resolver.ResolveRepoSource(ctx, did, true)
	cleanRepoHost, hostErr := cleanOrigin(repoHost, true)
	if err != nil || hostErr != nil || cleanRepoHost != target.Origin || key == nil {
		return fmt.Errorf("%w: repo source identity mismatch", ErrSnapshotVerification)
	}
	if err := key.HashAndVerify(contextBytes, commit.Signature); err != nil {
		return fmt.Errorf("%w: invalid commit signature", ErrSnapshotVerification)
	}
	return nil
}

func commitContext(space, author, revision string, ikm []byte) []byte {
	result := make([]byte, 0, len(commitContextDomain)+8+len(space)+len(author)+len(revision)+len(ikm))
	result = append(result, commitContextDomain...)
	for _, field := range [][]byte{[]byte(space), []byte(author), []byte(revision), ikm} {
		result = binary.BigEndian.AppendUint16(result, uint16(len(field)))
		result = append(result, field...)
	}
	return result
}

func computeCommitMAC(ikm, contextBytes, hash []byte) []byte {
	// The pinned alpha calls noble's HKDF Expand directly, treating IKM as the
	// pseudorandom key. One SHA-256 output block is sufficient for 32 bytes.
	expander := hmac.New(sha256.New, ikm)
	_, _ = expander.Write(contextBytes)
	_, _ = expander.Write([]byte{1})
	key := expander.Sum(nil)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(hash)
	return mac.Sum(nil)
}

type ltHash struct{ repoverify.LtHash }

func newLtHash() *ltHash                       { return &ltHash{} }
func (hash *ltHash) add(element string)        { hash.Add(element) }
func (hash *ltHash) remove(element string)     { hash.Remove(element) }
func (hash *ltHash) digest() [sha256.Size]byte { return hash.Digest() }

func ltHashDigest(elements []string) [sha256.Size]byte {
	hash := newLtHash()
	for _, element := range elements {
		hash.add(element)
	}
	return hash.digest()
}

func readCARSection(reader *bufio.Reader, limit int) ([]byte, error) {
	length, err := readCanonicalUvarint(reader)
	if err != nil {
		return nil, err
	}
	if length == 0 || length > uint64(limit) {
		return nil, ErrSnapshotVerification
	}
	encoded := make([]byte, int(length))
	if _, err := io.ReadFull(reader, encoded); err != nil {
		return nil, err
	}
	return encoded, nil
}

func readCanonicalUvarint(reader *bufio.Reader) (uint64, error) {
	var encoded [binary.MaxVarintLen64]byte
	for index := range encoded {
		value, err := reader.ReadByte()
		if err != nil {
			return 0, err
		}
		encoded[index] = value
		if value&0x80 != 0 {
			continue
		}
		length := index + 1
		decoded, consumed := binary.Uvarint(encoded[:length])
		if consumed != length {
			return 0, ErrSnapshotVerification
		}
		var canonical [binary.MaxVarintLen64]byte
		canonicalLength := binary.PutUvarint(canonical[:], decoded)
		if canonicalLength != length || !bytes.Equal(canonical[:canonicalLength], encoded[:length]) {
			return 0, ErrSnapshotVerification
		}
		return decoded, nil
	}
	return 0, ErrSnapshotVerification
}

func readCARBlock(reader *bufio.Reader, dataLimit int) (cid.Cid, []byte, error) {
	section, err := readCARSection(reader, dataLimit+256)
	if err != nil {
		return cid.Undef, nil, err
	}
	consumed, blockCID, err := cid.CidFromBytes(section)
	if err != nil || consumed <= 0 || consumed >= len(section) || !validDAGCBORCID(blockCID) {
		return cid.Undef, nil, ErrSnapshotVerification
	}
	data := section[consumed:]
	if len(data) > dataLimit {
		return cid.Undef, nil, ErrSnapshotVerification
	}
	recomputed, err := blockCID.Prefix().Sum(data)
	if err != nil || !recomputed.Equals(blockCID) {
		return cid.Undef, nil, ErrSnapshotVerification
	}
	return blockCID, data, nil
}

func decodeCanonicalDAGCBOR(encoded []byte) (datamodel.Node, error) {
	node, err := repoverify.CanonicalDAGCBOR(encoded)
	if err != nil {
		return nil, ErrSnapshotVerification
	}
	return node, nil
}

func exactMapKeys(node datamodel.Node, expected ...string) bool {
	want := make(map[string]struct{}, len(expected))
	for _, key := range expected {
		want[key] = struct{}{}
	}
	iterator := node.MapIterator()
	for !iterator.Done() {
		keyNode, _, err := iterator.Next()
		if err != nil {
			return false
		}
		key, err := keyNode.AsString()
		if err != nil {
			return false
		}
		if _, ok := want[key]; !ok {
			return false
		}
		delete(want, key)
	}
	return len(want) == 0
}

func nodeCID(node datamodel.Node) (cid.Cid, bool) {
	link, err := node.AsLink()
	if err != nil {
		return cid.Undef, false
	}
	switch value := link.(type) {
	case cidlink.Link:
		return value.Cid, true
	case *cidlink.Link:
		return value.Cid, true
	default:
		return cid.Undef, false
	}
}

func validDAGCBORCID(value cid.Cid) bool {
	prefix := value.Prefix()
	return value.Version() == 1 && prefix.Codec == cid.DagCBOR && prefix.MhType == multihash.SHA2_256 && prefix.MhLength == sha256.Size
}

func recordTypeMatchesNode(node datamodel.Node, collection string) bool {
	if node == nil || node.Kind() != datamodel.Kind_Map {
		return false
	}
	typeNode, err := node.LookupByString("$type")
	if err != nil {
		return false
	}
	recordType, err := typeNode.AsString()
	return err == nil && recordType == collection
}

func sourceSnapshotID(target Target, commit signedRepoCommit) string {
	hash := sha256.New()
	// The hosted alpha creates a fresh signed commit envelope (including fresh
	// IKM) for every reader. Its commit and CAR-index CIDs can therefore change
	// while the authenticated repository state is unchanged. Bind the CAS ID to
	// the stable fields that sameRepoState verifies across latest/CAR/latest.
	writeSnapshotField(hash, "comail-official-source-root-v2")
	writeSnapshotField(hash, target.Origin)
	writeSnapshotField(hash, target.SpaceURI)
	writeSnapshotField(hash, target.RepoDID)
	writeSnapshotField(hash, target.Epoch)
	writeSnapshotField(hash, fmt.Sprintf("%d", commit.Version))
	writeSnapshotField(hash, commit.Revision)
	writeSnapshotField(hash, hex.EncodeToString(commit.Hash))
	return "sha256-" + hex.EncodeToString(hash.Sum(nil))
}

func normalizeSnapshotError(err error) error {
	var limited *repository.RateLimitError
	if errors.As(err, &limited) {
		return limited
	}
	if err == nil {
		return nil
	}
	// ProviderError contains only a bounded status and an allowlisted code; keep
	// it structurally so hosted certification can report protocol drift without
	// retaining a response body, request target, or credential.
	var providerErr *ProviderError
	if errors.As(err, &providerErr) {
		return err
	}
	for _, sentinel := range []error{
		context.Canceled, context.DeadlineExceeded, repository.ErrUnauthorized,
		repository.ErrRevoked, ErrReauthorizationRequired, ErrUnwrittenRepository, ErrReadUnavailable, ErrReadFailed, repository.ErrNotFound, repository.ErrTarget,
	} {
		if errors.Is(err, sentinel) {
			return err
		}
	}
	if errors.Is(err, ErrSnapshotVerification) {
		return err
	}
	return fmt.Errorf("%w: source read failed", ErrSnapshotVerification)
}
