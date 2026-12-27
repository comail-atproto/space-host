// Package officialspaces implements separate pinned AT Protocol Spaces alpha
// and Habitat transport profiles. It is deliberately append-only and does not
// implement repository.Repository: member repositories have no compare-and-swap
// mutation path in Comail's v3 authority model.
package officialspaces

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	cidlib "github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

const (
	// PinnedCompatibilityBaseCommit is the reviewed upstream alpha source/base
	// image compatibility pin. It is not a claim about which source commit the
	// hosted Bluesky service currently deploys.
	PinnedCompatibilityBaseCommit = "89deb9faca20e56fa2a262fe9746ed52bc1095ba"
	// PinnedEpoch names the exact observable API/schema behavior certified by
	// Comail. The hosted alpha exposes no authenticated deployment commit, so a
	// source-looking value here would falsely attest a deployment. Any provider
	// change must pass fresh hosted evidence for this behavior contract.
	PinnedEpoch = "spaces-alpha-20260824-app-validated-v4-confidentiality-v1-stable-snapshot-v2-mailbox-ffac1ed25e7e"
	// PinnedSchemaSetSHA256 identifies the exact reviewed five-schema mailbox
	// bundle accepted by this transport epoch.
	PinnedSchemaSetSHA256 = "ffac1ed25e7e8a07de6ea949b572b81020afb3b3700cf8c639805314dd97ab1a"

	uploadBlobEndpoint      = "com.atproto.repo.uploadBlob"
	applyWritesEndpoint     = "com.atproto.space.applyWrites"
	getRecordEndpoint       = "com.atproto.space.getRecord"
	listRecordsEndpoint     = "com.atproto.space.listRecords"
	listBlobsEndpoint       = "com.atproto.space.listBlobs"
	getBlobEndpoint         = "com.atproto.space.getBlob"
	getRepoEndpoint         = "com.atproto.space.getRepo"
	listRepoOpsEndpoint     = "com.atproto.space.listRepoOps"
	getLatestCommitEndpoint = "com.atproto.space.getLatestCommit"

	createType       = applyWritesEndpoint + "#create"
	createResultType = applyWritesEndpoint + "#createResult"

	maxWrites          = 200
	maxWriteRequest    = 1_000_000
	maxJSONResponse    = 2 * 1024 * 1024
	maxErrorResponse   = 64 * 1024
	maxCursorBytes     = 2048
	maxInventoryItems  = 100_000
	maxInventoryBytes  = 64 * 1024 * 1024
	maxInventoryPages  = 1000
	maxCommitBytes     = 64 * 1024
	maxRepoStreamBytes = 512 << 20

	// MaxApplicationValidatedCreateTranscriptPaths is a deliberately tight ceiling for
	// the short-lived destructive certification client. Production clients
	// leave transcript capture disabled with a zero Config limit.
	MaxApplicationValidatedCreateTranscriptPaths = 4096
)

// New record formats remain unwritable until the provider can enforce reader
// compatibility across independent clients and serialize admission with writes.
var ErrReaderCompatibilityRequired = errors.New("officialspaces: provider-enforced reader compatibility is required")

var allowedCollections = map[string]struct{}{
	mailbox.MessageCollection:               {},
	mailbox.MessageStateRevisionCollection:  {},
	mailbox.MessageStateOperationCollection: {},
	mailbox.FolderRevisionCollection:        {},
	mailbox.FolderOperationCollection:       {},
	mailbox.SubmissionIntentCollection:      {},
	mailbox.SubmissionAttemptCollection:     {},
	mailbox.SubmissionResultCollection:      {},
	mailbox.IMAPIdentityCollection:          {},
}

var knownProviderErrorCodes = map[string]struct{}{
	"BlobNotFound":        {},
	"FutureRev":           {},
	"InvalidCredential":   {},
	"InvalidCursor":       {},
	"InvalidRequest":      {},
	"InvalidSpaceMac":     {},
	"InvalidSpaceUri":     {},
	"RecordAlreadyExists": {},
	"RecordNotFound":      {},
	"RepoDeactivated":     {},
	"RepoNotFound":        {},
	"RepoSuspended":       {},
	"RepoTakendown":       {},
	"ScopeMissing":        {},
	"ScopeMissingError":   {},
	"SpaceDeleted":        {},
	"SpaceNotFound":       {},
}

// Doer sends one member-OAuth-authenticated request. Its implementation must
// bind the proof to the endpoint, refuse redirects before forwarding auth,
// and return only redacted errors.
type Doer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
}

// ScopedDoer is one short-lived, target-bound authenticated capability. Close
// destroys or releases its token and DPoP key material.
type ScopedDoer interface {
	Doer
	Close()
}

// Target is the exact transport destination supplied to both authentication
// lanes. It is wire configuration, not a provider registration or authority
// certificate.
type Target struct {
	Origin   string
	SpaceURI string
	RepoDID  string
	Epoch    string
}

// WriterSource lends a member-OAuth writer for one operation. The source owns
// encrypted session lifecycle; browser OAuth material must never cross this
// boundary or remain stored on Client.
type WriterSource interface {
	AcquireWriter(context.Context, Target) (ScopedDoer, error)
}

// CredentialSource acquires a fresh target-bound read capability for one
// complete read or recovery operation. Each profile's broker must supply its
// supported authentication method; the transport does not mint credentials.
// Sources may also implement SnapshotReaderDID() string to enable snapshot
// reuse. Every credential they lend for the target must represent that fixed
// DID and have the same whole-repository read scope.
type CredentialSource interface {
	AcquireReader(context.Context, Target) (ScopedDoer, error)
}

// SnapshotReaderDID returns the configured identity for this client's reader
// credentials. An empty DID means reads must not share cached results.
func (c *Client) SnapshotReaderDID() string { return c.snapshotReaderDID }

type SubmissionGrantSource interface {
	SubmissionCollectionsGranted(context.Context, Target) (bool, error)
}

type Config struct {
	Origin                                    string
	SpaceAuthorityDID                         string
	RepoDID                                   string
	SpaceKey                                  string
	Epoch                                     string
	AllowHTTP                                 bool
	RepoSigningKeys                           spacecredential.RepoSigningKeyResolver
	ApplicationValidatedCreateTranscriptLimit int
	// ApplicationRecordValidator enforces the exact pinned record profile
	// before the hosted provider receives a validate=false write. Recovery
	// independently validates a source-authenticated stable latest/CAR/latest
	// read from the trusted PDS and all referenced blobs again.
	ApplicationRecordValidator func(repoDID, collection, rkey string, value json.RawMessage) error
}

type Client struct {
	origin                             string
	target                             Target
	writer                             WriterSource
	reader                             CredentialSource
	snapshotReaderDID                  string
	inventoryBlobSlots                 chan struct{}
	repoKeys                           repoSigningKeyResolver
	applicationValidatedCreateLimit    int
	validateApplicationRecord          func(repoDID, collection, rkey string, value json.RawMessage) error
	applicationValidatedCreatesMu      sync.Mutex
	applicationValidatedCreates        []RecordCommitment
	applicationValidatedCreatesPending int
}

// SubmissionCollectionsGranted checks the active member grant that backs this
// client. A provider profile alone does not enable durable send operations.
func (c *Client) SubmissionCollectionsGranted(ctx context.Context) (bool, error) {
	if c == nil {
		return false, repository.ErrTarget
	}
	source, ok := c.writer.(SubmissionGrantSource)
	if !ok {
		return false, nil
	}
	return source.SubmissionCollectionsGranted(ctx, c.target)
}

func (c *Client) IMAPCollectionsGranted(ctx context.Context) (bool, error) {
	if c == nil {
		return false, repository.ErrTarget
	}
	source, ok := c.writer.(interface {
		IMAPCollectionsGranted(context.Context, Target) (bool, error)
	})
	if !ok {
		return false, nil
	}
	return source.IMAPCollectionsGranted(ctx, c.target)
}

func (c *Client) SubmissionReauthorizationRequired(ctx context.Context) (bool, error) {
	if c == nil {
		return false, repository.ErrTarget
	}
	source, ok := c.writer.(interface {
		SubmissionReauthorizationRequired(context.Context, Target) (bool, error)
	})
	if !ok {
		return false, nil
	}
	return source.SubmissionReauthorizationRequired(ctx, c.target)
}

// Create is one append-only permissioned-repo record creation. Value must be
// one complete JSON record whose $type exactly equals Collection.
type Create struct {
	Collection string
	RKey       string
	Value      json.RawMessage
}

type CreateResult struct {
	URI string `json:"uri"`
	CID string `json:"cid"`
}

// RecordPath is one credential-free collection/rkey pair whose exact target
// remains bound by Client.Target.
type RecordPath struct {
	Collection string
	RKey       string
}

// RecordCommitment binds one application-validated create path to the exact
// Lex JSON value submitted by Comail. It is not a provider record CID.
type RecordCommitment struct {
	Collection  string
	RKey        string
	ValueSHA256 string
}

// UnverifiedRecord is one query response bound to the transport target but not
// to a source-authenticated stable latest/CAR/latest read. It must not be
// passed to v3 reducers as authority evidence.
type UnverifiedRecord struct {
	URI        string
	Collection string
	RKey       string
	CID        string
	Value      json.RawMessage
}

type ProviderError struct {
	Status     int
	Code       string
	retryAfter int
	// Method is the XRPC method Comail called. It names our request, not reply text.
	Method string
}

func (e *ProviderError) HTTPStatus() int                { return e.Status }
func (e *ProviderError) RetryAfterSeconds() (int, bool) { return e.retryAfter - 1, e.retryAfter > 0 }

func (e *ProviderError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("officialspaces: HTTP %d", e.Status)
	}
	return fmt.Sprintf("officialspaces: HTTP %d (%s)", e.Status, e.Code)
}

// ErrReauthorizationRequired is the OAuth manager's fail-closed signal. The
// transport aliases it so broker and request errors retain errors.Is identity.
var ErrReauthorizationRequired = oauthclient.ErrReauthorizationRequired

func New(config Config, writer WriterSource, reader CredentialSource) (*Client, error) {
	if config.Epoch == GroupMailboxEpoch && config.SpaceAuthorityDID == config.RepoDID {
		return newClient(config, writer, reader, GroupMailboxEpoch)
	}
	return newClient(config, writer, reader, PinnedEpoch)
}

func newClient(config Config, writer WriterSource, reader CredentialSource, epoch string) (*Client, error) {
	if writer == nil {
		return nil, errors.New("officialspaces: member OAuth doer is required")
	}
	if reader == nil {
		return nil, errors.New("officialspaces: read credential source is required")
	}
	if config.ApplicationRecordValidator == nil {
		return nil, errors.New("officialspaces: application record validator is required")
	}
	if config.ApplicationValidatedCreateTranscriptLimit < 0 ||
		config.ApplicationValidatedCreateTranscriptLimit > MaxApplicationValidatedCreateTranscriptPaths {
		return nil, errors.New("officialspaces: unsafe application-validated-create transcript limit")
	}
	if config.Epoch != epoch {
		return nil, fmt.Errorf("%w: official Spaces pinned epoch mismatch", repository.ErrUnsupported)
	}
	spaceDID, err := syntax.ParseDID(config.SpaceAuthorityDID)
	if err != nil {
		return nil, errors.New("officialspaces: exact space authority DID is required")
	}
	repoDID, err := syntax.ParseDID(config.RepoDID)
	if err != nil {
		return nil, errors.New("officialspaces: exact member repo DID is required")
	}
	key, err := syntax.ParseRecordKey(config.SpaceKey)
	if err != nil || key.String() == "*" {
		return nil, errors.New("officialspaces: exact space key is required")
	}
	origin, err := cleanOrigin(config.Origin, config.AllowHTTP)
	if err != nil {
		return nil, err
	}
	spaceType := mailbox.MailboxSpaceType
	if ns := CalendarSpaceTypeForEpoch(epoch); ns != "" {
		spaceType = ns
	} else if epoch == FilePersonalPinnedEpoch {
		spaceType = fileauthority.PersonalSpaceType
	} else if epoch == contacts.PinnedEpoch {
		spaceType = contacts.SpaceType
	}

	target := Target{
		Origin:   origin,
		SpaceURI: "at://" + spaceDID.String() + "/space/" + spaceType + "/" + key.String(),
		RepoDID:  repoDID.String(),
		Epoch:    epoch,
	}
	var targetErr error
	if epoch == CalendarPinnedEpoch || epoch == CalendarCanonicalEpoch {
		_, targetErr = calendar.ParseSpaceURI(target.SpaceURI)
	} else if personalEpoch(epoch) {
		owner, err := calendar.ParsePersonalSpaceURI(target.SpaceURI)
		targetErr = err
		if owner != repoDID.String() {
			targetErr = repository.ErrTarget
		}
	} else if epoch == FilePersonalPinnedEpoch {
		expected, err := fileauthority.NewTarget(origin, repoDID.String(), key.String())
		targetErr = err
		if expected.SpaceURI != target.SpaceURI {
			targetErr = repository.ErrTarget
		}
	} else if epoch == contacts.PinnedEpoch {
		owner, err := contacts.ParseSpaceURI(target.SpaceURI)
		targetErr = err
		if owner != repoDID.String() {
			targetErr = repository.ErrTarget
		}
	} else {
		targetErr = target.repositoryTarget().ValidateFor(repoDID.String())
	}
	if targetErr != nil {
		return nil, repository.ErrTarget
	}
	var snapshotReaderDID string
	if source, ok := reader.(interface{ SnapshotReaderDID() string }); ok {
		if did, err := syntax.ParseDID(source.SnapshotReaderDID()); err == nil {
			snapshotReaderDID = did.String()
		}
	}
	return &Client{
		origin: origin, target: target, writer: writer, reader: reader, repoKeys: config.RepoSigningKeys,
		snapshotReaderDID:               snapshotReaderDID,
		inventoryBlobSlots:              make(chan struct{}, inventoryBlobParallelism),
		applicationValidatedCreateLimit: config.ApplicationValidatedCreateTranscriptLimit,
		validateApplicationRecord:       config.ApplicationRecordValidator,
	}, nil
}

// TransportID identifies wire compatibility only. It is not a provider
// registration or authority certificate.
func (c *Client) TransportID() string {
	if c.target.Epoch == HabitatPinnedEpoch {
		return "habitat-spaces-transport@" + HabitatPinnedEpoch
	}
	if c.target.Epoch == GroupMailboxEpoch {
		return "official-spaces-transport@" + GroupMailboxEpoch
	}
	return "official-spaces-transport@" + PinnedEpoch
}

// Target returns the credential-free exact transport binding. It contains no
// OAuth, delegation, or DPoP material and is safe to compare at adapter setup.
func (c *Client) Target() Target { return c.target }

// ValidateApplicationCreate runs the same exact record-local validation used
// by CreateBatch without acquiring OAuth credentials or contacting the PDS.
// Destructive certification uses it for negative schema probes before making
// any remote write.
func (c *Client) ValidateApplicationCreate(create Create) error {
	if c == nil {
		return mailbox.ErrInvalidRecord
	}
	if !allowedCollectionForEpoch(create.Collection, c.target.Epoch) || !validRecordKey(create.RKey) || !recordTypeMatches(create.Value, create.Collection) {
		return mailbox.ErrInvalidRecord
	}
	if err := c.validateApplicationRecord(c.target.RepoDID, create.Collection, create.RKey, create.Value); err != nil {
		return mailbox.ErrInvalidRecord
	}
	return nil
}

// ApplicationValidatedCreateCommitments returns a defensive transcript of
// exact values accepted by
// successful application-validated, validate=false applyWrites calls through
// this client. Certification compares it to a later source-authenticated inventory;
// this transcript is not source evidence by itself.
func (c *Client) ApplicationValidatedCreateCommitments() ([]RecordCommitment, bool) {
	if c == nil {
		return nil, false
	}
	c.applicationValidatedCreatesMu.Lock()
	defer c.applicationValidatedCreatesMu.Unlock()
	if c.applicationValidatedCreateLimit == 0 {
		return nil, false
	}
	return append([]RecordCommitment(nil), c.applicationValidatedCreates...), true
}

func (c *Client) UploadMessageBlob(ctx context.Context, raw []byte) (mailbox.BlobRef, error) {
	if len(raw) == 0 {
		return mailbox.BlobRef{}, mailbox.ErrInvalidRecord
	}
	if len(raw) > mailbox.MaxRawMessageBytes {
		return mailbox.BlobRef{}, mailbox.ErrMessageTooLarge
	}
	var blob mailbox.BlobRef
	err := c.withWriter(ctx, func(writer ScopedDoer) error {
		uploaded, err := c.uploadBlob(ctx, writer, raw, mailbox.MessageMIMEType)
		if err != nil {
			return err
		}
		if uploaded.MIMEType != mailbox.MessageMIMEType {
			return fmt.Errorf("%w: upload receipt metadata mismatch", mailbox.ErrIntegrity)
		}
		blob = uploaded
		return nil
	})
	return blob, err
}

// uploadBlob binds the receipt to the exact bytes. The caller checks the media
// type, because a PDS can detect another type from the bytes.
func (c *Client) uploadBlob(ctx context.Context, writer ScopedDoer, raw []byte, contentType string) (mailbox.BlobRef, error) {
	response, err := c.request(ctx, writer, http.MethodPost, uploadBlobEndpoint, nil, raw, contentType, "application/json")
	if err != nil {
		return mailbox.BlobRef{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return mailbox.BlobRef{}, decodeProviderError(response)
	}
	var output struct {
		Blob mailbox.BlobRef `json:"blob"`
	}
	if c.target.Epoch == HabitatPinnedEpoch {
		var habitatOutput struct {
			Blob mailbox.BlobRef `json:"blob"`
			CID  string          `json:"cid"`
		}
		if err := decodeStrictBounded(response.Body, maxJSONResponse, &habitatOutput); err != nil {
			return mailbox.BlobRef{}, err
		}
		if habitatOutput.CID != "" && habitatOutput.CID != habitatOutput.Blob.Ref.Link {
			return mailbox.BlobRef{}, fmt.Errorf("%w: upload receipt CIDs disagree", mailbox.ErrIntegrity)
		}
		output.Blob = habitatOutput.Blob
	} else if err := decodeStrictBounded(response.Body, maxJSONResponse, &output); err != nil {
		return mailbox.BlobRef{}, err
	}
	if output.Blob.Type != "blob" || output.Blob.Size != int64(len(raw)) {
		return mailbox.BlobRef{}, fmt.Errorf("%w: upload receipt metadata mismatch", mailbox.ErrIntegrity)
	}
	if !validBlobCID(output.Blob.Ref.Link, raw) {
		return mailbox.BlobRef{}, fmt.Errorf("%w: upload receipt CID is invalid", mailbox.ErrIntegrity)
	}
	return output.Blob, nil
}

// Recovery still accepts valid stored records; only creating the new formats
// is refused. There is no broker-local inventory or override for this limit.
func validateReaderCompatibleCreate(create Create) error {
	switch create.Collection {
	case mailbox.IMAPIdentityCollection, mailbox.FolderOperationCollection, mailbox.FolderRevisionCollection:
	default:
		return nil
	}
	var record struct {
		Kind        string `json:"kind"`
		OperationID string `json:"operationId"`
	}
	if err := json.Unmarshal(create.Value, &record); err != nil {
		return mailbox.ErrInvalidRecord
	}
	if create.Collection == mailbox.IMAPIdentityCollection {
		if record.Kind == "subscribe" || record.Kind == "unsubscribe" {
			return ErrReaderCompatibilityRequired
		}
	} else if strings.HasPrefix(record.OperationID, "initial-name-") && strings.Contains(record.OperationID, "-g") {
		return ErrReaderCompatibilityRequired
	}
	return nil
}

func (c *Client) CreateBatch(ctx context.Context, creates []Create) (results []CreateResult, resultErr error) {
	limit := maxWrites
	if c.target.Epoch == HabitatPinnedEpoch {
		limit = 100
	}
	if len(creates) == 0 || len(creates) > limit {
		return nil, mailbox.ErrInvalidRecord
	}
	writes := make([]wireCreate, len(creates))
	seen := make(map[string]struct{}, len(creates))
	for index, create := range creates {
		if err := c.ValidateApplicationCreate(create); err != nil {
			return nil, err
		}
		if err := validateReaderCompatibleCreate(create); err != nil {
			return nil, err
		}
		identity := create.Collection + "\x00" + create.RKey
		if _, duplicate := seen[identity]; duplicate {
			return nil, fmt.Errorf("%w: duplicate record creation", mailbox.ErrInvalidRecord)
		}
		seen[identity] = struct{}{}
		writes[index] = wireCreate{Type: createType, Collection: create.Collection, RKey: create.RKey, Value: create.Value}
		if c.target.Epoch == HabitatPinnedEpoch {
			writes[index].Type = c.endpoint(applyWritesEndpoint) + "#create"
			writes[index].Action = "create"
		}
	}
	validate := false
	input := struct {
		Space    string       `json:"space"`
		Repo     string       `json:"repo"`
		Validate *bool        `json:"validate"`
		Writes   []wireCreate `json:"writes"`
	}{Space: wireSpaceURI(c.target), Repo: c.target.RepoDID, Validate: &validate, Writes: writes}
	body, err := json.Marshal(input)
	if err != nil {
		return nil, errors.New("officialspaces: encode create batch")
	}
	if len(body) > maxWriteRequest {
		return nil, fmt.Errorf("%w: create batch exceeds provider limit", mailbox.ErrInvalidRecord)
	}
	var commitments []RecordCommitment
	if c.applicationValidatedCreateLimit > 0 {
		commitments = make([]RecordCommitment, len(creates))
		for index, create := range creates {
			valueSHA256, digestErr := ApplicationValueSHA256(create.Value)
			if digestErr != nil {
				return nil, mailbox.ErrInvalidRecord
			}
			commitments[index] = RecordCommitment{
				Collection: create.Collection, RKey: create.RKey, ValueSHA256: valueSHA256,
			}
		}
		c.applicationValidatedCreatesMu.Lock()
		wouldRetain := len(c.applicationValidatedCreates) + c.applicationValidatedCreatesPending + len(commitments)
		if wouldRetain > c.applicationValidatedCreateLimit {
			c.applicationValidatedCreatesMu.Unlock()
			return nil, fmt.Errorf("%w: application-validated-create transcript capacity exceeded", mailbox.ErrIntegrity)
		}
		c.applicationValidatedCreatesPending += len(commitments)
		c.applicationValidatedCreatesMu.Unlock()
		defer func() {
			c.applicationValidatedCreatesMu.Lock()
			c.applicationValidatedCreatesPending -= len(commitments)
			if resultErr == nil {
				c.applicationValidatedCreates = append(c.applicationValidatedCreates, commitments...)
			}
			c.applicationValidatedCreatesMu.Unlock()
		}()
	}
	err = c.withWriter(ctx, func(writer ScopedDoer) error {
		response, err := c.request(ctx, writer, http.MethodPost, applyWritesEndpoint, nil, body, "application/json", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		var output struct {
			// rsky also returns commit metadata. Only the per-record results
			// below count as receipts.
			Commit *struct {
				Rev  string `json:"rev"`
				Hash string `json:"hash"`
			} `json:"commit"`
			Results []wireCreateResult `json:"results"`
		}
		if err := decodeStrictBounded(response.Body, maxJSONResponse, &output); err != nil {
			return err
		}
		if output.Results == nil || len(output.Results) != len(creates) {
			return fmt.Errorf("%w: incomplete create receipt", mailbox.ErrIntegrity)
		}
		results = make([]CreateResult, len(output.Results))
		for index, result := range output.Results {
			expectedURI, uriErr := c.recordURI(creates[index].Collection, creates[index].RKey)
			if uriErr != nil || result.Type != c.createResultType() || spaceuri.Internal(result.URI) != expectedURI || result.ValidationStatus != "" {
				return fmt.Errorf("%w: create receipt target or hosted validation mode mismatch", mailbox.ErrIntegrity)
			}
			if !validRecordCID(result.CID) {
				return fmt.Errorf("%w: create receipt CID is invalid", mailbox.ErrIntegrity)
			}
			results[index] = CreateResult{URI: expectedURI, CID: result.CID}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// ApplicationValueSHA256 returns a deterministic commitment to one Lex JSON
// value. Object keys are normalized by encoding/json; integer lexemes, array
// order, strings, booleans, and links remain semantically exact.
func ApplicationValueSHA256(value json.RawMessage) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return "", mailbox.ErrInvalidRecord
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", mailbox.ErrInvalidRecord
	}
	canonical, err := json.Marshal(decoded)
	if err != nil {
		return "", mailbox.ErrInvalidRecord
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte("comail-application-validated-lex-json-v1\x00"))
	_, _ = digest.Write(canonical)
	return "sha256-" + fmt.Sprintf("%x", digest.Sum(nil)), nil
}

func (c *Client) InspectRecord(ctx context.Context, collection, rkey string) (UnverifiedRecord, error) {
	if !allowedCollectionForEpoch(collection, c.target.Epoch) || !validRecordKey(rkey) {
		return UnverifiedRecord{}, mailbox.ErrInvalidRecord
	}
	var record UnverifiedRecord
	err := c.withReader(ctx, func(credential ScopedDoer) error {
		query := targetQuery(c.target)
		query.Set("collection", collection)
		query.Set("rkey", rkey)
		response, err := c.request(ctx, credential, http.MethodGet, getRecordEndpoint, query, nil, "", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		var output struct {
			URI   string          `json:"uri"`
			CID   string          `json:"cid"`
			Value json.RawMessage `json:"value"`
		}
		if err := decodeStrictBounded(response.Body, maxJSONResponse, &output); err != nil {
			return err
		}
		expectedURI, _ := c.recordURI(collection, rkey)
		if spaceuri.Internal(output.URI) != expectedURI {
			return repository.ErrTarget
		}
		if !validRecordCID(output.CID) || !recordTypeMatches(output.Value, collection) {
			return fmt.Errorf("%w: record target or content mismatch", mailbox.ErrIntegrity)
		}
		record = UnverifiedRecord{URI: expectedURI, Collection: collection, RKey: rkey, CID: output.CID, Value: output.Value}
		return nil
	})
	return record, err
}

// InspectRecords exhausts the bounded query pagination for diagnostics and
// retry inspection. Pages are not commit-pinned, so this inventory must never
// be treated as a verified authority snapshot.
func (c *Client) InspectRecords(ctx context.Context, collection string, excludeValues bool) ([]UnverifiedRecord, error) {
	if collection != "" && !allowedCollectionForEpoch(collection, c.target.Epoch) {
		return nil, mailbox.ErrInvalidRecord
	}
	var records []UnverifiedRecord
	err := c.withReader(ctx, func(credential ScopedDoer) error {
		var err error
		records, err = c.inspectRecords(ctx, credential, collection, excludeValues, maxInventoryItems)
		return err
	})
	return records, err
}

func (c *Client) inspectRecords(ctx context.Context, credential ScopedDoer, collection string, excludeValues bool, itemLimit int) ([]UnverifiedRecord, error) {
	var records []UnverifiedRecord
	err := func() error {
		query := targetQuery(c.target)
		query.Set("limit", "1000")
		query.Set("excludeValues", fmt.Sprint(excludeValues))
		if collection != "" {
			query.Set("collection", collection)
		}
		seenCursors := make(map[string]struct{})
		seenRecords := make(map[string]struct{})
		inventoryBytes := 0
		pages := 0
		for {
			pages++
			if pages > maxInventoryPages {
				return fmt.Errorf("%w: record inventory exceeds page bound", mailbox.ErrInvalidRecord)
			}
			response, err := c.request(ctx, credential, http.MethodGet, listRecordsEndpoint, query, nil, "", "application/json")
			if err != nil {
				return err
			}
			if response.StatusCode != http.StatusOK {
				err := decodeProviderError(response)
				_ = response.Body.Close()
				return err
			}
			var output struct {
				Cursor  string `json:"cursor,omitempty"`
				Records []struct {
					Collection string          `json:"collection"`
					RKey       string          `json:"rkey"`
					CID        string          `json:"cid"`
					Value      json.RawMessage `json:"value,omitempty"`
				} `json:"records"`
			}
			pageBytes, decodeErr := decodeStrictBoundedCount(response.Body, maxJSONResponse, &output)
			_ = response.Body.Close()
			if decodeErr != nil {
				return decodeErr
			}
			inventoryBytes += pageBytes
			if inventoryBytes > maxInventoryBytes {
				return fmt.Errorf("%w: record inventory exceeds byte bound", mailbox.ErrInvalidRecord)
			}
			if output.Records == nil {
				return fmt.Errorf("%w: record inventory is missing", mailbox.ErrIntegrity)
			}
			if (c.target.Epoch == AtmailMailboxPinnedEpoch || c.target.Epoch == AtmailStorePinnedEpoch) && len(output.Records) > itemLimit-len(records) {
				return ErrAtmailReadLimit
			}
			for _, item := range output.Records {
				if !allowedCollectionForEpoch(item.Collection, c.target.Epoch) || (collection != "" && item.Collection != collection) || !validRecordKey(item.RKey) || !validRecordCID(item.CID) {
					return fmt.Errorf("%w: malformed record inventory", mailbox.ErrIntegrity)
				}
				if excludeValues {
					if item.Value != nil {
						return fmt.Errorf("%w: metadata listing included a value", mailbox.ErrIntegrity)
					}
				} else if !recordTypeMatches(item.Value, item.Collection) {
					return fmt.Errorf("%w: record inventory content mismatch", mailbox.ErrIntegrity)
				}
				uri, _ := c.recordURI(item.Collection, item.RKey)
				if _, duplicate := seenRecords[uri]; duplicate {
					return fmt.Errorf("%w: duplicate record inventory item", mailbox.ErrIntegrity)
				}
				seenRecords[uri] = struct{}{}
				records = append(records, UnverifiedRecord{URI: uri, Collection: item.Collection, RKey: item.RKey, CID: item.CID, Value: item.Value})
				if len(records) > itemLimit {
					return fmt.Errorf("%w: record inventory exceeds safety bound", mailbox.ErrInvalidRecord)
				}
			}
			if output.Cursor == "" {
				return nil
			}
			if len(output.Cursor) > maxCursorBytes || strings.ContainsAny(output.Cursor, "\r\n") || len(output.Records) == 0 {
				return fmt.Errorf("%w: malformed record cursor", mailbox.ErrIntegrity)
			}
			expectedCursor := records[len(records)-1].URI
			if output.Cursor != wireSpaceURI(Target{SpaceURI: expectedCursor, Epoch: c.target.Epoch}) {
				return repository.ErrTarget
			}
			if _, repeated := seenCursors[output.Cursor]; repeated {
				return fmt.Errorf("%w: repeated record cursor", mailbox.ErrIntegrity)
			}
			seenCursors[output.Cursor] = struct{}{}
			query.Set("cursor", output.Cursor)
		}
	}()
	return records, err
}

func (c *Client) ListBlobs(ctx context.Context, since string) ([]string, error) {
	if since != "" {
		if _, err := syntax.ParseTID(since); err != nil {
			return nil, mailbox.ErrInvalidRecord
		}
	}
	var cids []string
	err := c.withReader(ctx, func(credential ScopedDoer) error {
		query := targetQuery(c.target)
		query.Set("limit", "1000")
		if since != "" {
			query.Set("since", since)
		}
		seenCursors := make(map[string]struct{})
		seenCIDs := make(map[string]struct{})
		inventoryBytes := 0
		pages := 0
		for {
			pages++
			if pages > maxInventoryPages {
				return fmt.Errorf("%w: blob inventory exceeds page bound", mailbox.ErrInvalidRecord)
			}
			response, err := c.request(ctx, credential, http.MethodGet, listBlobsEndpoint, query, nil, "", "application/json")
			if err != nil {
				return err
			}
			if response.StatusCode != http.StatusOK {
				err := decodeProviderError(response)
				_ = response.Body.Close()
				return err
			}
			var output struct {
				Cursor string   `json:"cursor,omitempty"`
				CIDs   []string `json:"cids"`
			}
			pageBytes, decodeErr := decodeStrictBoundedCount(response.Body, maxJSONResponse, &output)
			_ = response.Body.Close()
			if decodeErr != nil {
				return decodeErr
			}
			inventoryBytes += pageBytes
			if inventoryBytes > maxInventoryBytes {
				return fmt.Errorf("%w: blob inventory exceeds byte bound", mailbox.ErrInvalidRecord)
			}
			if output.CIDs == nil {
				return fmt.Errorf("%w: blob inventory is missing", mailbox.ErrIntegrity)
			}
			for _, cid := range output.CIDs {
				if !validRawCID(cid) {
					return fmt.Errorf("%w: blob inventory CID is invalid", mailbox.ErrIntegrity)
				}
				if _, duplicate := seenCIDs[cid]; duplicate {
					return fmt.Errorf("%w: duplicate blob inventory item", mailbox.ErrIntegrity)
				}
				seenCIDs[cid] = struct{}{}
				cids = append(cids, cid)
				if len(cids) > maxInventoryItems {
					return fmt.Errorf("%w: blob inventory exceeds safety bound", mailbox.ErrInvalidRecord)
				}
			}
			if output.Cursor == "" {
				return nil
			}
			if len(output.Cursor) > maxCursorBytes || strings.ContainsAny(output.Cursor, "\r\n") || len(output.CIDs) == 0 || output.Cursor != output.CIDs[len(output.CIDs)-1] {
				return fmt.Errorf("%w: malformed blob cursor", mailbox.ErrIntegrity)
			}
			if _, repeated := seenCursors[output.Cursor]; repeated {
				return fmt.Errorf("%w: repeated blob cursor", mailbox.ErrIntegrity)
			}
			seenCursors[output.Cursor] = struct{}{}
			query.Set("cursor", output.Cursor)
		}
	})
	return cids, err
}

func (c *Client) GetBlob(ctx context.Context, cid string) ([]byte, error) {
	if !validRawCID(cid) {
		return nil, mailbox.ErrInvalidRecord
	}
	var blob []byte
	err := c.withReader(ctx, func(credential ScopedDoer) error {
		data, err := c.readMessageBlob(ctx, credential, cid)
		if err != nil {
			return err
		}
		blob = data
		return nil
	})
	return blob, err
}

// GetLatestCommit returns the bounded signed-commit object without claiming it
// is verified. The alpha signature does not sign the repo hash; only the live
// stable-read method may create a source-authenticated snapshot capability.
func (c *Client) GetLatestCommit(ctx context.Context) (json.RawMessage, error) {
	var commit json.RawMessage
	err := c.withReader(ctx, func(credential ScopedDoer) error {
		response, err := c.request(ctx, credential, http.MethodGet, getLatestCommitEndpoint, targetQuery(c.target), nil, "", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		var output struct {
			Commit json.RawMessage `json:"commit"`
		}
		if err := decodeStrictBounded(response.Body, maxCommitBytes, &output); err != nil {
			return err
		}
		if len(output.Commit) == 0 || string(output.Commit) == "null" || output.Commit[0] != '{' {
			return fmt.Errorf("%w: signed commit is missing", mailbox.ErrIntegrity)
		}
		commit = append(json.RawMessage(nil), output.Commit...)
		return nil
	})
	return commit, err
}

// StreamRepo scopes one fresh read credential to a CAR consumer. This raw
// escape hatch does not validate the CAR and deliberately returns no verified
// or source-authenticated capability.
func (c *Client) StreamRepo(ctx context.Context, excludeValues bool, consume func(io.Reader) error) error {
	if consume == nil {
		return mailbox.ErrInvalidRecord
	}
	if c.target.Epoch == HabitatPinnedEpoch && excludeValues {
		return repository.ErrUnsupported
	}
	return c.withReader(ctx, func(credential ScopedDoer) error {
		query := targetQuery(c.target)
		if c.target.Epoch != HabitatPinnedEpoch {
			query.Set("excludeValues", fmt.Sprint(excludeValues))
		}
		response, err := c.request(ctx, credential, http.MethodGet, getRepoEndpoint, query, nil, "", "application/vnd.ipld.car")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		mediaType, _, parseErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if parseErr != nil || !strings.EqualFold(mediaType, "application/vnd.ipld.car") {
			return fmt.Errorf("%w: repo export media type mismatch", mailbox.ErrIntegrity)
		}
		limited := &io.LimitedReader{R: response.Body, N: maxRepoStreamBytes + 1}
		if err := consume(limited); err != nil {
			return err
		}
		if limited.N <= 0 {
			return fmt.Errorf("%w: repo export exceeds safety bound", mailbox.ErrInvalidRecord)
		}
		var probe [1]byte
		if count, readErr := limited.Read(probe[:]); count != 0 || !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("%w: repo export consumer did not exhaust the snapshot", mailbox.ErrIntegrity)
		}
		return nil
	})
}

type wireCreate struct {
	Type       string          `json:"$type"`
	Action     string          `json:"action,omitempty"`
	Collection string          `json:"collection"`
	RKey       string          `json:"rkey"`
	Value      json.RawMessage `json:"value"`
}

type wireCreateResult struct {
	Type             string `json:"$type"`
	URI              string `json:"uri"`
	CID              string `json:"cid"`
	ValidationStatus string `json:"validationStatus"`
}

func allowedCollection(collection string) bool {
	_, ok := allowedCollections[collection]
	return ok
}

func validRecordKey(rkey string) bool {
	key, err := syntax.ParseRecordKey(rkey)
	return err == nil && key.String() != "*"
}

func validRecordCID(raw string) bool {
	parsed, err := cidlib.Decode(raw)
	if err != nil {
		return false
	}
	prefix := parsed.Prefix()
	return prefix.Version == 1 && prefix.Codec == cidlib.DagCBOR && prefix.MhType == multihash.SHA2_256 && prefix.MhLength == sha256.Size
}

func validRawCID(raw string) bool {
	parsed, err := cidlib.Decode(raw)
	if err != nil {
		return false
	}
	prefix := parsed.Prefix()
	return parsed.String() == raw && prefix.Version == 1 && prefix.Codec == cidlib.Raw &&
		prefix.MhType == multihash.SHA2_256 && prefix.MhLength == sha256.Size
}

func validBlobCID(raw string, data []byte) bool {
	if !validRawCID(raw) {
		return false
	}
	parsed, _ := cidlib.Decode(raw)
	actual, err := parsed.Prefix().Sum(data)
	return err == nil && parsed.Equals(actual)
}

func recordTypeMatches(value json.RawMessage, collection string) bool {
	if len(value) == 0 || len(value) > maxWriteRequest {
		return false
	}
	var envelope struct {
		Type string `json:"$type"`
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	if err := decoder.Decode(&envelope); err != nil || envelope.Type != collection {
		return false
	}
	return decoder.Decode(&struct{}{}) == io.EOF
}

func (t Target) repositoryTarget() repository.Target {
	return repository.Target{ProviderOrigin: t.Origin, SpaceURI: t.SpaceURI, RepoDID: t.RepoDID, Epoch: t.Epoch}
}

func targetQuery(target Target) url.Values {
	return url.Values{"space": {wireSpaceURI(target)}, "repo": {target.RepoDID}}
}

func (c *Client) withWriter(ctx context.Context, operation func(ScopedDoer) error) error {
	writer, err := c.writer.AcquireWriter(ctx, c.target)
	if writer != nil {
		defer writer.Close()
	}
	if err != nil || writer == nil {
		return redactAuthError("acquire member writer", err)
	}
	if c.target.Epoch == GroupMailboxEpoch {
		if err := c.verifyGroupMailPolicy(ctx, writer); err != nil {
			return err
		}
	}
	return operation(writer)
}

func (c *Client) withReader(ctx context.Context, operation func(ScopedDoer) error) error {
	stop := messageread.Start(ctx, messageread.Credential)
	credential, err := c.reader.AcquireReader(ctx, c.target)
	stop()
	if credential != nil {
		defer credential.Close()
	}
	if err != nil || credential == nil {
		return redactAuthError("acquire read credential", err)
	}
	err = operation(credential)
	invalidateFailedReader(credential, err)
	return err
}

func invalidateFailedReader(credential ScopedDoer, err error) {
	// Both commits verified; a concurrent write does not invalidate the credential.
	if errors.Is(err, ErrSourceChanged) {
		return
	}
	if errors.Is(err, ErrSnapshotVerification) || errors.Is(err, spacesdk.ErrVerification) || errors.Is(err, mailbox.ErrIntegrity) || errors.Is(err, repository.ErrTarget) || errors.Is(err, repository.ErrRevoked) || errors.Is(err, repository.ErrUnauthorized) {
		if invalid, ok := credential.(interface{ Invalidate() }); ok {
			invalid.Invalidate()
		}
	}
}

// goneUpstream reports a PDS answer that the member's Space or account no
// longer exists or is not active. Only signing in again can change it.
func goneUpstream(name string) bool {
	switch name {
	case "SpaceDeleted", "SpaceNotFound", "RepoNotFound", "RepoDeactivated", "RepoSuspended", "RepoTakendown", "AccountDeactivated", "AccountTakedown":
		return true
	}
	return false
}

func redactAuthError(operation string, err error) error {
	var limited *repository.RateLimitError
	if errors.As(err, &limited) {
		return limited
	}
	for _, sentinel := range []error{
		context.Canceled, context.DeadlineExceeded, ErrReauthorizationRequired,
		repository.ErrUnauthorized, repository.ErrRevoked, repository.ErrTarget,
	} {
		if errors.Is(err, sentinel) {
			var mismatch *repository.TargetMismatchError
			if sentinel == repository.ErrTarget && errors.As(err, &mismatch) && mismatch.Reason() == "repo_pds_origin" {
				return fmt.Errorf("officialspaces: %s failed: %w", operation, mismatch)
			}
			return fmt.Errorf("officialspaces: %s failed: %w", operation, sentinel)
		}
	}
	if operation == "acquire read credential" {
		var acquisition *spacecredential.AcquisitionError
		if errors.As(err, &acquisition) {
			if goneUpstream(acquisition.UpstreamError()) {
				slog.Info("member Space or account unavailable; reauthorization required",
					"stage", acquisition.Stage(), "upstream_status", acquisition.HTTPStatus(), "upstream_error", acquisition.UpstreamError())
				return acquisition.Redacted(ErrReauthorizationRequired)
			}
			return acquisition.Redacted(ErrReadCredential)
		}
		return ErrReadCredential
	}
	if limited := oauthRateLimitError(err); limited != nil {
		return limited
	}
	return fmt.Errorf("officialspaces: %s failed", operation)
}

// OAuth errors can precede DPoP authentication and contain private response
// text. Retain only the 429 and its bounded retry delay across redaction.
func oauthRateLimitError(err error) *ProviderError {
	var limited interface {
		HTTPStatus() int
		RetryAfterSeconds() int
	}
	if !errors.As(err, &limited) || limited.HTTPStatus() != http.StatusTooManyRequests {
		return nil
	}
	return &ProviderError{Status: http.StatusTooManyRequests, Code: "RateLimitExceeded", retryAfter: min(max(limited.RetryAfterSeconds(), -1), 86400) + 1}
}

func (c *Client) request(ctx context.Context, doer Doer, method, endpoint string, query url.Values, body []byte, contentType, accept string) (*http.Response, error) {
	endpoint = c.endpoint(endpoint)
	target, err := url.Parse(c.origin + "/xrpc/" + endpoint)
	if err != nil {
		return nil, errors.New("officialspaces: construct request target")
	}
	if query != nil {
		target.RawQuery = query.Encode()
	}
	var input io.Reader
	if body != nil {
		input = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), input)
	if err != nil {
		return nil, errors.New("officialspaces: construct request")
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	request.Header.Set("Cache-Control", "no-store")
	response, err := doer.Do(ctx, request, endpoint)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		if method == http.MethodGet {
			return nil, redactReadTransportError(ctx, err)
		}
		return nil, redactAuthError("authenticated request", err)
	}
	if response == nil || response.Body == nil || response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != request.URL.String() ||
		(response.Request.Host != "" && !strings.EqualFold(response.Request.Host, response.Request.URL.Host)) {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, repository.TargetMismatch("response_url")
	}
	return response, nil
}

func decodeStrictBounded(reader io.Reader, limit int64, output any) error {
	_, err := decodeStrictBoundedCount(reader, limit, output)
	return err
}

func decodeStrictBoundedCount(reader io.Reader, limit int64, output any) (int, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(data)) > limit {
		return 0, errors.New("officialspaces: response exceeded safety bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return 0, errors.New("officialspaces: invalid JSON response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return 0, errors.New("officialspaces: JSON response contained trailing data")
	}
	return len(data), nil
}

func decodeProviderError(response *http.Response) error {
	data, _ := io.ReadAll(io.LimitReader(response.Body, maxErrorResponse+1))
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(data, &body)
	if !safeErrorCode(body.Error) {
		body.Error = ""
	}
	providerErr := &ProviderError{Status: response.StatusCode, Code: body.Error}
	if response.StatusCode == http.StatusTooManyRequests {
		retry, _ := oauthclient.RateLimitSeconds(response.Header)
		providerErr.retryAfter = retry + 1
	}
	if response.Request != nil && response.Request.URL != nil {
		providerErr.Method = strings.TrimPrefix(response.Request.URL.Path, "/xrpc/")
	}
	var sentinel error
	switch {
	case response.StatusCode == http.StatusForbidden && oauthclient.ScopeMissing(body.Error):
		sentinel = fmt.Errorf("%w: %w", ErrReauthorizationRequired, repository.ErrUnauthorized)
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		sentinel = repository.ErrUnauthorized
	case response.StatusCode == http.StatusNotFound:
		sentinel = repository.ErrNotFound
	case body.Error == "RecordAlreadyExists":
		sentinel = repository.ErrExists
	case body.Error == "RecordNotFound" || body.Error == "BlobNotFound" || body.Error == "SpaceNotFound" || body.Error == "RepoNotFound":
		sentinel = repository.ErrNotFound
	}
	if sentinel == nil {
		return providerErr
	}
	// Preserve the whitelisted provider code structurally as well as the
	// repository sentinel. Callers may distinguish narrow protocol states
	// without parsing an error string or retaining a response body.
	return fmt.Errorf("%w: %w", sentinel, providerErr)
}

// KnownCode returns Code only when it is a known XRPC error name, so it may be logged.
func (e *ProviderError) KnownCode() string {
	if safeErrorCode(e.Code) {
		return e.Code
	}
	return ""
}

func safeErrorCode(code string) bool {
	_, known := knownProviderErrorCodes[code]
	return known
}

func cleanOrigin(raw string, allowHTTP bool) (string, error) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return "", errors.New("officialspaces: provider must be a clean origin")
	}
	if origin.Scheme != "https" {
		if !allowHTTP || origin.Scheme != "http" || !isLoopbackHost(origin.Hostname()) {
			return "", errors.New("officialspaces: provider must use HTTPS (HTTP is loopback-test-only)")
		}
	}
	hostname := strings.ToLower(origin.Hostname())
	port := origin.Port()
	if (origin.Scheme == "https" && port == "443") || (origin.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		origin.Host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		origin.Host = "[" + hostname + "]"
	} else {
		origin.Host = hostname
	}
	origin.Path = ""
	origin.RawPath = ""
	return strings.TrimSuffix(origin.String(), "/"), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func redactReadTransportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, spacecredential.ErrReadResponseLimit) {
		return fmt.Errorf("%w: %w", ErrReadFailed, spacecredential.ErrReadResponseLimit)
	}
	for _, terminal := range []error{context.Canceled, repository.ErrUnauthorized, repository.ErrRevoked, repository.ErrTarget, ErrReauthorizationRequired} {
		if errors.Is(err, terminal) {
			var mismatch *repository.TargetMismatchError
			if terminal == repository.ErrTarget && errors.As(err, &mismatch) && mismatch.Reason() == "repo_pds_origin" {
				return fmt.Errorf("officialspaces: authenticated read failed: %w", mismatch)
			}
			return fmt.Errorf("officialspaces: authenticated read failed: %w", terminal)
		}
	}
	var transport net.Error
	if errors.As(err, &transport) && transport.Timeout() {
		return ErrReadUnavailable
	}
	// A reader renewed during the read otherwise fails as the first acquisition
	// does. Unlike withReader, a renewal timeout stays retryable, as it was before.
	var acquisition *spacecredential.AcquisitionError
	if errors.As(err, &acquisition) {
		return redactAuthError("acquire read credential", err)
	}
	if limited := oauthRateLimitError(err); limited != nil {
		return limited
	}
	if errors.Is(err, spacesdk.ErrVerification) {
		return ErrReadResponseVerification
	}
	return TransportFailure(spacecredential.TransportKind(err))
}

// TransportError is ErrReadTransport with a fixed kind of failure. It keeps no
// host, URL or error text.
type TransportError struct{ reason string }

func TransportFailure(reason string) error { return &TransportError{reason: reason} }

func (e *TransportError) Error() string  { return ErrReadTransport.Error() }
func (e *TransportError) Unwrap() error  { return ErrReadTransport }
func (e *TransportError) Reason() string { return e.reason }
