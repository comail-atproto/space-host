// Package authorityv3cert orchestrates the destructive official-v3 hosted
// conformance challenge. It never activates a mailbox authority. A concrete
// Factory must use a fresh disposable hosted target and keep all OAuth/DPoP
// material outside the synthetic work directory.
package authorityv3cert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	AtomicConflictCode                      = "record-already-exists"
	ChangedRequestConflictCode              = "changed-request-conflict"
	TombstoneConflictCode                   = "tombstone-resurrection-rejected"
	requiredApplicationValidationRejections = 21
	evidenceFilename                        = "evidence.json"
	minimumRunIDCharacters                  = 8
	cleanupTimeout                          = 2 * time.Minute
)

var (
	ErrUnsafeTarget        = errors.New("authorityv3cert: unsafe certification target")
	ErrCertificationFailed = errors.New("authorityv3cert: hosted certification failed")
	ErrCleanupFailed       = errors.New("authorityv3cert: credential cleanup failed")
)

// FailureStage is a fixed, non-sensitive certification checkpoint. It lets an
// operator distinguish protocol drift from a bad target without exposing an
// upstream response, credential, DID, Space URI, or synthetic record value.
type FailureStage string

const (
	FailureStageOpen                   FailureStage = "open-session"
	FailureStageBinding                FailureStage = "verify-binding"
	FailureStageInspectSourceInventory FailureStage = "inspect-source-inventory"
	FailureStageInspectRecordInventory FailureStage = "inspect-record-inventory"
	FailureStageInspectBlobInventory   FailureStage = "inspect-blob-inventory"
	FailureStageTargetNotEmpty         FailureStage = "verify-empty-target"
	FailureStageExercise               FailureStage = "exercise-hosted-behavior"
	FailureStageApplicationValidation  FailureStage = "exercise-application-validation"
	FailureStageUnreferencedBlob       FailureStage = "exercise-unreferenced-blob"
	FailureStageInitialStore           FailureStage = "exercise-initial-store"
	FailureStagePublicRead             FailureStage = "exercise-public-read"
	FailureStageIdempotency            FailureStage = "exercise-idempotency"
	FailureStageVersionedStore         FailureStage = "exercise-versioned-store"
	FailureStageSnapshot               FailureStage = "exercise-snapshot"
	FailureStageStateReplay            FailureStage = "exercise-state-replay"
	FailureStageStateReplayAppend      FailureStage = "exercise-state-replay-append"
	FailureStageStateReplayHistory     FailureStage = "exercise-state-replay-history"
	FailureStageStateReplayRetry       FailureStage = "exercise-state-replay-retry"
	FailureStageStateReplayRetryRead   FailureStage = "exercise-state-replay-retry-read"
	FailureStageCollision              FailureStage = "exercise-collision"
	FailureStageAtomicBatch            FailureStage = "exercise-atomic-batch"
	FailureStageConcurrentHeads        FailureStage = "exercise-concurrent-heads"
	FailureStageTombstone              FailureStage = "exercise-tombstone"
	FailureStageStableRead             FailureStage = "exercise-stable-read"
	FailureStageBlobProof              FailureStage = "exercise-blob-proof"
	FailureStagePublicBlob             FailureStage = "exercise-public-blob"
	FailureStagePublicRepo             FailureStage = "exercise-public-repo"
	FailureStageWrongSpaceCredential   FailureStage = "exercise-wrong-space-credential"
	FailureStageCompleteInventory      FailureStage = "exercise-complete-inventory"
	FailureStageProjection             FailureStage = "exercise-projection"
	FailureStageRecoveryOpen           FailureStage = "open-recovery-session"
	FailureStageRecoveryBinding        FailureStage = "verify-recovery-binding"
	FailureStageRecovery               FailureStage = "recover-projection"
	FailureStageSessionClose           FailureStage = "close-session"
	FailureStageChecks                 FailureStage = "derive-evidence-checks"
	FailureStageEvidenceWrite          FailureStage = "write-evidence"
	FailureStageEvidenceVerify         FailureStage = "verify-evidence"
)

type certificationFailure struct {
	stage          FailureStage
	providerStatus int
	providerCode   string
	category       string
}

func (failure *certificationFailure) Error() string {
	message := ErrCertificationFailed.Error() + " at " + string(failure.stage)
	if failure.providerStatus != 0 {
		message += fmt.Sprintf(" (provider HTTP %d", failure.providerStatus)
		if failure.providerCode != "" {
			message += " " + failure.providerCode
		}
		message += ")"
	}
	if failure.category != "" {
		message += " (category " + failure.category + ")"
	}
	return message
}

func (failure *certificationFailure) Unwrap() error { return ErrCertificationFailed }

func stagedFailure(stage FailureStage, cause error) error {
	var existing *certificationFailure
	if errors.As(cause, &existing) {
		return existing
	}
	failure := &certificationFailure{stage: stage}
	var providerErr *officialspaces.ProviderError
	if errors.As(cause, &providerErr) {
		if providerErr.Status >= 100 && providerErr.Status <= 599 {
			failure.providerStatus = providerErr.Status
		}
		if safeCertificationProviderCode(providerErr.Code) {
			failure.providerCode = providerErr.Code
		}
	}
	failure.category = safeFailureCategory(cause)
	return failure
}

func safeFailureCategory(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "context-canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline-exceeded"
	case errors.Is(err, authorityv3.ErrConflict):
		return "conflict"
	case errors.Is(err, mailbox.ErrInvalidRecord):
		return "invalid-record"
	case errors.Is(err, mailbox.ErrIntegrity):
		return "integrity"
	case errors.Is(err, officialspaces.ErrSnapshotVerification):
		return "snapshot-verification"
	case errors.Is(err, officialspaces.ErrUnwrittenRepository):
		return "unwritten-repository"
	case errors.Is(err, repository.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, repository.ErrRevoked):
		return "revoked"
	case errors.Is(err, repository.ErrNotFound):
		return "not-found"
	case errors.Is(err, repository.ErrExists):
		return "already-exists"
	case errors.Is(err, repository.ErrConflict):
		return "repository-conflict"
	case errors.Is(err, repository.ErrUnsupported):
		return "unsupported"
	case errors.Is(err, repository.ErrTarget):
		return "target"
	default:
		return ""
	}
}

func safeCertificationProviderCode(code string) bool {
	switch code {
	case "BlobNotFound", "RecordAlreadyExists", "RecordNotFound", "RepoDeactivated", "RepoNotFound",
		"RepoSuspended", "RepoTakendown", "SpaceNotFound":
		return true
	default:
		return false
	}
}

// FailureStageOf returns only the fixed safe checkpoint carried by a hosted
// certification error. It returns an empty value for all other errors.
func FailureStageOf(err error) FailureStage {
	var failure *certificationFailure
	if errors.As(err, &failure) {
		return failure.stage
	}
	return ""
}

// FailureProviderStatusOf returns a bounded HTTP status captured from the
// provider without retaining a response body or request target.
func FailureProviderStatusOf(err error) int {
	var failure *certificationFailure
	if errors.As(err, &failure) {
		return failure.providerStatus
	}
	return 0
}

// FailureProviderCodeOf returns only an allowlisted protocol error code.
func FailureProviderCodeOf(err error) string {
	var failure *certificationFailure
	if errors.As(err, &failure) {
		return failure.providerCode
	}
	return ""
}

// FailureCategoryOf returns only a fixed local sentinel category.
func FailureCategoryOf(err error) string {
	var failure *certificationFailure
	if errors.As(err, &failure) {
		return failure.category
	}
	return ""
}

type Config struct {
	ProviderID                  string
	Epoch                       string
	Origin                      string
	SchemaSetSHA256             string
	ApplicationValidationSHA256 string
	RunID                       string
	SpaceKey                    string
	RepoDID                     string
	SpaceURI                    string
	Audience                    string
	WorkDir                     string
	Disposable                  bool
}

// Binding contains only non-secret target pins safe to compare in the runner.
// The concrete session remains responsible for exact DID, space URI, audience,
// and member-credential binding without returning those identities here.
type Binding struct {
	ProviderID                  string
	Epoch                       string
	Origin                      string
	SchemaSetSHA256             string
	ApplicationValidationSHA256 string
	SpaceKey                    string
	RepoDID                     string
	SpaceURI                    string
	Audience                    string
}

type Inventory struct {
	Records int
	Blobs   int
}

// Challenge contains only deterministic synthetic, non-sensitive content.
type Challenge struct {
	RunID              string
	Raw                []byte
	EditedRaw          []byte
	PersistentRaw      []byte
	UnreferencedRaw    []byte
	PhaseOneProjection string
	RecoveryProjection string
}

// PhaseOneObservation contains the raw provider results. The runner
// uses those results to decide whether each certification check passed.
type PhaseOneObservation struct {
	ApplicationValidationRejections int
	ApplicationValidatedCreates     int
	AcceptedCreateReceipts          int
	PublicListStatus                int
	PublicGetStatus                 int
	PublicBlobStatus                int
	PublicListBlobsStatus           int
	PublicRepoStatus                int
	UnreferencedBlobStatus          int
	UnreferencedBlobCode            string
	UnreferencedBlobListed          bool
	WrongSpaceCredentialStatus      int
	WrongSpaceCredentialCode        string

	BlobReferences     int
	ListedBlobs        int
	FetchedBlobs       int
	ExpectedBlobSHA256 string
	FetchedBlobSHA256  string

	AtomicBatchCreates     int
	AtomicFailureCode      string
	AtomicCommittedRecords int

	ReplayAttempts          int
	RevisionsBeforeReplay   int
	RevisionsAfterReplay    int
	ClaimsBeforeReplay      int
	ClaimsAfterReplay       int
	FirstReplayStateSHA256  string
	SecondReplayStateSHA256 string
	ChangedStateFailureCode string
	ChangedStoreFailureCode string
	CollisionRecordsBefore  int
	CollisionRecordsAfter   int
	CollisionSnapshotBefore string
	CollisionSnapshotAfter  string
	CollisionManifestBefore string
	CollisionManifestAfter  string

	AuthenticatedReads   int
	FirstSnapshotID      string
	SecondSnapshotID     string
	FirstManifestSHA256  string
	SecondManifestSHA256 string

	ExpectedInventoryRecords int
	ObservedInventoryRecords int
	ExpectedInventorySHA256  string
	ObservedInventorySHA256  string

	ForkWrites              int
	ObservedConcurrentHeads int
	MergeParents            int
	HeadsAfterMerge         int

	TombstoneWrites          int
	LiveStatesAfterTombstone int
	ResurrectionFailureCode  string
	ObservedSourceVersions   int
	OriginalFingerprint      string
	LatestFingerprint        string
	SelectedFingerprint      string
	SourceContentSHA256      string
	ProjectionSemanticSHA256 string
	ProjectedMessages        int
}

type RecoveryObservation struct {
	AuthenticatedReads       int
	SnapshotID               string
	SourceContentSHA256      string
	ProjectionSemanticSHA256 string
	ProjectedMessages        int
}

// Session must be a newly opened local client/vault/projection context. Close
// must release and clear all in-memory credentials. Recover must reread the
// hosted PDS and rebuild a new projection; it must not reuse phase-one state.
type Session interface {
	Binding(context.Context) (Binding, error)
	InspectTarget(context.Context) (Inventory, error)
	Exercise(context.Context, Challenge) (PhaseOneObservation, error)
	Recover(context.Context, Challenge) (RecoveryObservation, error)
	Close() error
}

// Factory opens independent sessions and performs mandatory remote OAuth
// revocation plus deletion of encrypted local session state.
type Factory interface {
	Open(context.Context, Config) (Session, error)
	Revoke(context.Context, Config) error
}

type Result struct {
	EvidencePath   string
	EvidenceSHA256 string
}

func Run(ctx context.Context, config Config, factory Factory) (result Result, runErr error) {
	return run(ctx, config, factory, cleanupTimeout)
}

func run(
	ctx context.Context,
	config Config,
	factory Factory,
	revokeTimeout time.Duration,
) (result Result, runErr error) {
	if ctx == nil || validateConfig(config) != nil || factory == nil || revokeTimeout <= 0 {
		return Result{}, ErrUnsafeTarget
	}
	if err := os.Mkdir(config.WorkDir, 0o700); err != nil {
		return Result{}, ErrUnsafeTarget
	}
	if err := os.Chmod(config.WorkDir, 0o700); err != nil {
		return Result{}, ErrUnsafeTarget
	}

	cleanupRequired := true
	defer func() {
		if !cleanupRequired {
			return
		}
		if err := revokeWithTimeout(ctx, config, factory, revokeTimeout); err != nil {
			result = Result{}
			runErr = ErrCleanupFailed
		}
	}()

	challenge := newChallenge(config)
	defer challenge.clear()
	one, err := runPhaseOne(ctx, config, challenge, factory)
	if err != nil {
		return Result{}, stagedFailure(FailureStageExercise, err)
	}
	two, err := runRecovery(ctx, config, challenge, factory)
	if err != nil {
		return Result{}, stagedFailure(FailureStageRecovery, err)
	}
	checks := deriveChecks(one, two)
	if !allChecks(checks) {
		return Result{}, stagedFailure(FailureStageChecks, ErrCertificationFailed)
	}

	// Evidence may exist only after the remote grant is revoked and encrypted
	// local session state is deleted. A failed revoke is never retried silently
	// and can never produce evidence.
	cleanupRequired = false
	if err := revokeWithTimeout(ctx, config, factory, revokeTimeout); err != nil {
		return Result{}, ErrCleanupFailed
	}
	evidence := authorityv3.Evidence{
		Version: 4, ProviderID: config.ProviderID, ProviderEpoch: config.Epoch,
		Origin: config.Origin, AuthorityGeneration: authorityv3.AuthorityGeneration,
		SchemaSetSHA256:             config.SchemaSetSHA256,
		ApplicationValidationSHA256: config.ApplicationValidationSHA256,
		Synthetic:                   true, Checks: checks, Passed: true,
	}
	path := filepath.Join(config.WorkDir, evidenceFilename)
	digest, err := writeEvidence(path, evidence)
	if err != nil {
		return Result{}, stagedFailure(FailureStageEvidenceWrite, err)
	}
	loaded, err := authorityv3.LoadEvidence(path, config.ProviderID, config.Epoch, config.Origin)
	if err != nil || loaded != digest {
		_ = os.Remove(path)
		return Result{}, stagedFailure(FailureStageEvidenceVerify, err)
	}
	return Result{EvidencePath: path, EvidenceSHA256: digest}, nil
}

func revokeWithTimeout(ctx context.Context, config Config, factory Factory, timeout time.Duration) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	return factory.Revoke(cleanupCtx, config)
}

func runPhaseOne(ctx context.Context, config Config, challenge Challenge, factory Factory) (
	observation PhaseOneObservation,
	runErr error,
) {
	session, err := factory.Open(ctx, config)
	if err != nil || session == nil {
		return PhaseOneObservation{}, stagedFailure(FailureStageOpen, err)
	}
	defer func() {
		if err := session.Close(); err != nil {
			observation = PhaseOneObservation{}
			runErr = stagedFailure(FailureStageSessionClose, err)
		}
	}()
	binding, err := session.Binding(ctx)
	if err != nil || binding != expectedBinding(config) {
		return PhaseOneObservation{}, stagedFailure(FailureStageBinding, err)
	}
	inventory, err := session.InspectTarget(ctx)
	if err != nil {
		return PhaseOneObservation{}, stagedFailure(FailureStageInspectSourceInventory, err)
	}
	if inventory.Records != 0 || inventory.Blobs != 0 {
		return PhaseOneObservation{}, stagedFailure(FailureStageTargetNotEmpty, ErrCertificationFailed)
	}
	observation, err = session.Exercise(ctx, challenge)
	if err != nil {
		return PhaseOneObservation{}, stagedFailure(FailureStageExercise, err)
	}
	return observation, nil
}

func runRecovery(ctx context.Context, config Config, challenge Challenge, factory Factory) (
	observation RecoveryObservation,
	runErr error,
) {
	session, err := factory.Open(ctx, config)
	if err != nil || session == nil {
		return RecoveryObservation{}, stagedFailure(FailureStageRecoveryOpen, err)
	}
	defer func() {
		if err := session.Close(); err != nil {
			observation = RecoveryObservation{}
			runErr = stagedFailure(FailureStageSessionClose, err)
		}
	}()
	binding, err := session.Binding(ctx)
	if err != nil || binding != expectedBinding(config) {
		return RecoveryObservation{}, stagedFailure(FailureStageRecoveryBinding, err)
	}
	observation, err = session.Recover(ctx, challenge)
	if err != nil {
		return RecoveryObservation{}, stagedFailure(FailureStageRecovery, err)
	}
	return observation, nil
}

func deriveChecks(one PhaseOneObservation, two RecoveryObservation) authorityv3.EvidenceChecks {
	return authorityv3.EvidenceChecks{
		ApplicationValidatedWrites: one.ApplicationValidationRejections == requiredApplicationValidationRejections &&
			one.ApplicationValidatedCreates > 0 &&
			one.AcceptedCreateReceipts == one.ApplicationValidatedCreates,
		PrivateRecords: (one.PublicListStatus == 401 || one.PublicListStatus == 403) &&
			(one.PublicGetStatus == 401 || one.PublicGetStatus == 403),
		UnauthenticatedRecordsDenied: (one.PublicListStatus == 401 || one.PublicListStatus == 403) &&
			(one.PublicGetStatus == 401 || one.PublicGetStatus == 403),
		UnauthenticatedBlobsDenied: (one.PublicBlobStatus == 401 || one.PublicBlobStatus == 403) &&
			(one.PublicListBlobsStatus == 401 || one.PublicListBlobsStatus == 403),
		UnauthenticatedRepoDenied: one.PublicRepoStatus == 401 || one.PublicRepoStatus == 403,
		UnreferencedBlobDenied: unreferencedBlobDenied(
			one.UnreferencedBlobStatus, one.UnreferencedBlobCode, one.UnreferencedBlobListed,
		),
		WrongSpaceCredentialDenied: wrongSpaceCredentialDenied(
			one.WrongSpaceCredentialStatus, one.WrongSpaceCredentialCode,
		),
		ReferencedBlobs: one.BlobReferences > 0 && one.ListedBlobs == one.BlobReferences &&
			one.FetchedBlobs == one.BlobReferences && validSHA256ID(one.ExpectedBlobSHA256) &&
			one.FetchedBlobSHA256 == one.ExpectedBlobSHA256,
		AtomicCreateBatch: one.AtomicBatchCreates >= 2 && one.AtomicFailureCode == AtomicConflictCode &&
			one.AtomicCommittedRecords == 0,
		IdempotentOperationClaims: one.ReplayAttempts == 1 && one.RevisionsBeforeReplay > 0 &&
			one.RevisionsAfterReplay == one.RevisionsBeforeReplay && one.ClaimsBeforeReplay > 0 &&
			one.ClaimsAfterReplay == one.ClaimsBeforeReplay && validSHA256ID(one.FirstReplayStateSHA256) &&
			one.SecondReplayStateSHA256 == one.FirstReplayStateSHA256 &&
			one.ChangedStateFailureCode == ChangedRequestConflictCode &&
			one.ChangedStoreFailureCode == ChangedRequestConflictCode &&
			one.CollisionRecordsBefore > 0 && one.CollisionRecordsAfter == one.CollisionRecordsBefore &&
			validSHA256ID(one.CollisionSnapshotBefore) && one.CollisionSnapshotAfter == one.CollisionSnapshotBefore &&
			validSHA256ID(one.CollisionManifestBefore) && one.CollisionManifestAfter == one.CollisionManifestBefore,
		AuthenticatedStableRead: one.AuthenticatedReads >= 2 && validSHA256ID(one.FirstSnapshotID) &&
			one.SecondSnapshotID == one.FirstSnapshotID && validSHA256ID(one.FirstManifestSHA256) &&
			one.SecondManifestSHA256 == one.FirstManifestSHA256,
		CompleteInventory: one.AcceptedCreateReceipts > 0 &&
			one.ExpectedInventoryRecords == one.AcceptedCreateReceipts &&
			one.ObservedInventoryRecords == one.ExpectedInventoryRecords && validSHA256ID(one.ExpectedInventorySHA256) &&
			one.ObservedInventorySHA256 == one.ExpectedInventorySHA256,
		ConcurrentHeads: one.ForkWrites == 2 && one.ObservedConcurrentHeads == 2 &&
			one.MergeParents == 2 && one.HeadsAfterMerge == 1,
		Tombstones: one.TombstoneWrites == 1 && one.LiveStatesAfterTombstone == 0 &&
			one.ResurrectionFailureCode == TombstoneConflictCode,
		SourceVersioning: one.ObservedSourceVersions == 2 &&
			validSHA256ID(one.OriginalFingerprint) && validSHA256ID(one.LatestFingerprint) &&
			one.OriginalFingerprint != one.LatestFingerprint && one.SelectedFingerprint == one.LatestFingerprint,
		RestartRecovery: two.AuthenticatedReads >= 1 && two.SnapshotID == one.SecondSnapshotID &&
			one.ProjectedMessages > 0 &&
			two.ProjectedMessages == one.ProjectedMessages && validSHA256ID(one.SourceContentSHA256) &&
			two.SourceContentSHA256 == one.SourceContentSHA256 && validSHA256ID(one.ProjectionSemanticSHA256) &&
			two.ProjectionSemanticSHA256 == one.ProjectionSemanticSHA256,
	}
}

func unreferencedBlobDenied(status int, code string, listed bool) bool {
	return !listed && (status == 404 || (status == 400 && code == "BlobNotFound"))
}

func wrongSpaceCredentialDenied(status int, _ string) bool {
	return status == 400 || status == 401 || status == 403 || status == 404
}

func allChecks(checks authorityv3.EvidenceChecks) bool {
	return checks.ApplicationValidatedWrites && checks.PrivateRecords && checks.ReferencedBlobs &&
		checks.UnauthenticatedRecordsDenied && checks.UnauthenticatedBlobsDenied &&
		checks.UnauthenticatedRepoDenied && checks.UnreferencedBlobDenied &&
		checks.WrongSpaceCredentialDenied &&
		checks.AtomicCreateBatch && checks.IdempotentOperationClaims && checks.AuthenticatedStableRead &&
		checks.CompleteInventory && checks.ConcurrentHeads && checks.Tombstones &&
		checks.SourceVersioning && checks.RestartRecovery
}

func validateConfig(config Config) error {
	wantProvider := "official-spaces-transport@" + officialspaces.PinnedEpoch
	did, didErr := syntax.ParseDID(config.RepoDID)
	wantSpaceURI := "at://" + config.RepoDID + "/space/" + mailbox.MailboxSpaceType + "/" + config.SpaceKey
	if !config.Disposable || config.ProviderID != wantProvider || config.Epoch != officialspaces.PinnedEpoch ||
		!validCertificationOrigin(config.Origin) || config.SchemaSetSHA256 != officialspaces.PinnedSchemaSetSHA256 ||
		config.ApplicationValidationSHA256 != mailboxstate.OfficialApplicationValidationSHA256 ||
		!validRunID(config.RunID) || config.SpaceKey != "comail-cert-v3-"+config.RunID ||
		didErr != nil || did.String() != config.RepoDID || config.SpaceURI != wantSpaceURI || config.Audience != config.Origin ||
		!filepath.IsAbs(config.WorkDir) || filepath.Clean(config.WorkDir) != config.WorkDir {
		return ErrUnsafeTarget
	}
	if _, err := os.Lstat(config.WorkDir); !errors.Is(err, os.ErrNotExist) {
		return ErrUnsafeTarget
	}
	return nil
}

func validCertificationOrigin(raw string) bool {
	origin, err := url.Parse(raw)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Port() != "" || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return false
	}
	hostname := origin.Hostname()
	return net.ParseIP(hostname) == nil && strings.Contains(hostname, ".") && !strings.HasSuffix(hostname, ".") &&
		hostname != "localhost" && !strings.HasSuffix(hostname, ".localhost") && strings.ToLower(hostname) == hostname
}

func validRunID(value string) bool {
	if len(value) < minimumRunIDCharacters || len(value) > 64 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func expectedBinding(config Config) Binding {
	return Binding{
		ProviderID: config.ProviderID, Epoch: config.Epoch, Origin: config.Origin,
		SchemaSetSHA256:             config.SchemaSetSHA256,
		ApplicationValidationSHA256: config.ApplicationValidationSHA256, SpaceKey: config.SpaceKey,
		RepoDID: config.RepoDID, SpaceURI: config.SpaceURI, Audience: config.Audience,
	}
}

func validSHA256ID(value string) bool {
	if len(value) != len("sha256-")+sha256.Size*2 || !strings.HasPrefix(value, "sha256-") {
		return false
	}
	encoded := strings.TrimPrefix(value, "sha256-")
	_, err := hex.DecodeString(encoded)
	return err == nil && encoded == strings.ToLower(encoded)
}

func newChallenge(config Config) Challenge {
	raw := []byte(fmt.Sprintf(
		"From: certification@example.invalid\r\nTo: mailbox@example.invalid\r\nMessage-ID: <%s@certification.invalid>\r\nSubject: Comail synthetic certification\r\n\r\nsynthetic body\r\n",
		config.RunID,
	))
	edited := []byte(fmt.Sprintf(
		"From: certification@example.invalid\r\nTo: mailbox@example.invalid\r\nMessage-ID: <%s@certification.invalid>\r\nSubject: Comail synthetic certification edit\r\n\r\nsynthetic edited body\r\n",
		config.RunID,
	))
	persistent := []byte(fmt.Sprintf(
		"From: certification@example.invalid\r\nTo: mailbox@example.invalid\r\nMessage-ID: <%s-persistent@certification.invalid>\r\nSubject: Comail synthetic restart recovery\r\n\r\nsynthetic persistent body\r\n",
		config.RunID,
	))
	unreferenced := []byte(fmt.Sprintf(
		"From: certification@example.invalid\r\nTo: mailbox@example.invalid\r\nMessage-ID: <%s-unreferenced@certification.invalid>\r\nSubject: Comail synthetic unreferenced blob\r\n\r\nsynthetic unreferenced body\r\n",
		config.RunID,
	))
	return Challenge{
		RunID: config.RunID, Raw: raw, EditedRaw: edited, PersistentRaw: persistent, UnreferencedRaw: unreferenced,
		PhaseOneProjection: filepath.Join(config.WorkDir, "phase-one.sqlite"),
		RecoveryProjection: filepath.Join(config.WorkDir, "recovery.sqlite"),
	}
}

func (challenge *Challenge) clear() {
	clear(challenge.Raw)
	clear(challenge.EditedRaw)
	clear(challenge.PersistentRaw)
	clear(challenge.UnreferencedRaw)
	challenge.Raw = nil
	challenge.EditedRaw = nil
	challenge.PersistentRaw = nil
	challenge.UnreferencedRaw = nil
}

func writeEvidence(path string, evidence authorityv3.Evidence) (string, error) {
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return "", err
	}
	encoded = append(encoded, '\n')
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	removePartial := func() {
		_ = file.Close()
		_ = os.Remove(path)
	}
	if _, err := file.Write(encoded); err != nil {
		removePartial()
		return "", err
	}
	if err := file.Sync(); err != nil {
		removePartial()
		return "", err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := directory.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
