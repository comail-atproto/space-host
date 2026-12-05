package authorityv3

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/securefile"
)

const maxEvidenceBytes = 64 * 1024

// EvidenceChecks records the provider-wide destructive conformance checks required
// before the official-v3 transport may be exposed as mailbox authority.
type EvidenceChecks struct {
	ApplicationValidatedWrites   bool `json:"applicationValidatedWrites"`
	PrivateRecords               bool `json:"privateRecords"`
	ReferencedBlobs              bool `json:"referencedBlobs"`
	UnauthenticatedRecordsDenied bool `json:"unauthenticatedRecordsDenied"`
	UnauthenticatedBlobsDenied   bool `json:"unauthenticatedBlobsDenied"`
	UnauthenticatedRepoDenied    bool `json:"unauthenticatedRepoDenied"`
	UnreferencedBlobDenied       bool `json:"unreferencedBlobDenied"`
	WrongSpaceCredentialDenied   bool `json:"wrongSpaceCredentialDenied"`
	AtomicCreateBatch            bool `json:"atomicCreateBatch"`
	IdempotentOperationClaims    bool `json:"idempotentOperationClaims"`
	AuthenticatedStableRead      bool `json:"authenticatedStableRead"`
	CompleteInventory            bool `json:"completeInventory"`
	ConcurrentHeads              bool `json:"concurrentHeads"`
	Tombstones                   bool `json:"tombstones"`
	SourceVersioning             bool `json:"sourceVersioning"`
	RestartRecovery              bool `json:"restartRecovery"`
}

// Evidence deliberately contains no operational mailbox DID, space URI,
// message bytes, or credentials. A destructive proof runs against a fresh
// synthetic space and certifies only one exact hosted provider epoch.
type Evidence struct {
	Version    int    `json:"version"`
	ProviderID string `json:"providerId"`
	// ProviderEpoch is the pinned observable transport/schema behavior epoch.
	// It is not an unauthenticated assertion of the hosted source commit.
	ProviderEpoch               string         `json:"providerEpoch"`
	Origin                      string         `json:"origin"`
	AuthorityGeneration         string         `json:"authorityGeneration"`
	SchemaSetSHA256             string         `json:"schemaSetSha256"`
	ApplicationValidationSHA256 string         `json:"applicationValidationSha256"`
	Synthetic                   bool           `json:"synthetic"`
	Checks                      EvidenceChecks `json:"checks"`
	Passed                      bool           `json:"passed"`
}

// LoadEvidence accepts only an owner-only, fully passing synthetic v4 report bound
// to the exact provider ID, epoch, normalized origin, authority generation, and
// pinned schema and validation digests the process will expose. The returned
// SHA-256 digest pins the exact validated evidence bytes.
func LoadEvidence(path, providerID, epoch, origin string) (string, error) {
	if providerID == "" || epoch == "" || origin == "" ||
		strings.ContainsAny(providerID+epoch+origin, " \t\r\n\x00") {
		return "", errors.New("authorityv3: exact evidence identity is required")
	}
	data, err := securefile.Read(path, maxEvidenceBytes)
	if err != nil {
		return "", errors.Join(errors.New("authorityv3: read owner-only evidence"), err)
	}
	if len(data) == 0 {
		return "", errors.New("authorityv3: evidence is empty")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var evidence Evidence
	if err := decoder.Decode(&evidence); err != nil {
		return "", errors.New("authorityv3: invalid evidence JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", errors.New("authorityv3: evidence contains trailing data")
	}
	if evidence.Version != 4 || evidence.ProviderID != providerID ||
		evidence.ProviderEpoch != epoch || evidence.Origin != origin ||
		evidence.AuthorityGeneration != AuthorityGeneration ||
		evidence.SchemaSetSHA256 != officialspaces.PinnedSchemaSetSHA256 ||
		evidence.ApplicationValidationSHA256 != mailboxstate.OfficialApplicationValidationSHA256 ||
		!evidence.Synthetic ||
		!evidence.Passed || !allEvidenceChecks(evidence.Checks) {
		return "", errors.New("authorityv3: evidence does not certify the exact hosted provider epoch")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
func allEvidenceChecks(checks EvidenceChecks) bool {
	return checks.ApplicationValidatedWrites && checks.PrivateRecords && checks.ReferencedBlobs &&
		checks.UnauthenticatedRecordsDenied && checks.UnauthenticatedBlobsDenied &&
		checks.UnauthenticatedRepoDenied && checks.UnreferencedBlobDenied &&
		checks.WrongSpaceCredentialDenied &&
		checks.AtomicCreateBatch && checks.IdempotentOperationClaims &&
		checks.AuthenticatedStableRead && checks.CompleteInventory &&
		checks.ConcurrentHeads && checks.Tombstones && checks.SourceVersioning &&
		checks.RestartRecovery
}
