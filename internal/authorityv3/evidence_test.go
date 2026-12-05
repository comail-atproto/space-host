package authorityv3

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const (
	testEvidenceProvider = "official-spaces-transport@test-epoch"
	testEvidenceEpoch    = "test-epoch"
	testEvidenceOrigin   = "https://spaces.example.test"
)

func TestLoadEvidenceBindsPassingProofToExactHostedProviderEpoch(t *testing.T) {
	evidence := passingEvidence()
	path, encoded := writeEvidence(t, evidence, 0o600)
	digest, err := LoadEvidence(path, testEvidenceProvider, testEvidenceEpoch, testEvidenceOrigin)
	if err != nil || len(digest) != 64 {
		t.Fatalf("digest=%q err=%v", digest, err)
	}

	for name, mutate := range map[string]func(*Evidence){
		"version":  func(value *Evidence) { value.Version = 3 },
		"provider": func(value *Evidence) { value.ProviderID += "-other" },
		"epoch":    func(value *Evidence) { value.ProviderEpoch += "-other" },
		"origin":   func(value *Evidence) { value.Origin = "https://other.example.test" },
		"passed":   func(value *Evidence) { value.Passed = false },
		"check":    func(value *Evidence) { value.Checks.RestartRecovery = false },
		"unauthenticated records": func(value *Evidence) {
			value.Checks.UnauthenticatedRecordsDenied = false
		},
		"unauthenticated blobs": func(value *Evidence) {
			value.Checks.UnauthenticatedBlobsDenied = false
		},
		"unauthenticated repo": func(value *Evidence) {
			value.Checks.UnauthenticatedRepoDenied = false
		},
		"unreferenced blob": func(value *Evidence) {
			value.Checks.UnreferencedBlobDenied = false
		},
		"wrong space credential": func(value *Evidence) {
			value.Checks.WrongSpaceCredentialDenied = false
		},
		"schema-drift":           func(value *Evidence) { value.SchemaSetSHA256 = strings.Repeat("b", 64) },
		"schema-format":          func(value *Evidence) { value.SchemaSetSHA256 = "not-a-digest" },
		"application-validation": func(value *Evidence) { value.ApplicationValidationSHA256 = strings.Repeat("c", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := evidence
			mutate(&changed)
			changedPath, _ := writeEvidence(t, changed, 0o600)
			if _, err := LoadEvidence(changedPath, testEvidenceProvider, testEvidenceEpoch, testEvidenceOrigin); err == nil {
				t.Fatal("accepted evidence that did not bind a complete passing proof")
			}
		})
	}

	if err := os.WriteFile(path, append(encoded, []byte("\n{}")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidence(path, testEvidenceProvider, testEvidenceEpoch, testEvidenceOrigin); err == nil {
		t.Fatal("accepted trailing evidence data")
	}
}

func TestLoadEvidenceRejectsUnknownFieldsAndBroadPermissions(t *testing.T) {
	evidence := passingEvidence()
	_, encoded := writeEvidence(t, evidence, 0o600)
	unknown := append([]byte(nil), encoded[:len(encoded)-1]...)
	unknown = append(unknown, []byte(`,"unexpected":true}`)...)
	unknownPath := filepath.Join(t.TempDir(), "unknown.json")
	if err := os.WriteFile(unknownPath, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidence(unknownPath, testEvidenceProvider, testEvidenceEpoch, testEvidenceOrigin); err == nil {
		t.Fatal("accepted unknown evidence field")
	}

	broadPath, _ := writeEvidence(t, evidence, 0o644)
	if _, err := LoadEvidence(broadPath, testEvidenceProvider, testEvidenceEpoch, testEvidenceOrigin); err == nil ||
		!strings.Contains(err.Error(), "owner-only") {
		t.Fatalf("broad evidence err=%v", err)
	}
}

func passingEvidence() Evidence {
	return Evidence{
		Version: 4, ProviderID: testEvidenceProvider, ProviderEpoch: testEvidenceEpoch,
		Origin: testEvidenceOrigin, AuthorityGeneration: AuthorityGeneration,
		SchemaSetSHA256: officialspaces.PinnedSchemaSetSHA256, Synthetic: true, Passed: true,
		ApplicationValidationSHA256: mailboxstate.OfficialApplicationValidationSHA256,
		Checks: EvidenceChecks{
			ApplicationValidatedWrites: true, PrivateRecords: true, ReferencedBlobs: true,
			UnauthenticatedRecordsDenied: true, UnauthenticatedBlobsDenied: true,
			UnauthenticatedRepoDenied: true, UnreferencedBlobDenied: true,
			WrongSpaceCredentialDenied: true,
			AtomicCreateBatch:          true, IdempotentOperationClaims: true,
			AuthenticatedStableRead: true, CompleteInventory: true,
			ConcurrentHeads: true, Tombstones: true, SourceVersioning: true,
			RestartRecovery: true,
		},
	}
}

func writeEvidence(t *testing.T, evidence Evidence, mode os.FileMode) (string, []byte) {
	t.Helper()
	encoded, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := os.WriteFile(path, encoded, mode); err != nil {
		t.Fatal(err)
	}
	return path, encoded
}
