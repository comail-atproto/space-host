package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestCertificateTransitionCLIProcess(t *testing.T) {
	raw := os.Getenv("COMAIL_TEST_CERTIFICATE_TRANSITION_ARGS")
	if raw == "" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		panic(err)
	}
	os.Args = append([]string{"comail-spaces-broker"}, args...)
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	main()
	os.Exit(0)
}

func transitionCLI(t *testing.T, path string) ([]byte, error) {
	return transitionCLIFlag(t, "--certificate-transition", path)
}

func transitionCLIFlag(t *testing.T, mode, path string) ([]byte, error) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal([]string{mode, path})
	command := exec.Command(executable, "-test.run=^TestCertificateTransitionCLIProcess$")
	command.Env = append(os.Environ(), "COMAIL_TEST_CERTIFICATE_TRANSITION_ARGS="+string(args))
	return command.CombinedOutput()
}

func transitionEvidence(t *testing.T, dir, name string, evidence authorityv3.Evidence) (string, string) {
	t.Helper()
	data, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return path, hex.EncodeToString(sum[:])
}

func transitionAdmission(did, origin, digest, slug string) onboardingbroker.Admission {
	return onboardingbroker.Admission{
		Account:                  onboardingbroker.Account{DID: did, PDSOrigin: origin, SpaceKey: "primary"},
		ProvisioningMetadataPath: "/oauth/client/opaque-" + slug + "/provision.json", SteadyMetadataPath: "/oauth/client/opaque-" + slug + "/steady.json",
		Provider: onboardingbroker.ProviderCertification{ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch, Origin: origin, Epoch: officialspaces.PinnedEpoch, AuthorityGeneration: authorityv3.AuthorityGeneration, AuthorityCertificateSHA256: digest},
	}
}

func TestCertificateTransitionCLIRoundTripPreservesNewAdmissionsAndOAuthSession(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	evidence := authorityv3.Evidence{
		Version: 4, ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch,
		ProviderEpoch: officialspaces.PinnedEpoch, Origin: "https://pds.example.com",
		AuthorityGeneration: authorityv3.AuthorityGeneration, SchemaSetSHA256: officialspaces.PinnedSchemaSetSHA256,
		ApplicationValidationSHA256: mailboxstate.OfficialApplicationValidationSHA256, Synthetic: true, Passed: true,
		Checks: authorityv3.EvidenceChecks{ApplicationValidatedWrites: true, PrivateRecords: true, ReferencedBlobs: true,
			UnauthenticatedRecordsDenied: true, UnauthenticatedBlobsDenied: true, UnauthenticatedRepoDenied: true,
			UnreferencedBlobDenied: true, WrongSpaceCredentialDenied: true, AtomicCreateBatch: true,
			IdempotentOperationClaims: true, AuthenticatedStableRead: true, CompleteInventory: true,
			ConcurrentHeads: true, Tombstones: true, SourceVersioning: true, RestartRecovery: true},
	}
	nextPath, nextSHA := transitionEvidence(t, dir, "next.json", evidence)
	previous := evidence
	previous.ApplicationValidationSHA256 = strings.Repeat("a", 64)
	previousPath, previousSHA := transitionEvidence(t, dir, "previous.json", previous)
	if _, err := authorityv3.LoadEvidence(previousPath, evidence.ProviderID, evidence.ProviderEpoch, evidence.Origin); err == nil {
		t.Fatal("ordinary runtime evidence guard accepted the old contract")
	}
	vaultPath, keyPath := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	store, err := authvault.Create(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	first := transitionAdmission("did:web:first.example.com", evidence.Origin, previousSHA, "first")
	second := transitionAdmission("did:web:second.example.com", evidence.Origin, previousSHA, "second")
	other := transitionAdmission("did:web:other.example.com", "https://other-pds.example.com", strings.Repeat("d", 64), "other")
	registry, err := onboardingbroker.OpenAdmissionRegistry(t.Context(), store, []onboardingbroker.Admission{first, second, other})
	if err != nil {
		t.Fatal(err)
	}
	session := oauth.ClientSessionData{AccountDID: syntax.DID(first.Account.DID), SessionID: "synthetic-session", HostURL: evidence.Origin, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh"}
	if err := store.SaveSession(t.Context(), session); err != nil {
		t.Fatal(err)
	}
	plan := map[string]string{"vaultFile": vaultPath, "vaultKeyFile": keyPath, "origin": evidence.Origin,
		"previousEvidenceFile": previousPath, "previousCertificateSha256": previousSHA,
		"nextEvidenceFile": nextPath, "nextCertificateSha256": nextSHA, "direction": "forward"}
	planPath := filepath.Join(dir, "transition.json")
	writePlan := func() {
		data, _ := json.Marshal(plan)
		if err := os.WriteFile(planPath, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePlan()
	plan["vaultFile"] = filepath.Join(dir, "nonexistent-vault")
	plan["vaultKeyFile"] = filepath.Join(dir, "nonexistent-key")
	plan["brokerConfigFile"] = filepath.Join(dir, "nonexistent-config")
	writePlan()
	output, err := transitionCLIFlag(t, "--certificate-transition-check", planPath)
	if err != nil {
		t.Fatalf("read-only proof requires no vault or config: %v\n%s", err, output)
	}
	var checked certificateTransitionResult
	if err := json.Unmarshal(output, &checked); err != nil {
		t.Fatal(err)
	}
	if checked.Version != 1 || !checked.ReadOnly || checked.ChangedAdmissions != 0 ||
		checked.ProviderID != evidence.ProviderID || checked.Origin != evidence.Origin ||
		checked.Epoch != evidence.ProviderEpoch || checked.AuthorityGeneration != evidence.AuthorityGeneration ||
		checked.FromCertificateSHA256 != previousSHA || checked.ToCertificateSHA256 != nextSHA {
		t.Fatal("read-only certificate contract mismatch")
	}
	plan["vaultFile"], plan["vaultKeyFile"] = vaultPath, keyPath
	brokerPath := filepath.Join(dir, "broker.json")
	plan["brokerConfigFile"] = brokerPath
	broker := validTestConfig()
	broker.AuthorityEnabled = true
	broker.AuthorityTokenFile = filepath.Join(dir, "authority-token")
	broker.VaultFile, broker.VaultKeyFile = vaultPath, keyPath
	broker.Accounts = nil
	for _, a := range []onboardingbroker.Admission{first, second} {
		broker.Accounts = append(broker.Accounts, accountConfig{DID: a.Account.DID, PDSOrigin: a.Account.PDSOrigin,
			SpaceHostOrigin: a.Account.PDSOrigin, SpaceKey: a.Account.SpaceKey,
			ProvisioningMetadataPath: a.ProvisioningMetadataPath, SteadyMetadataPath: a.SteadyMetadataPath})
	}
	broker.CertifiedProviders = []certifiedProviderConfig{{Origin: evidence.Origin, AuthorityCertificateSHA256: nextSHA, AuthorityEvidenceFile: nextPath}}
	writeBroker := func() {
		data, _ := json.Marshal(broker)
		if err := os.WriteFile(brokerPath, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeBroker()
	writePlan()
	for name, mutate := range map[string]func(*accountConfig){
		"Space":          func(a *accountConfig) { a.SpaceKey = "different" },
		"unadmitted DID": func(a *accountConfig) { a.DID = "did:web:unadmitted.example.com" },
		"OAuth path":     func(a *accountConfig) { a.SteadyMetadataPath = "/oauth/client/changed/steady.json" },
	} {
		original := broker.Accounts[0]
		mutate(&broker.Accounts[0])
		writeBroker()
		before, err := os.ReadFile(vaultPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transitionCLI(t, planPath); err == nil {
			t.Fatalf("transition accepted conflicting seed %s", name)
		}
		after, err := os.ReadFile(vaultPath)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("rejected %s seed changed the vault", name)
		}
		broker.Accounts[0] = original
	}
	writeBroker()
	if output, err := transitionCLI(t, planPath); err != nil {
		t.Fatalf("forward CLI: %v\n%s", err, output)
	}
	assertDigest := func(want string, count int) {
		t.Helper()
		got, err := registry.Snapshot(t.Context())
		if err != nil || len(got) != count {
			t.Fatalf("snapshot count=%d error=%v", len(got), err)
		}
		for _, a := range got {
			if a.Account.PDSOrigin == evidence.Origin && a.Provider.AuthorityCertificateSHA256 != want {
				t.Fatal("provider transition was incomplete")
			}
			if a.Account.DID == other.Account.DID && a != other {
				t.Fatal("transition changed a different provider")
			}
		}
		gotSession, err := store.GetSession(t.Context(), session.AccountDID, session.SessionID)
		if err != nil || !reflect.DeepEqual(gotSession, &session) {
			t.Fatal("transition changed the OAuth session")
		}
	}
	assertDigest(nextSHA, 3)
	before, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if output, err := transitionCLI(t, planPath); err != nil {
		t.Fatalf("replay CLI: %v\n%s", err, output)
	}
	after, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("idempotent transition rewrote the vault")
	}
	if _, err := registry.Admit(t.Context(), first); err == nil {
		t.Fatal("ordinary admission allowed a certificate mutation")
	}
	added := transitionAdmission("did:web:new.example.com", evidence.Origin, nextSHA, "new")
	if _, err := registry.Admit(t.Context(), added); err != nil {
		t.Fatal(err)
	}
	plan["direction"] = "rollback"
	broker.CertifiedProviders[0].AuthorityCertificateSHA256 = previousSHA
	broker.CertifiedProviders[0].AuthorityEvidenceFile = previousPath
	writeBroker()
	writePlan()
	if output, err := transitionCLI(t, planPath); err != nil {
		t.Fatalf("rollback CLI: %v\n%s", err, output)
	}
	assertDigest(previousSHA, 4)
	restored, err := onboardingbroker.OpenAdmissionRegistry(t.Context(), store, []onboardingbroker.Admission{first, second, other})
	if err != nil {
		t.Fatalf("prior configured admissions cannot reopen after recovery: %v", err)
	}
	got, err := restored.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		expected := map[string]onboardingbroker.Admission{first.Account.DID: first, second.Account.DID: second, other.Account.DID: other, added.Account.DID: added}[a.Account.DID]
		if a.Account.PDSOrigin == evidence.Origin {
			expected.Provider.AuthorityCertificateSHA256 = previousSHA
		}
		if a != expected {
			t.Fatal("recovery changed an account, Space or metadata path")
		}
	}
}
