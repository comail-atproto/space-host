package authorityv3cert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const HostedAlphaOrigin = "https://spaces-alpha.host.bsky.network"

func TestRunUsesFreshRecoverySessionRevokesThenWritesOwnerOnlyEvidence(t *testing.T) {
	config := validConfig(t)
	phaseOne, recovery := passingObservations()
	factory := &fakeFactory{sessions: []*fakeSession{
		{binding: expectedBinding(config), phaseOne: phaseOne},
		{binding: expectedBinding(config), recovery: recovery},
	}}
	result, err := Run(t.Context(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	wantEvents := []string{"open", "binding", "inventory", "exercise", "close", "open", "binding", "recover", "close", "revoke"}
	if !reflect.DeepEqual(factory.events, wantEvents) {
		t.Fatalf("lifecycle=%v", factory.events)
	}
	if !factory.revokeDeadlineObserved {
		t.Fatal("revoke did not receive a bounded cleanup context")
	}
	if result.EvidencePath != filepath.Join(config.WorkDir, "evidence.json") || len(result.EvidenceSHA256) != 64 {
		t.Fatalf("result=%+v", result)
	}
	info, err := os.Stat(result.EvidencePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("evidence mode=%#o", info.Mode().Perm())
	}
	digest, err := authorityv3.LoadEvidence(result.EvidencePath, config.ProviderID, config.Epoch, config.Origin)
	if err != nil || digest != result.EvidenceSHA256 {
		t.Fatalf("digest=%q result=%+v err=%v", digest, result, err)
	}
	data, err := os.ReadFile(result.EvidencePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"did:", "at://", "Message-ID:", config.SpaceKey} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("evidence leaked %q: %s", forbidden, data)
		}
	}
}

func TestRunRejectsUnsafeOrNonemptyTargetBeforeExercise(t *testing.T) {
	base := validConfig(t)
	for name, mutate := range map[string]func(*Config){
		"origin":       func(value *Config) { value.Origin = "https://evil.example" },
		"epoch":        func(value *Config) { value.Epoch += "-drift" },
		"provider":     func(value *Config) { value.ProviderID += "-drift" },
		"schema":       func(value *Config) { value.SchemaSetSHA256 = strings.Repeat("a", 64) },
		"repo did":     func(value *Config) { value.RepoDID = "did:plc:wrongtarget" },
		"space uri":    func(value *Config) { value.SpaceURI += "-drift" },
		"audience":     func(value *Config) { value.Audience = "https://evil.example" },
		"default key":  func(value *Config) { value.SpaceKey = "default" },
		"primary key":  func(value *Config) { value.SpaceKey = "primary" },
		"operator key": func(value *Config) { value.SpaceKey = "mailbox" },
		"disposable":   func(value *Config) { value.Disposable = false },
		"relative dir": func(value *Config) { value.WorkDir = "relative" },
		"existing dir": func(value *Config) { value.WorkDir = t.TempDir() },
	} {
		t.Run(name, func(t *testing.T) {
			config := base
			config.WorkDir = filepath.Join(t.TempDir(), "cert")
			mutate(&config)
			factory := &fakeFactory{}
			if _, err := Run(t.Context(), config, factory); !errors.Is(err, ErrUnsafeTarget) {
				t.Fatalf("error=%v", err)
			}
			if len(factory.events) != 0 {
				t.Fatalf("unsafe target opened: %v", factory.events)
			}
		})
	}

	config := validConfig(t)
	phaseOne, _ := passingObservations()
	factory := &fakeFactory{sessions: []*fakeSession{{
		binding: expectedBinding(config), inventory: Inventory{Records: 1}, phaseOne: phaseOne,
	}}}
	if _, err := Run(t.Context(), config, factory); !errors.Is(err, ErrCertificationFailed) {
		t.Fatalf("nonempty error=%v", err)
	}
	if slices.Contains(factory.events, "exercise") || !slices.Contains(factory.events, "close") || !slices.Contains(factory.events, "revoke") {
		t.Fatalf("nonempty lifecycle=%v", factory.events)
	}
	assertNoEvidence(t, config)

	config = validConfig(t)
	wrongBinding := expectedBinding(config)
	wrongBinding.Origin = "https://evil.example"
	factory = &fakeFactory{sessions: []*fakeSession{{binding: wrongBinding}}}
	if _, err := Run(t.Context(), config, factory); !errors.Is(err, ErrCertificationFailed) {
		t.Fatalf("runtime binding error=%v", err)
	}
	if slices.Contains(factory.events, "inventory") || !slices.Contains(factory.events, "revoke") {
		t.Fatalf("runtime mismatch lifecycle=%v", factory.events)
	}

	for name, mutate := range map[string]func(*Binding){
		"repo did":  func(value *Binding) { value.RepoDID = "did:plc:wrongtarget" },
		"space uri": func(value *Binding) { value.SpaceURI += "-drift" },
		"audience":  func(value *Binding) { value.Audience = "https://evil.example" },
	} {
		t.Run("runtime "+name, func(t *testing.T) {
			config := validConfig(t)
			binding := expectedBinding(config)
			mutate(&binding)
			factory := &fakeFactory{sessions: []*fakeSession{{binding: binding}}}
			if _, err := Run(t.Context(), config, factory); !errors.Is(err, ErrCertificationFailed) {
				t.Fatalf("runtime binding error=%v", err)
			}
			if slices.Contains(factory.events, "inventory") || !slices.Contains(factory.events, "revoke") {
				t.Fatalf("runtime mismatch lifecycle=%v", factory.events)
			}
		})
	}
}

func TestConfigAcceptsAnyExactPublicHTTPSProviderOrigin(t *testing.T) {
	config := validConfig(t)
	config.Origin = "https://spaces.certified.example"
	config.Audience = config.Origin
	if err := validateConfig(config); err != nil {
		t.Fatalf("provider-neutral origin rejected: %v", err)
	}
	for _, origin := range []string{
		"", "http://spaces.certified.example", "https://spaces.certified.example/path",
		"https://127.0.0.1", "https://LOCALHOST", "https://user@spaces.certified.example",
	} {
		changed := config
		changed.Origin = origin
		changed.Audience = origin
		if err := validateConfig(changed); err == nil {
			t.Fatalf("unsafe provider origin %q accepted", origin)
		}
	}
}

func TestChecksRejectEveryPartialBehavioralProof(t *testing.T) {
	base, recovery := passingObservations()
	mutations := map[string]func(*PhaseOneObservation, *RecoveryObservation){
		"application validation rejection": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.ApplicationValidationRejections--
		},
		"application validated create receipt": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.AcceptedCreateReceipts--
		},
		"private list": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.PublicListStatus = 200
		},
		"private get": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.PublicGetStatus = 200
		},
		"public known blob": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.PublicBlobStatus = 200
		},
		"public blob inventory": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.PublicListBlobsStatus = 200
		},
		"public repo export": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.PublicRepoStatus = 200
		},
		"unreferenced blob status": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.UnreferencedBlobStatus = 500
		},
		"unreferenced blob code": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.UnreferencedBlobCode = ""
		},
		"unreferenced blob inventory": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.UnreferencedBlobListed = true
		},
		"wrong space credential status": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.WrongSpaceCredentialStatus = 500
		},
		"blob":       func(one *PhaseOneObservation, _ *RecoveryObservation) { one.FetchedBlobSHA256 = digest("other") },
		"atomic":     func(one *PhaseOneObservation, _ *RecoveryObservation) { one.AtomicCommittedRecords = 1 },
		"idempotent": func(one *PhaseOneObservation, _ *RecoveryObservation) { one.ClaimsAfterReplay++ },
		"changed state request": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.ChangedStateFailureCode = ""
		},
		"changed store request": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.ChangedStoreFailureCode = ""
		},
		"collision record": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.CollisionRecordsAfter++
		},
		"collision snapshot": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.CollisionSnapshotAfter = digest("collision-drift")
		},
		"collision manifest": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.CollisionManifestAfter = digest("collision-content-drift")
		},
		"stable": func(one *PhaseOneObservation, _ *RecoveryObservation) { one.SecondSnapshotID = digest("later") },
		"inventory count": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.ObservedInventoryRecords--
		},
		"expected inventory count": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.ExpectedInventoryRecords--
		},
		"inventory paths": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.ObservedInventorySHA256 = digest("wrong-paths")
		},
		"heads":     func(one *PhaseOneObservation, _ *RecoveryObservation) { one.ObservedConcurrentHeads-- },
		"tombstone": func(one *PhaseOneObservation, _ *RecoveryObservation) { one.LiveStatesAfterTombstone = 1 },
		"versions": func(one *PhaseOneObservation, _ *RecoveryObservation) {
			one.SelectedFingerprint = one.OriginalFingerprint
		},
		"restart": func(_ *PhaseOneObservation, two *RecoveryObservation) { two.ProjectionSemanticSHA256 = digest("later") },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			one, two := base, recovery
			mutate(&one, &two)
			checks := deriveChecks(one, two)
			if allChecks(checks) {
				t.Fatalf("partial proof passed: %+v", checks)
			}
		})
	}
}

func TestChecksAcceptProtocolDenialSemantics(t *testing.T) {
	one, recovery := passingObservations()
	one.UnreferencedBlobStatus = 404
	one.UnreferencedBlobCode = "ImplementationSpecificNotFound"
	one.WrongSpaceCredentialStatus = 403
	one.WrongSpaceCredentialCode = "ImplementationSpecificDenial"

	checks := deriveChecks(one, recovery)
	if !checks.UnreferencedBlobDenied || !checks.WrongSpaceCredentialDenied {
		t.Fatalf("protocol denial checks = %#v", checks)
	}
}

func TestCertifiedProviderDenialShapesRemainNarrow(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		code   string
		listed bool
		want   bool
	}{
		{name: "legacy XRPC not found", status: 400, code: "BlobNotFound", want: true},
		{name: "HTTP not found", status: 404, code: "ImplementationSpecificNotFound", want: true},
		{name: "leaked inventory", status: 404, code: "BlobNotFound", listed: true},
		{name: "success", status: 200, code: "BlobNotFound"},
		{name: "server failure", status: 500, code: "BlobNotFound"},
		{name: "ambiguous bad request", status: 400, code: "InvalidRequest"},
	} {
		t.Run("unreferenced blob/"+test.name, func(t *testing.T) {
			if got := unreferencedBlobDenied(test.status, test.code, test.listed); got != test.want {
				t.Fatalf("unreferencedBlobDenied(%d, %q, %t) = %t", test.status, test.code, test.listed, got)
			}
		})
	}

	for _, test := range []struct {
		name   string
		status int
		code   string
		want   bool
	}{
		{name: "bad request", status: 400, code: "ImplementationSpecificDenial", want: true},
		{name: "unauthorized", status: 401, code: "ImplementationSpecificDenial", want: true},
		{name: "forbidden", status: 403, code: "ImplementationSpecificDenial", want: true},
		{name: "not found", status: 404, code: "ImplementationSpecificDenial", want: true},
		{name: "success", status: 200, code: "InvalidRequest"},
		{name: "redirect", status: 302, code: "ImplementationSpecificDenial"},
		{name: "conflict", status: 409, code: "ImplementationSpecificDenial"},
		{name: "rate limit", status: 429, code: "ImplementationSpecificDenial"},
		{name: "server failure", status: 500, code: "ImplementationSpecificDenial"},
	} {
		t.Run("wrong space/"+test.name, func(t *testing.T) {
			if got := wrongSpaceCredentialDenied(test.status, test.code); got != test.want {
				t.Fatalf("wrongSpaceCredentialDenied(%d, %q) = %t", test.status, test.code, got)
			}
		})
	}
}

func TestRunRevokesOnFailuresAndRedactsDependencyErrors(t *testing.T) {
	secret := "refresh-token-secret"
	did := "did:plc:sensitiveidentity"
	space := "at://did:plc:sensitiveidentity/space/email.atmos.mailbox/cert"
	one, two := passingObservations()
	for name, configure := range map[string]func(*fakeFactory){
		"open": func(factory *fakeFactory) {
			factory.openErr = fmt.Errorf("%s %s %s", secret, did, space)
		},
		"phase one": func(factory *fakeFactory) {
			factory.sessions[0].exerciseErr = fmt.Errorf("%s %s %s", secret, did, space)
		},
		"phase two": func(factory *fakeFactory) {
			factory.sessions[1].recoverErr = fmt.Errorf("%s %s %s", secret, did, space)
		},
		"close":  func(factory *fakeFactory) { factory.sessions[0].closeErr = fmt.Errorf("%s %s %s", secret, did, space) },
		"revoke": func(factory *fakeFactory) { factory.revokeErr = fmt.Errorf("%s %s %s", secret, did, space) },
	} {
		t.Run(name, func(t *testing.T) {
			config := validConfig(t)
			factory := &fakeFactory{sessions: []*fakeSession{
				{binding: expectedBinding(config), phaseOne: one},
				{binding: expectedBinding(config), recovery: two},
			}}
			configure(factory)
			result, err := Run(t.Context(), config, factory)
			if err == nil || !slices.Contains(factory.events, "revoke") {
				t.Fatalf("result=%+v error=%v lifecycle=%v", result, err, factory.events)
			}
			text := fmt.Sprintf("%v %+v", err, result)
			for _, forbidden := range []string{secret, did, space} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("leak=%q", text)
				}
			}
			assertNoEvidence(t, config)
		})
	}
}

func TestRunReportsOnlySafeFailureStage(t *testing.T) {
	secret := "refresh-token-secret"
	did := "did:plc:sensitiveidentity"
	space := "at://did:plc:sensitiveidentity/space/email.atmos.mailbox/cert"
	config := validConfig(t)
	factory := &fakeFactory{sessions: []*fakeSession{{
		binding:      expectedBinding(config),
		inventoryErr: stagedFailure(FailureStageInspectSourceInventory, fmt.Errorf("%s %s %s", secret, did, space)),
	}}}

	result, err := Run(t.Context(), config, factory)
	if !errors.Is(err, ErrCertificationFailed) {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if got := FailureStageOf(err); got != FailureStageInspectSourceInventory {
		t.Fatalf("stage=%q error=%v", got, err)
	}
	text := fmt.Sprintf("%v %+v", err, result)
	if !strings.Contains(text, string(FailureStageInspectSourceInventory)) {
		t.Fatalf("safe stage missing: %s", text)
	}
	for _, forbidden := range []string{secret, did, space} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("leak=%q", text)
		}
	}
	if !slices.Contains(factory.events, "close") || !slices.Contains(factory.events, "revoke") {
		t.Fatalf("cleanup lifecycle=%v", factory.events)
	}
	assertNoEvidence(t, config)
}

func TestStagedFailureReportsOnlySafeProviderMetadata(t *testing.T) {
	secret := "upstream-secret-code"
	err := stagedFailure(FailureStageStateReplay, fmt.Errorf("sensitive wrapper: %w", &officialspaces.ProviderError{
		Status: 429, Code: secret,
	}))
	if FailureProviderStatusOf(err) != 429 || FailureProviderCodeOf(err) != "" {
		t.Fatalf("status=%d code=%q error=%v", FailureProviderStatusOf(err), FailureProviderCodeOf(err), err)
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "provider HTTP 429") {
		t.Fatalf("unsafe or incomplete provider diagnostic: %v", err)
	}

	err = stagedFailure(FailureStageInspectSourceInventory, &officialspaces.ProviderError{
		Status: 400, Code: "RepoNotFound",
	})
	if FailureProviderStatusOf(err) != 400 || FailureProviderCodeOf(err) != "RepoNotFound" ||
		!strings.Contains(err.Error(), "RepoNotFound") {
		t.Fatalf("safe provider diagnostic missing: %v", err)
	}
}

func TestStagedFailureReportsOnlyAllowlistedCauseCategory(t *testing.T) {
	err := stagedFailure(FailureStageStateReplayAppend, fmt.Errorf("sensitive details: %w", authorityv3.ErrConflict))
	if FailureCategoryOf(err) != "conflict" || !strings.Contains(err.Error(), "category conflict") {
		t.Fatalf("error=%v category=%q", err, FailureCategoryOf(err))
	}
	err = stagedFailure(FailureStageStateReplayAppend, errors.New("sensitive unknown cause"))
	if FailureCategoryOf(err) != "" || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("unknown cause escaped: %v", err)
	}
}

func TestRunBoundsCredentialCleanupAndSuppressesEvidence(t *testing.T) {
	config := validConfig(t)
	one, two := passingObservations()
	factory := &fakeFactory{
		sessions: []*fakeSession{
			{binding: expectedBinding(config), phaseOne: one},
			{binding: expectedBinding(config), recovery: two},
		},
		revokeUntilCanceled: true,
	}
	started := time.Now()
	result, err := run(t.Context(), config, factory, 10*time.Millisecond)
	if !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if !factory.revokeDeadlineObserved {
		t.Fatal("revoke did not receive a deadline")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("cleanup was not bounded: %s", elapsed)
	}
	assertNoEvidence(t, config)
}

func TestWriteEvidenceIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	evidence := authorityv3.Evidence{Version: 4}
	if _, err := writeEvidence(path, evidence); err != nil {
		t.Fatal(err)
	}
	if _, err := writeEvidence(path, evidence); err == nil {
		t.Fatal("existing evidence was overwritten")
	}
}

func TestChallengeIncludesDistinctUnreferencedBlobAndClearsAllSyntheticBytes(t *testing.T) {
	challenge := newChallenge(validConfig(t))
	values := [][]byte{challenge.Raw, challenge.EditedRaw, challenge.PersistentRaw, challenge.UnreferencedRaw}
	for index, value := range values {
		if len(value) == 0 {
			t.Fatalf("synthetic value %d is empty", index)
		}
		for other := 0; other < index; other++ {
			if bytes.Equal(value, values[other]) {
				t.Fatalf("synthetic values %d and %d are identical", index, other)
			}
		}
	}
	retained := append([][]byte(nil), values...)
	challenge.clear()
	if challenge.Raw != nil || challenge.EditedRaw != nil || challenge.PersistentRaw != nil || challenge.UnreferencedRaw != nil {
		t.Fatalf("challenge retained synthetic bytes: %+v", challenge)
	}
	for index, value := range retained {
		if !bytes.Equal(value, make([]byte, len(value))) {
			t.Fatalf("synthetic value %d was not cleared", index)
		}
	}
}

func validConfig(t *testing.T) Config {
	t.Helper()
	runID := "test-run-20260824"
	return Config{
		ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch,
		Epoch:      officialspaces.PinnedEpoch, Origin: HostedAlphaOrigin,
		SchemaSetSHA256:             officialspaces.PinnedSchemaSetSHA256,
		ApplicationValidationSHA256: mailboxstate.OfficialApplicationValidationSHA256,
		RunID:                       runID, SpaceKey: "comail-cert-v3-" + runID,
		RepoDID: "did:plc:certificationtest", Audience: HostedAlphaOrigin,
		SpaceURI: "at://did:plc:certificationtest/space/email.atmos.mailbox/comail-cert-v3-" + runID,
		WorkDir:  filepath.Join(t.TempDir(), "cert"), Disposable: true,
	}
}

func passingObservations() (PhaseOneObservation, RecoveryObservation) {
	snapshot, content, projection := digest("snapshot"), digest("content"), digest("projection")
	original, latest := digest("original"), digest("latest")
	one := PhaseOneObservation{
		ApplicationValidationRejections: requiredApplicationValidationRejections,
		ApplicationValidatedCreates:     12,
		AcceptedCreateReceipts:          12,
		PublicListStatus:                401, PublicGetStatus: 403,
		PublicBlobStatus: 401, PublicListBlobsStatus: 403, PublicRepoStatus: 401,
		UnreferencedBlobStatus: 400, UnreferencedBlobCode: "BlobNotFound", UnreferencedBlobListed: false,
		WrongSpaceCredentialStatus: 400, WrongSpaceCredentialCode: "InvalidCredential",
		BlobReferences: 1, ListedBlobs: 1, FetchedBlobs: 1,
		ExpectedBlobSHA256: digest("blob"), FetchedBlobSHA256: digest("blob"),
		AtomicBatchCreates: 2, AtomicFailureCode: AtomicConflictCode, AtomicCommittedRecords: 0,
		ReplayAttempts: 1, RevisionsBeforeReplay: 5, RevisionsAfterReplay: 5,
		ClaimsBeforeReplay: 5, ClaimsAfterReplay: 5,
		FirstReplayStateSHA256: digest("state"), SecondReplayStateSHA256: digest("state"),
		ChangedStateFailureCode: ChangedRequestConflictCode,
		ChangedStoreFailureCode: ChangedRequestConflictCode,
		CollisionRecordsBefore:  12, CollisionRecordsAfter: 12,
		CollisionSnapshotBefore: snapshot, CollisionSnapshotAfter: snapshot,
		CollisionManifestBefore: content, CollisionManifestAfter: content,
		AuthenticatedReads: 2, FirstSnapshotID: snapshot, SecondSnapshotID: snapshot,
		FirstManifestSHA256: content, SecondManifestSHA256: content,
		ExpectedInventoryRecords: 12, ObservedInventoryRecords: 12,
		ExpectedInventorySHA256: content, ObservedInventorySHA256: content,
		ForkWrites: 2, ObservedConcurrentHeads: 2, MergeParents: 2, HeadsAfterMerge: 1,
		TombstoneWrites: 1, LiveStatesAfterTombstone: 0, ResurrectionFailureCode: TombstoneConflictCode,
		ObservedSourceVersions: 2,
		OriginalFingerprint:    original, LatestFingerprint: latest, SelectedFingerprint: latest,
		SourceContentSHA256: content, ProjectionSemanticSHA256: projection, ProjectedMessages: 1,
	}
	two := RecoveryObservation{
		AuthenticatedReads: 1, SnapshotID: snapshot, SourceContentSHA256: content,
		ProjectionSemanticSHA256: projection, ProjectedMessages: 1,
	}
	return one, two
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256-" + hex.EncodeToString(sum[:])
}

func assertNoEvidence(t *testing.T, config Config) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(config.WorkDir, "evidence.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected evidence: %v", err)
	}
}

type fakeFactory struct {
	sessions               []*fakeSession
	events                 []string
	openErr                error
	revokeErr              error
	revokeUntilCanceled    bool
	revokeDeadlineObserved bool
}

func (factory *fakeFactory) Open(context.Context, Config) (Session, error) {
	factory.events = append(factory.events, "open")
	if factory.openErr != nil {
		return nil, factory.openErr
	}
	if len(factory.sessions) == 0 {
		return nil, errors.New("missing session")
	}
	session := factory.sessions[0]
	factory.sessions = factory.sessions[1:]
	session.events = &factory.events
	return session, nil
}

func (factory *fakeFactory) Revoke(ctx context.Context, _ Config) error {
	factory.events = append(factory.events, "revoke")
	_, factory.revokeDeadlineObserved = ctx.Deadline()
	if factory.revokeUntilCanceled {
		<-ctx.Done()
		return ctx.Err()
	}
	return factory.revokeErr
}

type fakeSession struct {
	events       *[]string
	binding      Binding
	inventory    Inventory
	inventoryErr error
	phaseOne     PhaseOneObservation
	recovery     RecoveryObservation
	exerciseErr  error
	recoverErr   error
	closeErr     error
}

func (session *fakeSession) Binding(context.Context) (Binding, error) {
	*session.events = append(*session.events, "binding")
	return session.binding, nil
}
func (session *fakeSession) InspectTarget(context.Context) (Inventory, error) {
	*session.events = append(*session.events, "inventory")
	return session.inventory, session.inventoryErr
}
func (session *fakeSession) Exercise(context.Context, Challenge) (PhaseOneObservation, error) {
	*session.events = append(*session.events, "exercise")
	return session.phaseOne, session.exerciseErr
}
func (session *fakeSession) Recover(context.Context, Challenge) (RecoveryObservation, error) {
	*session.events = append(*session.events, "recover")
	return session.recovery, session.recoverErr
}
func (session *fakeSession) Close() error {
	*session.events = append(*session.events, "close")
	return session.closeErr
}

var _ Factory = (*fakeFactory)(nil)
var _ Session = (*fakeSession)(nil)
