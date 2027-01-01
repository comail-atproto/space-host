package onboardingbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

type fakeAdmissionPreparer struct {
	admissions []Admission
	err        error
}

func (p *fakeAdmissionPreparer) PrepareAdmission(_ context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
	p.admissions = append(p.admissions, admission)
	return OAuthRuntime{Account: admission.Account}, authorityv3.Binding{Target: authorityTarget(admission)}, p.err
}

type fakeRuntimeInstaller struct {
	accounts []Account
	err      error
}

func (i *fakeRuntimeInstaller) AddRuntime(runtime OAuthRuntime) (bool, error) {
	i.accounts = append(i.accounts, runtime.Account)
	return i.err == nil, i.err
}

type fakeAuthorityInstaller struct {
	calls int
	err   error
}

func (i *fakeAuthorityInstaller) AddBinding(authorityv3.Binding) (bool, error) {
	i.calls++
	return i.err == nil, i.err
}

func TestAdmissionControllerAdmitsAndRestoresAcrossPDSOrigins(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	first := testAdmission(Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}, "unused1", strings.Repeat("a", 64))
	if _, err := registry.Admit(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	directory, err := NewAccountDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	preparer := &fakeAdmissionPreparer{}
	runtimes := &fakeRuntimeInstaller{}
	authority := &fakeAuthorityInstaller{}
	controller, err := NewAdmissionController(AdmissionControllerConfig{
		Registry: registry, Accounts: directory,
		Preparer: preparer, Runtimes: runtimes, Authority: authority,
		Random: bytes.NewReader(bytes.Repeat([]byte{7}, 64)),
	})
	if err != nil {
		t.Fatal(err)
	}
	account, err := controller.EnsureAdmission(
		t.Context(), "did:web:mail.example.com", "", "https://pds.example.com",
	)
	if err != nil {
		t.Fatal(err)
	}
	if account.DID != "did:web:mail.example.com" || account.Handle != "" || account.PDSOrigin != "https://pds.example.com" {
		t.Fatalf("admitted account = %#v", account)
	}
	if len(preparer.admissions) != 1 || len(runtimes.accounts) != 1 || authority.calls != 1 {
		t.Fatalf("prepare=%d runtimes=%d authority=%d", len(preparer.admissions), len(runtimes.accounts), authority.calls)
	}
	persisted, err := registry.Snapshot(t.Context())
	if err != nil || len(persisted) != 2 {
		t.Fatalf("persisted=%#v err=%v", persisted, err)
	}
	if persisted[0].ProvisioningMetadataPath == persisted[0].SteadyMetadataPath ||
		strings.Contains(persisted[0].ProvisioningMetadataPath, account.DID) {
		t.Fatalf("metadata paths are not opaque and distinct: %#v", persisted[0])
	}
	target, err := controller.ResolveAuthorityTarget(t.Context(), account.DID, account.PDSOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if target.ProviderID != "official-spaces-transport@"+officialspaces.PinnedEpoch || target.Origin != account.PDSOrigin ||
		target.SpaceURI != "at://"+account.DID+"/space/email.atmos.mailbox/primary" ||
		target.RepoDID != account.DID || target.AuthorityCertificateSHA256 != "" ||
		target.AuthorityCertificateGeneration != authorityv3.AuthorityGeneration {
		t.Fatalf("resolved authority target = %#v", target)
	}
	for _, mismatch := range []struct{ did, origin string }{
		{account.DID, first.Account.PDSOrigin},
		{testDID, account.PDSOrigin},
	} {
		if _, err := controller.ResolveAuthorityTarget(t.Context(), mismatch.did, mismatch.origin); err == nil {
			t.Fatalf("mismatched target lookup unexpectedly passed: %#v", mismatch)
		}
	}

	restartedAccounts, _ := NewAccountDirectory(nil)
	restartedPreparer := &fakeAdmissionPreparer{}
	restartedRuntimes := &fakeRuntimeInstaller{}
	restartedAuthority := &fakeAuthorityInstaller{}
	restarted, err := NewAdmissionController(AdmissionControllerConfig{
		Registry: registry, Accounts: restartedAccounts,
		Preparer: restartedPreparer, Runtimes: restartedRuntimes, Authority: restartedAuthority,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.ActivateAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, ok := restartedAccounts.Resolve(account.DID, ""); !ok || got != account || len(restartedPreparer.admissions) != 2 {
		t.Fatalf("restart account=%#v ok=%t prepares=%d", got, ok, len(restartedPreparer.admissions))
	}
}

func TestAdmissionControllerRestoresOtherAccountsWhenProviderDNSFails(t *testing.T) {
	tests := []struct {
		name string
		err  *net.DNSError
	}{
		{"missing name", &net.DNSError{Err: "no such host", IsNotFound: true}},
		{"timeout", &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
		{"temporary failure", &net.DNSError{Err: "server misbehaving", IsTemporary: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertAdmissionRestoredAfterDNSRecovers(t, test.err)
		})
	}
}

func assertAdmissionRestoredAfterDNSRecovers(t *testing.T, dnsErr *net.DNSError) {
	t.Helper()
	store, _, _ := newAdmissionTestStore(t)
	missing := testAdmission(Account{
		DID: "did:web:one.example.com", PDSOrigin: "https://missing.example.com", SpaceKey: "primary",
	}, "missing", strings.Repeat("a", 64))
	healthy := testAdmission(Account{
		DID: "did:web:two.example.com", PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}, "healthy", strings.Repeat("b", 64))
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{missing, healthy})
	if err != nil {
		t.Fatal(err)
	}
	directory, _ := NewAccountDirectory(nil)
	runtimes := &fakeRuntimeInstaller{}
	authority := &fakeAuthorityInstaller{}
	preparer := &fakeAdmissionPreparer{}
	controller, err := NewAdmissionController(AdmissionControllerConfig{
		Registry: registry, Accounts: directory, Runtimes: runtimes, Authority: authority,
		Preparer: admissionPreparerFunc(func(ctx context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
			if admission == missing && dnsErr != nil {
				return OAuthRuntime{}, authorityv3.Binding{}, fmt.Errorf("resolve pinned provider: %w", dnsErr)
			}
			return preparer.PrepareAdmission(ctx, admission)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.ActivateAll(t.Context()); err != nil {
		t.Fatalf("restore saved accounts: %v", err)
	}
	if len(runtimes.accounts) != 1 || runtimes.accounts[0] != healthy.Account || authority.calls != 1 {
		t.Fatalf("restored runtimes=%v authority bindings=%d", runtimes.accounts, authority.calls)
	}
	if target, err := controller.ResolveAuthorityTarget(t.Context(), healthy.Account.DID, healthy.Account.PDSOrigin); err != nil || target != authorityTarget(healthy) {
		t.Fatalf("healthy provider target=%v err=%v", target, err)
	}
	if _, err := controller.ResolveAuthorityTarget(t.Context(), missing.Account.DID, missing.Account.PDSOrigin); err == nil {
		t.Fatal("unavailable provider became request-addressable")
	}
	if _, err := controller.EnsureAdmission(t.Context(), missing.Account.DID, "", missing.Account.PDSOrigin); !errors.Is(err, dnsErr) {
		t.Fatalf("login while DNS is unavailable: %v", err)
	}
	dnsErr = nil
	if account, err := controller.EnsureAdmission(t.Context(), missing.Account.DID, "", missing.Account.PDSOrigin); err != nil || account != missing.Account {
		t.Fatalf("retry of saved admission: account=%v err=%v", account, err)
	}
	if target, err := controller.ResolveAuthorityTarget(t.Context(), missing.Account.DID, missing.Account.PDSOrigin); err != nil || target != authorityTarget(missing) {
		t.Fatalf("recovered provider target=%v err=%v", target, err)
	}
}

func TestAdmissionControllerRetriesAccountsThatStartupLeftOut(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	broken := testAdmission(Account{
		DID: "did:web:one.example.com", PDSOrigin: "https://broken.example.com", SpaceKey: "primary",
	}, "broken", strings.Repeat("a", 64))
	healthy := testAdmission(Account{
		DID: "did:web:two.example.com", PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}, "healthy", strings.Repeat("b", 64))
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{broken, healthy})
	if err != nil {
		t.Fatal(err)
	}
	unusable := true
	controller, _, _ := newAdmissionControllerRuntimeTest(t, registry, admissionPreparerFunc(func(ctx context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
		if admission == broken && unusable {
			return OAuthRuntime{}, authorityv3.Binding{}, errors.New("synthetic unusable provider")
		}
		return prepareAdmissionTestRuntime(ctx, admission)
	}))
	left := func(want int) {
		t.Helper()
		if got := controller.deferredCount(); got != want {
			t.Errorf("accounts left out = %d, want %d", got, want)
		}
		if _, ok := controller.accounts.Resolve(healthy.Account.DID, ""); !ok {
			t.Error("the healthy account is not reachable")
		}
		if _, ok := controller.accounts.Resolve(broken.Account.DID, ""); ok != (want == 0) {
			t.Errorf("the other account is reachable = %t", ok)
		}
	}
	if err := controller.ActivateAll(t.Context()); err != nil {
		t.Fatalf("one account stopped the start: %v", err)
	}
	left(1)
	controller.RetryDeferred(t.Context())
	left(1)
	unusable = false
	controller.RetryDeferred(t.Context())
	left(0)
	if target, err := controller.ResolveAuthorityTarget(t.Context(), broken.Account.DID, broken.Account.PDSOrigin); err != nil || target != authorityTarget(broken) {
		t.Errorf("restored target = %v, %v", target, err)
	}
}

func TestAdmissionControllerKeepsFailedActivationInaccessible(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	directory, _ := NewAccountDirectory(nil)
	preparer := &fakeAdmissionPreparer{err: errors.New("synthetic runtime failure")}
	controller, err := NewAdmissionController(AdmissionControllerConfig{
		Registry: registry, Accounts: directory,
		Preparer: preparer, Runtimes: &fakeRuntimeInstaller{}, Authority: &fakeAuthorityInstaller{},
		Random: bytes.NewReader(bytes.Repeat([]byte{9}, 64)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := controller.EnsureAdmission(t.Context(), "did:key:zUnsupported", "", "https://pds.example.com"); err == nil {
		t.Fatal("unsupported DID method was admitted")
	}
	if snapshot, err := registry.Snapshot(t.Context()); err != nil || len(snapshot) != 0 {
		t.Fatalf("unsupported DID admission persisted=%#v err=%v", snapshot, err)
	}

	did := "did:web:mail.example.com"
	if _, err := controller.EnsureAdmission(t.Context(), did, "", "https://pds.example.com"); err == nil {
		t.Fatal("runtime failure was treated as active")
	}
	if _, ok := directory.Resolve(did, ""); ok {
		t.Fatal("failed activation became request-addressable")
	}
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != 1 || snapshot[0].Account.DID != did {
		t.Fatalf("recoverable durable intent=%#v err=%v", snapshot, err)
	}
	if err := controller.ActivateAll(t.Context()); !errors.Is(err, preparer.err) {
		t.Fatalf("startup must report a fault that hits every account: %v", err)
	}
	preparer.err = nil
	if _, err := controller.EnsureAdmission(t.Context(), did, "", "https://pds.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, ok := directory.Resolve(did, ""); !ok {
		t.Fatal("retry did not activate durable admission")
	}
}

func TestAdmissionControllerRestoresFullCapacityAfterVaultReopen(t *testing.T) {
	t.Parallel()
	store, vaultPath, keyPath := newAdmissionTestStore(t)
	admissions := make([]Admission, MaxExplicitAccounts)
	for index := range admissions {
		admissions[index] = testAdmission(Account{
			DID:       fmt.Sprintf("did:web:user-%05d.example.com", index),
			PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
		}, fmt.Sprintf("tester%05d", index), strings.Repeat("f", 64))
	}
	if _, err := OpenAdmissionRegistry(t.Context(), store, admissions); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	registry, err := OpenAdmissionRegistry(t.Context(), reopened, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, driver, authority := newAdmissionControllerRuntimeTest(t, registry, admissionPreparerFunc(prepareAdmissionTestRuntime))
	if err := controller.ActivateAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, admission := range admissions {
		assertAdmissionRuntimeReads(t, controller, driver, authority, admission)
	}
	if _, err := controller.EnsureAdmission(t.Context(), "did:web:overflow.example.com", "", "https://pds.example.com"); !errors.Is(err, ErrAdmissionFull) || err.Error() != "onboardingbroker: admission registry exceeds safety bound" {
		t.Fatalf("overflow admission error = %v", err)
	}
	last := admissions[len(admissions)-1].Account
	if _, err := controller.EnsureAdmission(t.Context(), last.DID, "", last.PDSOrigin); err != nil {
		t.Fatalf("admitted account at the limit was refused: %v", err)
	}
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != len(admissions) || len(controller.accounts.Snapshot()) != len(admissions) {
		t.Fatalf("after overflow: durable=%d active=%d err=%v", len(snapshot), len(controller.accounts.Snapshot()), err)
	}
	for index, admission := range admissions {
		if snapshot[index] != admission {
			t.Fatalf("overflow changed admission %d: %#v", index, snapshot[index])
		}
	}
}

func TestAdmissionControllerKeepsExistingAccountReadsAvailableDuringAdmission(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	fixture, err := os.ReadFile("../authorityv3/testdata/official-v3/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		SnapshotResponse struct {
			Snapshot authorityv3.Snapshot `json:"snapshot"`
		} `json:"snapshotResponse"`
	}
	if err := json.Unmarshal(fixture, &vector); err != nil {
		t.Fatal(err)
	}
	existing := testAdmission(Account{
		DID: vector.SnapshotResponse.Snapshot.Target.RepoDID, PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}, "existing1", strings.Repeat("a", 64))
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{existing})
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	preparer := admissionPreparerFunc(func(ctx context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
		if admission.Account.DID != existing.Account.DID {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return OAuthRuntime{}, authorityv3.Binding{}, ctx.Err()
			}
		}
		runtime, binding, err := prepareAdmissionTestRuntime(ctx, admission)
		if admission.Account.DID == existing.Account.DID {
			binding.Engine = &admissionReadEngine{target: binding.Target, snapshotFixture: fixture}
		}
		return runtime, binding, err
	})
	controller, driver, authority := newAdmissionControllerRuntimeTest(t, registry, preparer)
	if err := controller.ActivateAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var reads sync.WaitGroup
	go func() {
		_, err := controller.EnsureAdmission(ctx, "did:web:new.example.com", "", "https://pds.example.com")
		done <- err
	}()
	defer func() {
		close(release)
		reads.Wait()
		if err := <-done; err != nil {
			t.Errorf("new admission: %v", err)
		}
		if _, ok := controller.accounts.Resolve("did:web:new.example.com", ""); !ok {
			t.Error("new admission did not become accessible after preparation")
		}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("new admission did not reach runtime preparation")
	}
	if _, ok := controller.accounts.Resolve("did:web:new.example.com", ""); ok {
		t.Fatal("incomplete admission became accessible")
	}
	readsDone := make(chan struct{})
	reads.Add(1)
	go func() {
		defer reads.Done()
		defer close(readsDone)
		assertAdmissionRuntimeReads(t, controller, driver, authority, existing)
		if target, err := controller.ResolveAuthorityTarget(ctx, existing.Account.DID, existing.Account.PDSOrigin); err != nil || target != authorityTarget(existing) {
			t.Errorf("existing authority target = %#v, err=%v", target, err)
		}
		body, err := json.Marshal(struct {
			Version int                `json:"version"`
			Target  authorityv3.Target `json:"target"`
		}{authorityv3.ProtocolVersion, authorityTarget(existing)})
		if err != nil {
			t.Error(err)
			return
		}
		request := httptest.NewRequest(http.MethodPost, "/v3/snapshot", bytes.NewReader(body)).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer synthetic-authority-token")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		authority.ServeHTTP(response, request)
		var result struct {
			Snapshot authorityv3.Snapshot `json:"snapshot"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Error(err)
			return
		}
		if response.Code != http.StatusOK || len(result.Snapshot.Messages) != 1 || !bytes.Equal(result.Snapshot.Messages[0].Raw, vector.SnapshotResponse.Snapshot.Messages[0].Raw) {
			t.Errorf("existing mailbox read: status=%d body=%s", response.Code, response.Body.String())
		}
	}()
	select {
	case <-readsDone:
	case <-ctx.Done():
		t.Fatal("existing account reads waited for the new admission")
	}
}

type admissionPreparerFunc func(context.Context, Admission) (OAuthRuntime, authorityv3.Binding, error)

func (prepare admissionPreparerFunc) PrepareAdmission(ctx context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
	return prepare(ctx, admission)
}

func prepareAdmissionTestRuntime(_ context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
	const origin = "https://broker.example.com"
	runtime := OAuthRuntime{
		Account: admission.Account, ProvisioningMetadataPath: admission.ProvisioningMetadataPath, SteadyMetadataPath: admission.SteadyMetadataPath,
		Provisioning: &stubProvisioningOAuth{
			metadata: oauth.ClientMetadata{ClientID: origin + admission.ProvisioningMetadataPath, RedirectURIs: []string{origin + "/oauth/provision/callback"}},
			started:  oauthclient.StartResult{State: admission.Account.DID},
		},
		Steady: &stubSteadyOAuth{metadata: oauth.ClientMetadata{
			ClientID: origin + admission.SteadyMetadataPath, RedirectURIs: []string{origin + "/oauth/steady/callback"},
		}},
		ProveSteady:     func(context.Context, string) error { return nil },
		InitializeReady: func(context.Context) error { return nil },
	}
	target := authorityTarget(admission)
	return runtime, authorityv3.Binding{Target: target, Engine: &admissionReadEngine{target: target}}, nil
}

type admissionReadEngine struct {
	authorityv3.Engine
	target          authorityv3.Target
	snapshotFixture []byte
}

func (engine *admissionReadEngine) Snapshot(context.Context) (authorityv3.Snapshot, error) {
	var vector struct {
		SnapshotResponse struct {
			Snapshot authorityv3.Snapshot `json:"snapshot"`
		} `json:"snapshotResponse"`
	}
	if err := json.Unmarshal(engine.snapshotFixture, &vector); err != nil {
		return authorityv3.Snapshot{}, err
	}
	snapshot := vector.SnapshotResponse.Snapshot
	snapshot.Target = engine.target
	for index := range snapshot.Messages {
		snapshot.Messages[index].URI = engine.target.SpaceURI + "/" + engine.target.RepoDID + "/email.atmos.message/" + snapshot.Messages[index].RKey
	}
	return snapshot, nil
}

func (engine *admissionReadEngine) Capabilities(context.Context) (authorityv3.Capabilities, error) {
	return authorityv3.Capabilities{
		PrivateRecords: true, ReferencedBlobs: true, AtomicCreateBatch: true,
		IdempotentOperationClaims: true, AuthenticatedStableRead: true, CompleteInventory: true,
		ConcurrentHeads: true, Tombstones: true, SourceVersioning: true,
		AuthorityCertificateSHA256: engine.target.AuthorityCertificateSHA256, AuthorityGeneration: authorityv3.AuthorityGeneration,
	}, nil
}

func newAdmissionControllerRuntimeTest(t *testing.T, registry *AdmissionRegistry, preparer AdmissionPreparer) (*AdmissionController, *ExactOAuthDriver, *authorityv3.Multiplexer) {
	t.Helper()
	directory, err := NewAccountDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	driver, err := NewExactOAuthDriver("https://broker.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := authorityv3.NewMultiplexer("synthetic-authority-token", nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, err := NewAdmissionController(AdmissionControllerConfig{
		Registry: registry, Accounts: directory, Preparer: preparer, Runtimes: driver, Authority: authority,
	})
	if err != nil {
		t.Fatal(err)
	}
	return controller, driver, authority
}

func assertAdmissionRuntimeReads(t *testing.T, controller *AdmissionController, driver *ExactOAuthDriver, authority *authorityv3.Multiplexer, admission Admission) {
	t.Helper()
	if account, ok := controller.accounts.Resolve(admission.Account.DID, admission.Account.Handle); !ok || account != admission.Account {
		t.Errorf("restored account %s = %#v, found=%t", admission.Account.DID, account, ok)
		return
	}
	for _, path := range []string{admission.ProvisioningMetadataPath, admission.SteadyMetadataPath} {
		if metadata, ok := driver.ClientMetadata(path); !ok || metadata.ClientID != "https://broker.example.com"+path {
			t.Errorf("OAuth metadata %s = %#v, found=%t", path, metadata, ok)
			return
		}
	}
	if started, err := driver.StartProvisioning(t.Context(), admission.Account); err != nil || started.State != admission.Account.DID {
		t.Errorf("OAuth runtime %s: started=%#v err=%v", admission.Account.DID, started, err)
		return
	}
	target := authorityTarget(admission)
	body, err := json.Marshal(struct {
		Version int                `json:"version"`
		Target  authorityv3.Target `json:"target"`
	}{authorityv3.ProtocolVersion, target})
	if err != nil {
		t.Error(err)
		return
	}
	request := httptest.NewRequest(http.MethodPost, "/v3/capabilities", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer synthetic-authority-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	authority.ServeHTTP(response, request)
	var result struct {
		Target       authorityv3.Target       `json:"target"`
		Capabilities authorityv3.Capabilities `json:"capabilities"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Error(err)
		return
	}
	if response.Code != http.StatusOK || result.Target != target || result.Capabilities.AuthorityCertificateSHA256 != admission.Provider.AuthorityCertificateSHA256 {
		t.Errorf("authority read %s: status=%d body=%s", admission.Account.DID, response.Code, response.Body.String())
	}
}
