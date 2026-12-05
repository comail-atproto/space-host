package onboardingbroker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestAdmissionRegistryPersistsEncryptedCrossPDSAdmissionsAcrossRestart(t *testing.T) {
	store, vaultPath, keyPath := newAdmissionTestStore(t)
	first := testAdmission(Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}, "pilot1", strings.Repeat("a", 64))
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{first})
	if err != nil {
		t.Fatal(err)
	}
	second := testAdmission(Account{
		DID:       "did:web:mail.example.com",
		PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}, "tester2", strings.Repeat("b", 64))
	if added, err := registry.Admit(t.Context(), second); err != nil || !added {
		t.Fatalf("admit second PDS: added=%t err=%v", added, err)
	}
	if added, err := registry.Admit(t.Context(), second); err != nil || added {
		t.Fatalf("repeat second PDS: added=%t err=%v", added, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range []string{first.Account.DID, second.Account.DID, first.Account.PDSOrigin, second.Account.PDSOrigin} {
		if strings.Contains(string(raw), plaintext) {
			t.Fatalf("encrypted registry leaked %q", plaintext)
		}
	}
	reopened, err := authvault.Open(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	restarted, err := OpenAdmissionRegistry(t.Context(), reopened, []Admission{first})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := restarted.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot) != 2 || snapshot[0] != first || snapshot[1] != second {
		t.Fatalf("restart snapshot = %#v", snapshot)
	}
}

func TestAdmissionRegistrySerializesConcurrentAdmissionAndHandleRefresh(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	admission := testAdmission(Account{
		DID:       "did:web:mail.example.com",
		PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}, "tester1", strings.Repeat("c", 64))
	var added atomic.Int32
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			wasAdded, admitErr := registry.Admit(t.Context(), admission)
			if admitErr != nil {
				t.Errorf("admit: %v", admitErr)
				return
			}
			if wasAdded {
				added.Add(1)
			}
		}()
	}
	wait.Wait()
	if added.Load() != 1 {
		t.Fatalf("successful durable admissions = %d", added.Load())
	}
	refreshed := admission
	refreshed.Account.Handle = "mail.example.com"
	if changed, err := registry.Admit(t.Context(), refreshed); err != nil || !changed {
		t.Fatalf("refresh handle: changed=%t err=%v", changed, err)
	}
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != 1 || snapshot[0] != refreshed {
		t.Fatalf("refreshed snapshot=%#v err=%v", snapshot, err)
	}
}

func TestAdmissionRegistryDoesNotLoseDistinctConcurrentAdmissions(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	secondRegistry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	registries := []*AdmissionRegistry{registry, secondRegistry}
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		index := index
		wait.Add(1)
		go func() {
			defer wait.Done()
			admission := testAdmission(Account{
				DID:       fmt.Sprintf("did:web:user-%02d.example.com", index),
				PDSOrigin: fmt.Sprintf("https://pds-%02d.example.com", index), SpaceKey: "primary",
			}, fmt.Sprintf("parallel%02d", index), strings.Repeat("c", 64))
			if _, admitErr := registries[index%len(registries)].Admit(t.Context(), admission); admitErr != nil {
				t.Errorf("admit %d: %v", index, admitErr)
			}
		}()
	}
	wait.Wait()
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != 32 {
		t.Fatalf("concurrent snapshot count=%d err=%v", len(snapshot), err)
	}
}

func TestAdmissionRegistryRejectsProviderOrCertificateMutation(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	admission := testAdmission(Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}, "tester1", strings.Repeat("d", 64))
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{admission})
	if err != nil {
		t.Fatal(err)
	}
	changed := admission
	changed.Account.PDSOrigin = "https://other-pds.example.com"
	changed.Provider.Origin = changed.Account.PDSOrigin
	if _, err := registry.Admit(t.Context(), changed); err == nil {
		t.Fatal("DID provider migration was admitted in place")
	}
	changed = admission
	changed.Provider.AuthorityCertificateSHA256 = strings.Repeat("e", 64)
	if _, err := registry.Admit(t.Context(), changed); err == nil {
		t.Fatal("provider certificate mutation was admitted in place")
	}
	invalid := admission
	invalid.Account.DID = "did:web:other.example.com"
	invalid.Provider.AuthorityCertificateSHA256 = "uncertified"
	if _, err := registry.Admit(t.Context(), invalid); err == nil {
		t.Fatal("uncertified provider admission was accepted")
	}
	inconsistent := admission
	inconsistent.Account.DID = "did:web:other.example.com"
	inconsistent.ProvisioningMetadataPath = "/oauth/client/other1/provision.json"
	inconsistent.SteadyMetadataPath = "/oauth/client/other1/steady.json"
	inconsistent.Provider.AuthorityCertificateSHA256 = strings.Repeat("e", 64)
	if _, err := registry.Admit(t.Context(), inconsistent); err == nil {
		t.Fatal("same provider epoch was admitted with conflicting certificates")
	}
}

func TestAdmissionRegistryPersistsDocumentedAccountBound(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	seeds := make([]Admission, 0, MaxExplicitAccounts)
	for index := 0; index < MaxExplicitAccounts; index++ {
		seeds = append(seeds, testAdmission(Account{
			DID:       fmt.Sprintf("did:web:user-%04d.example.com", index),
			PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
		}, fmt.Sprintf("tester%04d", index), strings.Repeat("f", 64)))
	}
	registry, err := OpenAdmissionRegistry(t.Context(), store, seeds)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != MaxExplicitAccounts {
		t.Fatalf("bounded snapshot count=%d err=%v", len(snapshot), err)
	}
	// Every admission here carries a full provider certification, as production
	// admissions do. Real handles and paths vary, so require half the vault's
	// 2 MiB record bound as margin.
	encoded, err := store.GetRecord(t.Context(), admissionRegistryRecord)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 1024*1024 {
		t.Fatalf("registry record is %d bytes; want at most half the 2 MiB vault record bound", len(encoded))
	}
	overflow := testAdmission(Account{
		DID: "did:web:overflow.example.com", PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}, "overflow1", strings.Repeat("f", 64))
	if _, err := registry.Admit(t.Context(), overflow); err == nil {
		t.Fatal("admission registry overflow was accepted")
	}
}

func TestAdmissionRegistryFailsClosedOnCorruptDurableState(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	if err := store.SetRecord(t.Context(), admissionRegistryRecord, []byte(`{"version":1,"admissions":[{"unknown":true}]}`), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAdmissionRegistry(t.Context(), store, nil); err == nil {
		t.Fatal("corrupt durable admission state was treated as empty")
	}
}

func testAdmission(account Account, slug, certificate string) Admission {
	return Admission{
		Account:                  account,
		ProvisioningMetadataPath: "/oauth/client/" + slug + "/provision.json",
		SteadyMetadataPath:       "/oauth/client/" + slug + "/steady.json",
		Provider: ProviderCertification{
			ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch, Origin: account.PDSOrigin,
			Epoch: officialspaces.PinnedEpoch, AuthorityCertificateSHA256: certificate,
			AuthorityGeneration: authorityv3.AuthorityGeneration,
		},
	}
}

func newAdmissionTestStore(t *testing.T) (*authvault.Store, string, string) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(directory, "vault")
	keyPath := filepath.Join(directory, "key")
	store, err := authvault.Create(vaultPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, vaultPath, keyPath
}
