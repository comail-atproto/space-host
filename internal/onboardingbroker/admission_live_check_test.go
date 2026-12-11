package onboardingbroker

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
)

// liveCheckAdmission is the durable record produced by an authenticated
// login on an arbitrary compatible PDS: no provider certification is pinned.
func liveCheckAdmission(account Account, slug string) Admission {
	return Admission{
		Account:                  account,
		ProvisioningMetadataPath: "/oauth/client/" + slug + "/provision.json",
		SteadyMetadataPath:       "/oauth/client/" + slug + "/steady.json",
	}
}

func TestAdmissionRegistryPersistsLiveCheckAdmissionsWithoutCertification(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	account := Account{
		DID: "did:web:mail.example.com", PDSOrigin: "https://arbitrary-pds.example.com", SpaceKey: "primary",
	}
	live := liveCheckAdmission(account, "livecheck1")
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{live})
	if err != nil {
		t.Fatalf("live-check admission rejected: %v", err)
	}
	secondAccount := Account{
		DID: "did:web:other.example.org", PDSOrigin: "https://other-pds.example.org", SpaceKey: "primary",
	}
	if added, err := registry.Admit(t.Context(), liveCheckAdmission(secondAccount, "livecheck2")); err != nil || !added {
		t.Fatalf("second live-check admission: added=%t err=%v", added, err)
	}
	if added, err := registry.Admit(t.Context(), live); err != nil || added {
		t.Fatalf("repeat live-check admission: added=%t err=%v", added, err)
	}
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != 2 || snapshot[0] != live || snapshot[1] != liveCheckAdmission(secondAccount, "livecheck2") {
		t.Fatalf("snapshot=%#v err=%v", snapshot, err)
	}
}

// A live-check admission must never silently acquire a provider certificate:
// upgrading it to a certified binding is an explicit migration, and its PDS
// remains immutable like any existing admission.
func TestAdmissionRegistryLiveCheckAuthorityIsImmutable(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	account := Account{
		DID: "did:web:mail.example.com", PDSOrigin: "https://arbitrary-pds.example.com", SpaceKey: "primary",
	}
	live := liveCheckAdmission(account, "livecheck1")
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{live})
	if err != nil {
		t.Fatal(err)
	}
	certified := testAdmission(account, "livecheck1", strings.Repeat("a", 64))
	if _, err := registry.Admit(t.Context(), certified); err == nil {
		t.Fatal("live-check admission silently acquired a provider certificate")
	}
	migrated := live
	migrated.Account.PDSOrigin = "https://moved.example.com"
	migrated.Provider.Origin = migrated.Account.PDSOrigin
	if _, err := registry.Admit(t.Context(), migrated); err == nil {
		t.Fatal("live-check admission PDS was silently migrated")
	}
}

// Existing durable records that pinned a certification must keep decoding and
// keep their exact pin: removing the certification gate must not rewrite or
// relax already admitted providers.
func TestAdmissionRegistryDecodesLegacyCertifiedRecordsAndKeepsExactPin(t *testing.T) {
	store, vaultPath, keyPath := newAdmissionTestStore(t)
	certified := testAdmission(Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}, "legacy1", strings.Repeat("d", 64))
	if _, err := OpenAdmissionRegistry(t.Context(), store, []Admission{certified}); err != nil {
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
		t.Fatalf("legacy certified record failed to decode: %v", err)
	}
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != 1 || snapshot[0] != certified {
		t.Fatalf("legacy snapshot=%#v err=%v", snapshot, err)
	}
	changed := certified
	changed.Provider.AuthorityCertificateSHA256 = strings.Repeat("e", 64)
	if _, err := registry.Admit(t.Context(), changed); err == nil {
		t.Fatal("legacy provider certificate was mutated in place")
	}
	forged := testAdmission(Account{
		DID: "did:web:other.example.com", PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}, "legacy2", strings.Repeat("d", 64))
	if _, err := registry.Admit(t.Context(), forged); err != nil {
		t.Fatalf("consistent legacy certificate for a second account rejected: %v", err)
	}
	conflicting := testAdmission(Account{
		DID: "did:web:third.example.com", PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}, "legacy3", strings.Repeat("f", 64))
	if _, err := registry.Admit(t.Context(), conflicting); err == nil {
		t.Fatal("same provider epoch admitted conflicting certificates")
	}
}

func TestAdmissionRegistryMixesLiveCheckAndCertifiedAdmissionsConcurrently(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for index := 0; index < 16; index++ {
		index := index
		wait.Add(1)
		go func() {
			defer wait.Done()
			account := Account{
				DID:       "did:web:user-live.example.com",
				PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
			}
			if index%2 == 0 {
				account.DID = "did:web:user-certified.example.com"
			}
			slug := "livecheck"
			admission := liveCheckAdmission(account, slug)
			if index%2 == 0 {
				slug = "certified"
				admission = testAdmission(account, slug, strings.Repeat("a", 64))
			}
			if _, admitErr := registry.Admit(t.Context(), admission); admitErr != nil {
				t.Errorf("admit %d: %v", index, admitErr)
			}
		}()
	}
	wait.Wait()
	snapshot, err := registry.Snapshot(t.Context())
	if err != nil || len(snapshot) != 2 {
		t.Fatalf("mixed snapshot count=%d err=%v", len(snapshot), err)
	}
}

// A v1 record without provider material remains valid and must round-trip.
func TestAdmissionRegistryDecodesRecordsWrittenWithoutAuthorityFields(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	account := Account{
		DID: "did:web:plain.example.com", PDSOrigin: "https://plain.example.com", SpaceKey: "primary",
	}
	admission := Admission{
		Account:                  account,
		ProvisioningMetadataPath: "/oauth/client/plainacc/provision.json",
		SteadyMetadataPath:       "/oauth/client/plainacc/steady.json",
	}
	if _, err := OpenAdmissionRegistry(t.Context(), store, []Admission{admission}); err != nil {
		t.Fatalf("authority-less record rejected: %v", err)
	}
	store, _, _ = newAdmissionTestStore(t)
	if err := store.SetRecord(t.Context(), admissionRegistryRecord, []byte(`{"version":1,"admissions":[
		{"account":{"did":"did:web:legacy.example","pdsOrigin":"https://pds.example.com","spaceKey":"primary"},
		 "provisioningMetadataPath":"/oauth/client/legacyaa/provision.json","steadyMetadataPath":"/oauth/client/legacyaa/steady.json"}]}`), time.Time{}); err != nil {
		t.Fatal(err)
	}
	decoded, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatalf("record without provider JSON rejected: %v", err)
	}
	snapshot, err := decoded.Snapshot(t.Context())
	if err != nil || len(snapshot) != 1 || snapshot[0].Provider != (ProviderCertification{}) {
		t.Fatalf("decoded snapshot=%#v err=%v", snapshot, err)
	}
	if snapshot[0].ProvisioningMetadataPath != "/oauth/client/legacyaa/provision.json" {
		t.Fatalf("decoded metadata path=%q", snapshot[0].ProvisioningMetadataPath)
	}
}
