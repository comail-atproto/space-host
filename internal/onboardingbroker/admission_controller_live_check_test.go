package onboardingbroker

import (
	"bytes"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// The controller admits any OAuth-verified DID/PDS tuple by default: the
// authenticated login itself performs the live Spaces checks. No prior
// provider registration, evidence file, or runtime catalog is consulted.
func TestAdmissionControllerAdmitsUnregisteredPDSWithoutCertification(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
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
		Random: bytes.NewReader(bytes.Repeat([]byte{3}, 64)),
	})
	if err != nil {
		t.Fatal(err)
	}
	did := "did:web:arbitrary.example.com"
	origin := "https://arbitrary-pds.example.net"
	account, err := controller.EnsureAdmission(t.Context(), did, "", origin)
	if err != nil {
		t.Fatalf("arbitrary compatible PDS rejected: %v", err)
	}
	if account.PDSOrigin != origin || account.DID != did {
		t.Fatalf("admitted account = %#v", account)
	}
	if len(preparer.admissions) != 1 || preparer.admissions[0].Provider != (ProviderCertification{}) {
		t.Fatalf("prepared admission = %#v", preparer.admissions)
	}
	target, err := controller.ResolveAuthorityTarget(t.Context(), did, origin)
	if err != nil {
		t.Fatal(err)
	}
	if target.ProviderID != "official-spaces-transport@"+officialspaces.PinnedEpoch ||
		target.Origin != origin || target.RepoDID != did ||
		target.Epoch != officialspaces.PinnedEpoch ||
		target.AuthorityCertificateSHA256 != "" ||
		target.AuthorityCertificateGeneration != authorityv3.AuthorityGeneration {
		t.Fatalf("live-check authority target = %#v", target)
	}
	if _, err := controller.ResolveAuthorityTarget(t.Context(), did, "https://spoof.example.net"); err == nil {
		t.Fatal("changed PDS claim resolved the existing binding")
	}
}

// An admission that already pinned a certification keeps serving that exact
// pin; the live-check path must not strip or weaken it.
func TestAdmissionControllerPreservesCertifiedAdmissionPin(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	certified := testAdmission(Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}, "seedcert", strings.Repeat("a", 64))
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{certified})
	if err != nil {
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
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.ActivateAll(t.Context()); err != nil {
		t.Fatalf("certified admission failed to activate without a provider directory: %v", err)
	}
	account, err := controller.EnsureAdmission(t.Context(), testDID, testHandle, certified.Account.PDSOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if account != certified.Account {
		t.Fatalf("certified account = %#v", account)
	}
	if len(preparer.admissions) != 1 || preparer.admissions[0].Provider != certified.Provider {
		t.Fatalf("certified provider pin was replaced: %#v", preparer.admissions[0].Provider)
	}
	target, err := controller.ResolveAuthorityTarget(t.Context(), testDID, certified.Account.PDSOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if target.AuthorityCertificateSHA256 != certified.Provider.AuthorityCertificateSHA256 {
		t.Fatalf("certified target certificate = %q", target.AuthorityCertificateSHA256)
	}
}

func TestGroupAdmissionKeepsGroupAndPersonalTargetsSeparate(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, _, _ := newAdmissionControllerRuntimeTest(t, registry, admissionPreparerFunc(prepareAdmissionTestRuntime))
	const did, origin = "did:web:group.example.com", "https://groups.example.com"
	for range 2 {
		account, err := controller.EnsureGroupAdmission(t.Context(), did, "", origin)
		if err != nil || !account.GroupMail || account.SpaceKey != "primary" {
			t.Fatalf("group admission: %+v, %v", account, err)
		}
	}
	if _, err := controller.EnsureAdmission(t.Context(), did, "", origin); err == nil {
		t.Fatal("reused group as personal mailbox")
	}
}
