package onboardingbroker

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestAdmissionRegistryRejectedSeedDoesNotChangeVault(t *testing.T) {
	store, vaultPath, _ := newAdmissionTestStore(t)
	old := testAdmission(Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://pds.example.com", SpaceKey: "primary"}, "prior", strings.Repeat("d", 64))
	if _, err := OpenAdmissionRegistry(t.Context(), store, []Admission{old}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	changed := old
	changed.Provider.AuthorityCertificateSHA256 = strings.Repeat("e", 64)
	if _, err := OpenAdmissionRegistry(t.Context(), store, []Admission{changed}); err == nil || !strings.Contains(err.Error(), "authority is immutable") {
		t.Fatalf("expected immutable authority rejection: %v", err)
	}
	after, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed single-seed initialization changed the encrypted vault")
	}
}

func TestAdmissionRegistryRejectedSeedBatchDoesNotChangeVault(t *testing.T) {
	store, vaultPath, _ := newAdmissionTestStore(t)
	old := testAdmission(Account{DID: testDID, Handle: testHandle, PDSOrigin: "https://pds.example.com", SpaceKey: "primary"}, "prior", strings.Repeat("d", 64))
	if _, err := OpenAdmissionRegistry(t.Context(), store, []Admission{old}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	added := testAdmission(Account{DID: "did:web:other.example.com", PDSOrigin: "https://other-pds.example.com", SpaceKey: "primary"}, "new", strings.Repeat("a", 64))
	changed := old
	changed.Provider.AuthorityCertificateSHA256 = strings.Repeat("e", 64)
	if _, err := OpenAdmissionRegistry(t.Context(), store, []Admission{added, changed}); err == nil || !strings.Contains(err.Error(), "authority is immutable") {
		t.Fatalf("expected immutable authority rejection: %v", err)
	}
	after, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rejected seed batch changed the encrypted vault")
	}
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := registry.Snapshot(t.Context())
	if err != nil || len(entries) != 1 {
		t.Fatalf("rejected seed batch count=%d err=%v", len(entries), err)
	}
}
