package onboardingbroker

import (
	"bytes"
	"context"
	"github.com/comail-atproto/space-host/internal/authvault"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCertificateTransitionRefusesUnknownStateWithoutWriting(t *testing.T) {
	for _, state := range []string{"missing", "unexpected-certificate", "different-origin", "different-epoch", "different-generation", "seed-reassignment"} {
		t.Run(state, func(t *testing.T) {
			store, path, _ := newAdmissionTestStore(t)
			first := testAdmission(Account{DID: testDID, PDSOrigin: "https://pds.example.com", SpaceKey: "primary"}, "profile1", strings.Repeat("a", 64))
			stored := first
			if state == "unexpected-certificate" {
				stored.Provider.AuthorityCertificateSHA256 = strings.Repeat("c", 64)
			}
			var initial []Admission
			if state != "missing" {
				initial = []Admission{stored}
			}
			registry, err := OpenAdmissionRegistry(t.Context(), store, initial)
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			from, to := first.Provider, first.Provider
			to.AuthorityCertificateSHA256 = strings.Repeat("b", 64)
			seeds := []Admission{first}
			seeds[0].Provider = to
			switch state {
			case "different-origin":
				to.Origin = "https://other.example.com"
			case "different-epoch":
				to.Epoch = "unsupported"
			case "different-generation":
				to.AuthorityGeneration = "other"
			case "seed-reassignment":
				seeds[0].Account.SpaceKey = "different"
			}
			if _, err := registry.MigrateProviderCertificate(t.Context(), from, to, seeds); err == nil {
				t.Fatal("transition accepted mismatched state")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("refused transition changed the encrypted vault")
			}
		})
	}
}

type certificateTransitionRaceStore struct {
	base   admissionRecordStore
	before func()
	once   sync.Once
}

func (s *certificateTransitionRaceStore) GetRecord(ctx context.Context, name string) ([]byte, error) {
	return s.base.GetRecord(ctx, name)
}
func (s *certificateTransitionRaceStore) ListRecords(ctx context.Context, prefix string) (map[string][]byte, error) {
	return s.base.ListRecords(ctx, prefix)
}
func (s *certificateTransitionRaceStore) UpdateRecords(ctx context.Context, change func(*authvault.RecordTransaction) error) error {
	s.once.Do(s.before)
	return s.base.UpdateRecords(ctx, change)
}

func TestCertificateTransitionRetriesConcurrentAdmissionWithoutLosingState(t *testing.T) {
	store, _, _ := newAdmissionTestStore(t)
	first := testAdmission(Account{DID: testDID, PDSOrigin: "https://pds.example.com", SpaceKey: "primary"}, "profile1", strings.Repeat("a", 64))
	other, err := OpenAdmissionRegistry(t.Context(), store, []Admission{first})
	if err != nil {
		t.Fatal(err)
	}
	added := testAdmission(Account{DID: "did:web:concurrent.example.com", PDSOrigin: first.Account.PDSOrigin, SpaceKey: "primary"}, "profile2", first.Provider.AuthorityCertificateSHA256)
	racing := &certificateTransitionRaceStore{base: store, before: func() {
		if _, err := other.Admit(t.Context(), added); err != nil {
			t.Fatal(err)
		}
		if err := store.SetRecord(t.Context(), "synthetic:concurrent-grant", []byte("preserve"), time.Time{}); err != nil {
			t.Fatal(err)
		}
	}}
	registry, err := OpenAdmissionRegistry(t.Context(), racing, nil)
	if err != nil {
		t.Fatal(err)
	}
	to := first.Provider
	to.AuthorityCertificateSHA256 = strings.Repeat("b", 64)
	seed := first
	seed.Provider = to
	changed, err := registry.MigrateProviderCertificate(t.Context(), first.Provider, to, []Admission{seed})
	if err != nil || changed != 2 {
		t.Fatalf("changed=%d error=%v", changed, err)
	}
	got, err := registry.Snapshot(t.Context())
	if err != nil || len(got) != 2 {
		t.Fatalf("snapshot count=%d error=%v", len(got), err)
	}
	for _, a := range got {
		if a.Provider != to {
			t.Fatal("concurrent admission did not move with its provider")
		}
	}
	grant, err := store.GetRecord(t.Context(), "synthetic:concurrent-grant")
	if err != nil || string(grant) != "preserve" {
		t.Fatal("transition lost a concurrent grant record")
	}
	changed, err = registry.MigrateProviderCertificate(t.Context(), first.Provider, to, []Admission{seed})
	if err != nil || changed != 0 {
		t.Fatalf("replay changed=%d error=%v", changed, err)
	}
}
