package onboardingbroker

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
)

func scaleAdmission(i int) Admission {
	return Admission{Account: Account{DID: fmt.Sprintf("did:web:synthetic-%05d.example.test", i), PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}, ProvisioningMetadataPath: fmt.Sprintf("/oauth/client/opaque%05d/provision.json", i), SteadyMetadataPath: fmt.Sprintf("/oauth/client/opaque%05d/steady.json", i)}
}

func TestAdmissionRowsMigrateAndEnforceConfiguredLimit(t *testing.T) {
	t.Parallel()
	store, _, _ := newAdmissionTestStore(t)
	legacy := make([]Admission, 1000)
	for i := range legacy {
		legacy[i] = scaleAdmission(i)
	}
	encoded, err := encodeAdmissions(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetRecord(t.Context(), admissionRegistryRecord, encoded, time.Time{}); err != nil {
		t.Fatal(err)
	}
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil, 12000)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1000; i < 12000; i++ {
		if _, err = registry.Admit(t.Context(), scaleAdmission(i)); err != nil {
			t.Fatalf("account %d: %v", i, err)
		}
	}
	if _, err = registry.Admit(t.Context(), scaleAdmission(12000)); !errors.Is(err, ErrAdmissionFull) {
		t.Fatalf("limit: %v", err)
	}
	refreshed := scaleAdmission(9999)
	refreshed.Account.Handle = "new.example.test"
	if _, err = registry.Admit(t.Context(), refreshed); err != nil {
		t.Fatal(err)
	}
	rows, err := store.ListRecords(t.Context(), admissionPrefix)
	if err != nil || len(rows) != 12000 {
		t.Fatalf("rows=%d: %v", len(rows), err)
	}
	restarted, err := OpenAdmissionRegistry(t.Context(), store, nil, 12000)
	if err != nil {
		t.Fatal(err)
	}
	if got, found, err := restarted.Lookup(t.Context(), refreshed.Account.DID); err != nil || !found || got != refreshed {
		t.Fatalf("restart lookup: %v", err)
	}
	if _, err = OpenAdmissionRegistry(t.Context(), store, nil, 10000); !errors.Is(err, ErrAdmissionFull) {
		t.Fatalf("lower limit silently hid accounts: %v", err)
	}
}

func TestExistingAdmissionReadDuringWrite(t *testing.T) {
	store, path, key := newAdmissionTestStore(t)
	registry, err := OpenAdmissionRegistry(t.Context(), store, []Admission{scaleAdmission(0)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := authvault.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	held, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- other.UpdateRecords(t.Context(), func(tx *authvault.RecordTransaction) error {
			if err := tx.Set("synthetic/pending", []byte("pending")); err != nil {
				return err
			}
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	read := make(chan error, 1)
	go func() {
		_, found, err := registry.Lookup(t.Context(), scaleAdmission(0).Account.DID)
		if err == nil && !found {
			err = errors.New("existing account disappeared")
		}
		read <- err
	}()
	select {
	case err := <-read:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("existing account read blocked behind admission write")
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

type delayedAdmissionStore struct {
	admissionRecordStore
	delay              atomic.Bool
	committed, release chan struct{}
}

func (s *delayedAdmissionStore) UpdateRecords(ctx context.Context, change func(*authvault.RecordTransaction) error) error {
	err := s.admissionRecordStore.UpdateRecords(ctx, change)
	if s.delay.Swap(false) {
		close(s.committed)
		<-s.release
	}
	return err
}
func TestAdmissionMetricDoesNotGoBackwardsAfterConcurrentCommits(t *testing.T) {
	base, _, _ := newAdmissionTestStore(t)
	store := &delayedAdmissionStore{admissionRecordStore: base, committed: make(chan struct{}), release: make(chan struct{})}
	registry, err := OpenAdmissionRegistry(t.Context(), store, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.delay.Store(true)
	done := make(chan error, 1)
	go func() { _, err := registry.Admit(t.Context(), scaleAdmission(0)); done <- err }()
	<-store.committed
	if _, err = registry.Admit(t.Context(), scaleAdmission(1)); err != nil {
		close(store.release)
		t.Fatal(err)
	}
	close(store.release)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if count := registry.count.Load(); count != 2 {
		t.Fatalf("metric went backwards: count=%d", count)
	}
}
