package calendarprofile

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
)

func createTargetVault(t *testing.T) (*authvault.Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(dir, "calendar.enc"), filepath.Join(dir, "calendar.key")
	store, err := authvault.Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, path, key
}

func TestCalendarTargetsWithLargeBaseline(t *testing.T) {
	baseline := make([]CalendarAccount, 12000)
	for i := range baseline {
		baseline[i] = CalendarAccount{DID: fmt.Sprintf("did:web:account-%d.example", i), Origin: "https://pds.example"}
	}
	for _, existingCheckpoint := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing-checkpoint=%t", existingCheckpoint), func(t *testing.T) {
			store, path, key := createTargetVault(t)
			old := baseline[0]
			lastNamespace := "email.atmos.calendarPrototype"
			if existingCheckpoint {
				legacy := `{"version":1,"accounts":[{"did":"did:web:account-0.example","origin":"https://pds.example","namespace":"email.atmos.calendarPrototype"},{"did":"did:web:account-1.example","origin":"https://pds.example","namespace":"email.atmos.calendar"}]}`
				if err := store.SetRecord(t.Context(), "calendar-targets/v1", []byte(legacy), time.Time{}); err != nil {
					t.Fatal(err)
				}
				lastNamespace = "email.atmos.calendar"
			}
			if err := InitializeTargets(t.Context(), store, baseline, existingCheckpoint); err != nil {
				t.Fatalf("initialize with %d admitted accounts: %v", len(baseline), err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := authvault.Open(path, key)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if err := InitializeTargets(t.Context(), reopened, baseline, true); err != nil {
				t.Fatalf("restart with %d admitted accounts: %v", len(baseline), err)
			}
			if ns, err := ResolveTarget(t.Context(), reopened, old, true); err != nil || ns != "email.atmos.calendarPrototype" {
				t.Fatalf("existing calendar moved: %s, %v", ns, err)
			}
			if existingCheckpoint {
				if ns, err := ResolveTarget(t.Context(), reopened, baseline[1], false); err != nil || ns != "email.atmos.calendar" {
					t.Fatalf("existing permanent calendar moved: %s, %v", ns, err)
				}
			}
			if ns, err := ResolveTarget(t.Context(), reopened, baseline[len(baseline)-1], true); err != nil || ns != lastNamespace {
				t.Fatalf("last account target = %s, %v", ns, err)
			}
		})
	}
}

func TestCalendarTargetsPreserveBaselineAndNewSelectionAcrossRestarts(t *testing.T) {
	store, _, _ := createTargetVault(t)
	old := CalendarAccount{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Origin: "https://a.example"}
	fresh := CalendarAccount{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Origin: "https://b.example"}
	if err := InitializeTargets(t.Context(), store, []CalendarAccount{old}, true); err == nil {
		t.Fatal("activation without legacy baseline succeeded")
	}
	if err := InitializeTargets(t.Context(), store, []CalendarAccount{old}, false); err != nil {
		t.Fatal(err)
	}
	ns, err := ResolveTarget(t.Context(), store, old, true)
	if err != nil || ns != "email.atmos.calendarPrototype" {
		t.Fatalf("legacy = %s, %v", ns, err)
	}
	ns, err = ResolveTarget(t.Context(), store, fresh, true)
	if err != nil || ns != "email.atmos.calendar" {
		t.Fatalf("new = %s, %v", ns, err)
	}
	if err := InitializeTargets(t.Context(), store, []CalendarAccount{old, fresh}, false); err != nil {
		t.Fatal(err)
	}
	ns, err = ResolveTarget(t.Context(), store, fresh, false)
	if err != nil || ns != "email.atmos.calendar" {
		t.Fatalf("rollback moved target: %s, %v", ns, err)
	}
	fresh.Origin = "https://wrong.example"
	if _, err := ResolveTarget(t.Context(), store, fresh, true); err == nil {
		t.Fatal("provider changed")
	}
}
