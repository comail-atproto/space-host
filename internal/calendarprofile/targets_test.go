package calendarprofile

import (
	"context"
	"github.com/comail-atproto/space-host/internal/authvault"
	"testing"
	"time"
)

type targetMemory struct{ records map[string][]byte }

func (m *targetMemory) GetRecord(_ context.Context, k string) ([]byte, error) {
	b, ok := m.records[k]
	if !ok {
		return nil, authvault.ErrNotFound
	}
	return append([]byte{}, b...), nil
}
func (m *targetMemory) CompareAndSwapRecord(_ context.Context, k string, old, next []byte, _ time.Time) (bool, error) {
	if string(m.records[k]) != string(old) {
		return false, nil
	}
	m.records[k] = append([]byte{}, next...)
	return true, nil
}
func TestCalendarTargetsPreserveBaselineAndNewSelectionAcrossRestarts(t *testing.T) {
	store := &targetMemory{records: map[string][]byte{}}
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
