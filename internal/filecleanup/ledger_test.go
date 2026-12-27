package filecleanup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

func TestLedgerKeepsRestartsAndForgetsClocks(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "cleanup.db")
	ledger, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ledger.Close() }()
	target := fileauthority.Target{Origin: "https://pds.example.test", ActorDID: "did:plc:synthetic", SpaceURI: "at://did:plc:synthetic/space/files/private"}
	other := target
	other.SpaceURI += "-other"
	start := time.Unix(1_800_000_000, 0)
	day := 24 * time.Hour
	observe := func(target fileauthority.Target, unused map[string][]string, now time.Time) map[string]time.Time {
		t.Helper()
		since, err := ledger.Observe(ctx, target, unused, now)
		if err != nil {
			t.Fatal(err)
		}
		return since
	}
	old := map[string][]string{"manifest-a": {"revision-1"}}
	observe(target, old, start)
	observe(other, old, start.Add(day))

	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	if ledger, err = Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	if got := observe(target, old, start.Add(40*day)); !got["manifest-a"].Equal(start) {
		t.Fatalf("restart lost the clock: %v", got)
	}
	if got := observe(other, old, start.Add(40*day)); !got["manifest-a"].Equal(start.Add(day)) {
		t.Fatalf("Spaces share a clock: %v", got)
	}
	// Another version used the bytes between two reads.
	if got := observe(target, map[string][]string{"manifest-a": {"revision-1", "revision-2"}}, start.Add(41*day)); !got["manifest-a"].Equal(start.Add(41 * day)) {
		t.Fatalf("changed users kept the clock: %v", got)
	}
	// A current version needs the bytes again, then stops.
	observe(other, nil, start.Add(42*day))
	if got := observe(other, old, start.Add(43*day)); !got["manifest-a"].Equal(start.Add(43 * day)) {
		t.Fatalf("bytes in use kept the clock: %v", got)
	}
	if got := observe(other, old, start.Add(43*day+forgetAfter+day)); !got["manifest-a"].Equal(start.Add(43*day + forgetAfter + day)) {
		t.Fatalf("an unopened Space was not forgotten: %v", got)
	}
	// The clock moved back.
	if got := observe(other, old, start); !got["manifest-a"].Equal(start) {
		t.Fatalf("future time was kept: %v", got)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"did:plc", "manifest-a", "revision-1", "pds.example"} {
		if bytes.Contains(raw, []byte(private)) {
			t.Fatalf("ledger holds %q in plain text", private)
		}
	}
}

func TestLedgerRefusesAReadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cleanup.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if ledger, err := Open(context.Background(), path); err == nil {
		_ = ledger.Close()
		t.Fatal("opened a ledger that others can read")
	}
	if _, err := Open(context.Background(), "relative.db"); err == nil {
		t.Fatal("opened a relative path")
	}
}
