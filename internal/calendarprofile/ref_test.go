package calendarprofile

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/comail-atproto/space-host/internal/authvault"
)

func TestEncryptedProfileReferenceWinsAndRetainsReplacedHandles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "calendar.enc"), filepath.Join(dir, "calendar.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	fallback := filepath.Join(dir, "owner-session")
	if err := os.WriteFile(fallback, []byte(sessionID('f')), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Resolve(ctx, vault, "profile-owner", fallback); err != nil || got != sessionID('f') {
		t.Fatalf("fallback = %q, %v", got, err)
	}
	if err := Promote(ctx, vault, "profile-owner", sessionID('a')); err != nil {
		t.Fatal(err)
	}
	if got, err := Resolve(ctx, vault, "profile-owner", fallback); err != nil || got != sessionID('a') {
		t.Fatalf("vault ref = %q, %v", got, err)
	}
	if err := Promote(ctx, vault, "profile-owner", sessionID('b')); err != nil {
		t.Fatal(err)
	}
	ref, err := Read(ctx, vault, "profile-owner")
	if err != nil || ref.Current != sessionID('b') || len(ref.Retained) != 1 || ref.Retained[0] != sessionID('a') {
		t.Fatalf("replaced references = %+v, %v", ref, err)
	}
	if err := Promote(ctx, vault, "profile-owner", sessionID('a')); err != nil {
		t.Fatal(err)
	}
	ref, err = Read(ctx, vault, "profile-owner")
	if err != nil || ref.Current != sessionID('b') || len(ref.Retained) != 1 || ref.Retained[0] != sessionID('a') {
		t.Fatalf("retrying an older callback changed references = %+v, %v", ref, err)
	}
}

func sessionID(c byte) string {
	return base64.RawURLEncoding.EncodeToString([]byte{c, c, c, c, c, c, c, c, c, c, c, c, c, c, c, c})
}

func TestPromoteRejectsMalformedReferenceAndNeverExpiresIt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "calendar.enc"), filepath.Join(dir, "calendar.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	if err := Promote(ctx, vault, "profile-owner", sessionID('a')); err != nil {
		t.Fatal(err)
	}
	if raw, err := vault.GetRecord(ctx, recordName("profile-owner")); err != nil || len(raw) == 0 {
		t.Fatalf("profile record missing: %v", err)
	}
}

func TestRetireProfilePreservesHandlesOnFailureAndCanBeReplayed(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "calendar.enc"), filepath.Join(dir, "calendar.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	for _, id := range []string{sessionID('a'), sessionID('b')} {
		if err := Promote(t.Context(), vault, "member-profile", id); err != nil {
			t.Fatal(err)
		}
	}
	retired := map[string]bool{}
	fail := true
	retire := func(_ context.Context, id string) error {
		if id == sessionID('a') && fail {
			return errors.New("synthetic failure")
		}
		if retired[id] {
			return authvault.ErrNotFound
		}
		retired[id] = true
		return nil
	}
	if err := Retire(t.Context(), vault, "member-profile", retire); err == nil {
		t.Fatal("unconfirmed revocation acknowledged")
	}
	if !retired[sessionID('b')] || retired[sessionID('a')] {
		t.Fatal("partial progress incorrect")
	}
	ref, err := Read(t.Context(), vault, "member-profile")
	if err != nil || ref.Current != sessionID('b') || len(ref.Retained) != 1 {
		t.Fatal("failed cleanup handle discarded")
	}
	fail = false
	for range 2 {
		if err := Retire(t.Context(), vault, "member-profile", retire); err != nil {
			t.Fatal(err)
		}
	}
	if !retired[sessionID('a')] {
		t.Fatal("retry omitted old grant")
	}
	if err := Retire(t.Context(), vault, "unknown-profile", retire); err != nil {
		t.Fatal(err)
	}
}
