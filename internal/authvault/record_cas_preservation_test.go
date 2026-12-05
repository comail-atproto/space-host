package authvault

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
)

func TestRecordCASPreservesStateOutsideMatchedRecord(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		name := "replacement"
		if mismatch {
			name = "stale-comparison"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "vault")
			store, err := Create(path, filepath.Join(dir, "key"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			now := time.Now().UTC()
			store.now = func() time.Time { return now }
			if err := store.SaveAuthRequestInfo(t.Context(), oauth.AuthRequestData{State: "synthetic-pending", PKCEVerifier: "synthetic-verifier"}); err != nil {
				t.Fatal(err)
			}
			if err := store.SetRecord(t.Context(), "other:expired", []byte("preserve"), now.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if err := store.SetRecord(t.Context(), "registry", []byte("before"), time.Time{}); err != nil {
				t.Fatal(err)
			}
			var before diskState
			if err := store.read(t.Context(), func(s diskState) error { before = s; return nil }); err != nil {
				t.Fatal(err)
			}
			encodedBefore, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(authRequestTTL + time.Second)
			expected := []byte("before")
			if mismatch {
				expected = []byte("stale")
			}
			swapped, err := store.CompareAndSwapRecord(context.Background(), "registry", expected, []byte("after"), time.Time{})
			if err != nil || swapped == mismatch {
				t.Fatalf("CAS swapped=%v error=%v", swapped, err)
			}
			if mismatch {
				encodedAfter, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(encodedBefore, encodedAfter) {
					t.Fatal("stale comparison rewrote the encrypted vault")
				}
			} else {
				before.Records["registry"] = newStoredRecord([]byte("after"), time.Time{})
			}
			var after diskState
			if err := store.read(t.Context(), func(s diskState) error { after = s; return nil }); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Fatal("CAS changed state outside the matched record")
			}
		})
	}
}
