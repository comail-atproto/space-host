package authvault

import (
	"bytes"
	"context"
	"fmt"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// BenchmarkRecordReadScaling measures an encrypted vault record read as its
// independent record count grows. Values are synthetic and 256 bytes each.
func BenchmarkRecordReadScaling(b *testing.B) {
	for _, count := range []int{128, 256, 512} {
		b.Run(fmt.Sprintf("records=%d", count), func(b *testing.B) {
			dir := b.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				b.Fatal(err)
			}
			store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
			if err != nil {
				b.Fatal(err)
			}
			defer store.Close()
			value := make([]byte, 256)
			for i := 0; i < count; i++ {
				if err := store.CreateRecord(context.Background(), fmt.Sprintf("synthetic-%04d", i), value, time.Time{}); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := store.GetRecord(context.Background(), "synthetic-0000"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkAccountVaultOpen includes token-sized synthetic OAuth sessions and
// the four application records used by a steady Inbox account.
func BenchmarkAccountVaultOpen(b *testing.B) {
	for _, count := range []int{1000, 10000, 12000} {
		b.Run(fmt.Sprintf("accounts=%d", count), func(b *testing.B) {
			dir := b.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				b.Fatal(err)
			}
			path, key := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
			store, err := Create(path, key)
			if err != nil {
				b.Fatal(err)
			}
			defer store.Close()
			err = store.transaction(context.Background(), func(v *vaultTransaction) error {
				for i := 0; i < count; i++ {
					did := syntax.DID(fmt.Sprintf("did:web:synthetic-%05d.example.test", i))
					if err := v.put("session", sessionKey(did, "steady"), oauth.ClientSessionData{AccountDID: did, SessionID: "steady", HostURL: "https://pds.example.test", AccessToken: strings.Repeat("synthetic-access-", 64), RefreshToken: strings.Repeat("synthetic-refresh-", 32)}); err != nil {
						return err
					}
					for _, kind := range []string{"client-key", "ready", "discarded-provisioning", "discarded-steady"} {
						if err := v.put("record", fmt.Sprintf("synthetic/%s/%05d", kind, i), newStoredRecord(bytes.Repeat([]byte("x"), 512), time.Time{})); err != nil {
							return err
						}
					}
				}
				return nil
			})
			if err != nil {
				b.Fatal(err)
			}
			if err = store.Close(); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				opened, err := Open(path, key)
				if err != nil {
					b.Fatal(err)
				}
				if err = opened.Close(); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			var usage syscall.Rusage
			if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
				b.Fatal(err)
			}
			rss := usage.Maxrss
			if runtime.GOOS != "darwin" {
				rss *= 1024
			}
			b.ReportMetric(float64(rss), "peak-RSS-bytes")
		})
	}
}
