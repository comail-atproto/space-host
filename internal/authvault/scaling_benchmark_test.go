package authvault

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
