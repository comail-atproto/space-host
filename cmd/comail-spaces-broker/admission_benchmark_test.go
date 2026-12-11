package main

import (
	"context"
	"fmt"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// BenchmarkAdmissionRestart measures vault open, encrypted registry read and reconstruction
// of the actual Inbox OAuth and authority runtimes without contacting a PDS.
func BenchmarkAdmissionRestart(b *testing.B) {
	for _, count := range []int{1, 16, 64, 128, 512, 1024, 10000, 12000} {
		b.Run(fmt.Sprintf("accounts=%d", count), func(b *testing.B) {
			dir := b.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				b.Fatal(err)
			}
			vault, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = vault.Close() })
			seeds := make([]onboardingbroker.Admission, count)
			for i := range seeds {
				seeds[i] = onboardingbroker.Admission{Account: onboardingbroker.Account{DID: fmt.Sprintf("did:web:user-%04d.example.com", i), PDSOrigin: "https://pds.example.com", SpaceKey: "primary"}, ProvisioningMetadataPath: fmt.Sprintf("/oauth/client/user%04d/provision.json", i), SteadyMetadataPath: fmt.Sprintf("/oauth/client/user%04d/steady.json", i)}
			}
			if _, err := onboardingbroker.OpenAdmissionRegistry(context.Background(), vault, seeds); err != nil {
				b.Fatal(err)
			}
			plc := httptest.NewServer(http.NotFoundHandler())
			defer plc.Close()
			resolver, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
			if err != nil {
				b.Fatal(err)
			}
			configured := validTestConfig()
			configured.Accounts = nil
			configured.AuthorityEnabled = true
			options := durableAuthorityOptions{network: testIPResolver{}}
			var activeBroker *onboardingbroker.Handler
			var activeAuthority *authorityv3.Multiplexer
			restart := func() error {
				if err := vault.Close(); err != nil {
					return err
				}
				vault, err = authvault.Open(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
				if err != nil {
					return err
				}
				options.inbox = &inboxLoginRuntime{vault: vault, grants: make(map[string]inboxLoginGrant)}
				broker, authority, actual, err := configureDurableAuthorityWithOptions(context.Background(), configured, strings.Repeat("r", 32), strings.Repeat("a", 32), vault, resolver, options)
				activeBroker, activeAuthority = broker, authority
				if err == nil && actual != count {
					return fmt.Errorf("restored %d accounts, want %d", actual, count)
				}
				return err
			}
			if err := restart(); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := restart(); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			reportAdmissionResources(b)
			runtime.KeepAlive(activeBroker)
			runtime.KeepAlive(activeAuthority)
		})
	}
}

// BenchmarkAdmissionRegistryUpdate measures one durable handle update after the
// registry has reached the stated account count. The same encrypted vault is
// used by OAuth. This fixture contains no OAuth sessions or client keys.
func BenchmarkAdmissionRegistryUpdate(b *testing.B) {
	for _, count := range []int{1, 16, 64, 128, 512, 1024, 10000, 12000} {
		b.Run(fmt.Sprintf("accounts=%d", count), func(b *testing.B) {
			dir := b.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				b.Fatal(err)
			}
			vault, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
			if err != nil {
				b.Fatal(err)
			}
			defer vault.Close()
			seeds := make([]onboardingbroker.Admission, count)
			for i := range seeds {
				seeds[i] = onboardingbroker.Admission{Account: onboardingbroker.Account{DID: fmt.Sprintf("did:web:user-%04d.example.com", i), PDSOrigin: "https://pds.example.com", SpaceKey: "primary"}, ProvisioningMetadataPath: fmt.Sprintf("/oauth/client/user%04d/provision.json", i), SteadyMetadataPath: fmt.Sprintf("/oauth/client/user%04d/steady.json", i)}
			}
			registry, err := onboardingbroker.OpenAdmissionRegistry(context.Background(), vault, seeds)
			if err != nil {
				b.Fatal(err)
			}
			target := seeds[len(seeds)-1]
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				target.Account.Handle = fmt.Sprintf("name%d.example.com", i%2)
				if changed, err := registry.Admit(context.Background(), target); err != nil || !changed {
					b.Fatalf("changed=%t err=%v", changed, err)
				}
			}
		})
	}
}

func reportAdmissionResources(b *testing.B) {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		b.Fatal(err)
	}
	rss := usage.Maxrss
	if runtime.GOOS != "darwin" {
		rss *= 1024
	}
	b.ReportMetric(float64(rss), "peak-RSS-bytes")
	b.ReportMetric(float64(runtime.NumGoroutine()), "goroutines")
}
