package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// hostAddresses resolves the named hosts, and every other host to a public address.
type hostAddresses map[string]string

func (r hostAddresses) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if address, ok := r[host]; ok {
		return []net.IPAddr{{IP: net.ParseIP(address)}}, nil
	}
	return testIPResolver{}.LookupIPAddr(ctx, host)
}

// An account that cannot be prepared stays out until it can be. Every other
// member is served.
func TestBrokerStartsWithoutAnAccountThatCannotBePrepared(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	plc := httptest.NewServer(http.NotFoundHandler())
	defer plc.Close()
	keys, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	first, second := configured.Accounts[0], configured.Accounts[0]
	first.DID, first.PDSOrigin, first.SpaceHostOrigin = "did:web:one.example.com", "https://pds.example.com", "https://pds.example.com"
	second.DID, second.PDSOrigin, second.SpaceHostOrigin = "did:web:two.example.com", "https://home.example.com", "https://home.example.com"
	for _, account := range []*accountConfig{&first, &second} {
		account.Handle, account.AuthorityCertificateSHA256, account.AuthorityEvidenceFile = "", "", ""
	}
	second.ProvisioningMetadataPath = strings.Replace(second.ProvisioningMetadataPath, ".json", "-two.json", 1)
	second.SteadyMetadataPath = strings.Replace(second.SteadyMetadataPath, ".json", "-two.json", 1)
	configured.Accounts = []accountConfig{first, second}

	addresses := hostAddresses{"home.example.com": "192.0.2.10", "pds.example.com": "192.0.2.10"}
	start := func() (func(string) bool, func(), func() int, error) {
		broker, _, _, err := configureDurableAuthorityWithOptions(t.Context(), configured, strings.Repeat("r", 32), strings.Repeat("a", 32),
			vault, keys, durableAuthorityOptions{network: addresses})
		if err != nil {
			return nil, nil, nil, err
		}
		reachable := func(did string) bool { _, ok := broker.AccountDirectory().Resolve(did, ""); return ok }
		return reachable, func() { broker.RetryDeferredAccounts(t.Context()) }, broker.DeferredAccounts, nil
	}
	if _, _, _, err := start(); err == nil {
		t.Error("the broker started although no account could be prepared")
	}
	delete(addresses, "pds.example.com")
	reachable, retry, deferred, err := start()
	if err != nil {
		t.Fatalf("one account stops the broker for all: %v", err)
	}
	retry()
	if !reachable(first.DID) || reachable(second.DID) || deferred() != 1 {
		t.Fatalf("first=%t second=%t left out=%d", reachable(first.DID), reachable(second.DID), deferred())
	}
	delete(addresses, "home.example.com")
	retry()
	if !reachable(second.DID) || deferred() != 0 {
		t.Fatalf("the account did not come back: left out=%d", deferred())
	}
}
