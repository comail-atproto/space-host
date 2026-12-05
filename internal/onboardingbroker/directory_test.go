package onboardingbroker

import (
	"fmt"
	"sync"
	"testing"
)

func TestAccountDirectoryAddsAndResolvesExactAccountsIdempotently(t *testing.T) {
	first := Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}
	directory, err := NewAccountDirectory([]Account{first})
	if err != nil {
		t.Fatal(err)
	}
	second := Account{
		DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Handle: "second.spaces-alpha.bsky.network",
		PDSOrigin: first.PDSOrigin, SpaceKey: "primary",
	}
	if added, err := directory.Add(second); err != nil || !added {
		t.Fatalf("add second: added=%t err=%v", added, err)
	}
	if added, err := directory.Add(second); err != nil || added {
		t.Fatalf("repeat second: added=%t err=%v", added, err)
	}
	if got, ok := directory.Resolve(second.DID, second.Handle); !ok || got != second {
		t.Fatalf("exact resolve = %#v, %t", got, ok)
	}
	if got, ok := directory.Resolve(second.DID, ""); !ok || got != second {
		t.Fatalf("DID-only resolve = %#v, %t", got, ok)
	}
	if _, ok := directory.Resolve(second.DID, first.Handle); ok {
		t.Fatal("cross-account handle resolved")
	}
	if got, ok := directory.ResolveFingerprint(accountFingerprint(second)); !ok || got != second {
		t.Fatalf("fingerprint resolve = %#v, %t", got, ok)
	}
	if got := directory.Snapshot(); len(got) != 2 || got[0] != second || got[1] != first {
		t.Fatalf("deterministic snapshot = %#v", got)
	}
}

func TestAccountDirectoryAllowsHandleRefreshButRejectsTargetMutationAndBoundOverflow(t *testing.T) {
	first := Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}
	directory, err := NewAccountDirectory([]Account{first})
	if err != nil {
		t.Fatal(err)
	}
	changed := first
	changed.Handle = "renamed.spaces-alpha.bsky.network"
	if added, err := directory.Add(changed); err != nil || !added {
		t.Fatalf("handle refresh: added=%t err=%v", added, err)
	}
	if got, ok := directory.Resolve(first.DID, changed.Handle); !ok || got != changed {
		t.Fatalf("refreshed handle resolve = %#v, %t", got, ok)
	}
	changed.PDSOrigin = "https://other-pds.example.com"
	if _, err := directory.Add(changed); err == nil {
		t.Fatal("in-place provider mutation was accepted")
	}

	accounts := make([]Account, 0, MaxExplicitAccounts)
	for index := 0; index < MaxExplicitAccounts; index++ {
		accounts = append(accounts, Account{
			DID:       fmt.Sprintf("did:web:user-%03d.example.com", index),
			Handle:    fmt.Sprintf("user-%03d.example.com", index),
			PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
		})
	}
	full, err := NewAccountDirectory(accounts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := full.Add(first); err == nil {
		t.Fatal("account bound overflow was accepted")
	}
}

func TestAccountDirectoryConcurrentIdempotentAddAndResolve(t *testing.T) {
	account := Account{
		DID: testDID, Handle: testHandle,
		PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceKey: "primary",
	}
	directory, err := NewAccountDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, _ = directory.Add(account)
			_, _ = directory.Resolve(account.DID, account.Handle)
		}()
	}
	wait.Wait()
	if snapshot := directory.Snapshot(); len(snapshot) != 1 || snapshot[0] != account {
		t.Fatalf("concurrent snapshot = %#v", snapshot)
	}
}

func TestAccountDirectorySupportsHandlelessDIDWebAccounts(t *testing.T) {
	account := Account{
		DID:       "did:web:mail.example.com",
		PDSOrigin: "https://pds.example.com", SpaceKey: "primary",
	}
	directory, err := NewAccountDirectory([]Account{account})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := directory.Resolve(account.DID, ""); !ok || got != account {
		t.Fatalf("handleless DID resolve = %#v, %t", got, ok)
	}
	if _, ok := directory.Resolve(account.DID, "mail.example.com"); ok {
		t.Fatal("unconfigured handle resolved for handleless DID")
	}
}
