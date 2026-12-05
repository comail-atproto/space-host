package authvault

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const lockTestDID = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"

func lockTestStores(t *testing.T) (*Store, *Store) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	release, err := first.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if err := second.UseAccountLocks(); err != nil {
		t.Fatal(err)
	}
	return first, second
}

func TestAccountLocksNeedTheBrokerPreparedDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	if store.LockAwareBrokerRunning() {
		t.Fatal("no broker has started, but one was reported")
	}
	// A vault without account locks (calendar, contacts, lab tools) keeps
	// today's behavior and creates nothing.
	release, err := store.LockAccount(t.Context(), lockTestDID)
	if err != nil {
		t.Fatalf("vault without account locks: err = %v", err)
	}
	release()
	if err := store.UseAccountLocks(); err == nil {
		t.Fatal("the command joined locks the broker never prepared")
	}
	if _, err := os.Stat(filepath.Join(dir, accountLockDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an unprepared vault created the lock directory")
	}
	release, err = store.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	if !store.LockAwareBrokerRunning() {
		t.Fatal("a running lock-aware broker was not seen")
	}
	release()
	if store.LockAwareBrokerRunning() {
		t.Fatal("a stopped broker was still reported")
	}
	// A broker that exits without releasing leaves no stale marker.
	if out, err := lockHelperWith(t, store.vaultPath, "broker"); err == nil || !strings.Contains(string(out), "broker") {
		t.Fatalf("helper broker did not start: %v %s", err, out)
	}
	if store.LockAwareBrokerRunning() {
		t.Fatal("a killed broker was still reported")
	}
}

func TestPrepareAccountLocksRefusesAnUnsafeDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, accountLockDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PrepareAccountLocks(); err == nil {
		t.Fatal("a group-readable lock directory was accepted")
	}
}

func TestAccountLockSharesInProcessAndExcludesOtherProcesses(t *testing.T) {
	first, second := lockTestStores(t)
	release, err := first.LockAccount(t.Context(), lockTestDID)
	if err != nil {
		t.Fatal(err)
	}
	// The same process may hold the account more than once: re-entry and other
	// in-process users keep today's behavior.
	again, err := second.LockAccount(t.Context(), lockTestDID)
	if err != nil {
		t.Fatalf("same-process re-entry: %v", err)
	}
	again()
	other, err := first.LockAccount(t.Context(), "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("other account was blocked: %v", err)
	}
	other()

	// Another process cannot take a held account lock until it is released.
	if out, err := lockHelper(t, first.vaultPath, "try"); err == nil || !strings.Contains(string(out), "busy") {
		t.Fatalf("other process took a held lock: %v %s", err, out)
	}
	release()
	if out, err := lockHelper(t, first.vaultPath, "try"); err != nil {
		t.Fatalf("other process could not take a released lock: %v %s", err, out)
	}
}

func TestAccountLockWaitObeysContext(t *testing.T) {
	first, _ := lockTestStores(t)
	helper := lockHelperStart(t, first.vaultPath)
	defer helper.Process.Kill() //nolint:errcheck
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := first.LockAccount(ctx, lockTestDID)
	if !errors.Is(err, ErrAccountBusy) || !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 2*time.Second {
		t.Fatalf("err = %v after %s, want a bounded busy error", err, time.Since(started))
	}
	// A killed holder releases its lock: the kernel drops flock with the process.
	if err := helper.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = helper.Wait()
	release, err := first.LockAccount(t.Context(), lockTestDID)
	if err != nil {
		t.Fatalf("lock still held after its process died: %v", err)
	}
	release()
}

func TestAccountLockFileIsPrivateAndNamesNoAccount(t *testing.T) {
	first, _ := lockTestStores(t)
	release, err := first.LockAccount(t.Context(), lockTestDID)
	if err != nil {
		t.Fatal(err)
	}
	release()
	dir := filepath.Join(filepath.Dir(first.vaultPath), accountLockDir)
	entries, err := os.ReadDir(dir)
	entries = slices.DeleteFunc(entries, func(entry os.DirEntry) bool { return entry.Name() == brokerLockName })
	if err != nil || len(entries) != 1 {
		t.Fatalf("lock files = %v, %v", entries, err)
	}
	if strings.Contains(entries[0].Name(), "rfwhywgeym") {
		t.Fatal("lock file name contains the DID")
	}
	for _, path := range []string{dir, filepath.Join(dir, entries[0].Name())} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s mode = %v, %v", path, info.Mode(), err)
		}
	}
}

func TestAccountLockFailureAffectsOnlyThatAccount(t *testing.T) {
	first, _ := lockTestStores(t)
	dir := filepath.Join(filepath.Dir(first.vaultPath), accountLockDir)
	// A lock path that cannot be opened as a file fails closed for its account.
	if err := os.Mkdir(filepath.Join(dir, accountLockName(lockTestDID)), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := first.LockAccount(t.Context(), lockTestDID); !errors.Is(err, ErrAccountBusy) {
		t.Fatalf("broken lock file err = %v", err)
	}
	release, err := first.LockAccount(t.Context(), "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("other account failed: %v", err)
	}
	release()
}

func lockHelperWith(t *testing.T, vaultPath, mode string) ([]byte, error) {
	return lockHelper(t, vaultPath, mode)
}

func lockHelper(t *testing.T, vaultPath, mode string) ([]byte, error) {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestAccountLockHelperProcess$")
	command.Env = append(os.Environ(), "AUTHVAULT_LOCK_HELPER="+mode, "AUTHVAULT_LOCK_VAULT="+vaultPath)
	return command.CombinedOutput()
}

func lockHelperStart(t *testing.T, vaultPath string) *exec.Cmd {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestAccountLockHelperProcess$")
	command.Env = append(os.Environ(), "AUTHVAULT_LOCK_HELPER=hold", "AUTHVAULT_LOCK_VAULT="+vaultPath)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make([]byte, 4096)
	n, _ := stdout.Read(ready)
	if !strings.Contains(string(ready[:n]), "held") {
		t.Fatalf("helper did not take the lock: %q", ready[:n])
	}
	return command
}

// TestAccountLockHelperProcess runs only as a child of the tests above.
func TestAccountLockHelperProcess(t *testing.T) {
	mode := os.Getenv("AUTHVAULT_LOCK_HELPER")
	if mode == "" {
		return
	}
	vaultPath := os.Getenv("AUTHVAULT_LOCK_VAULT")
	store, err := Open(vaultPath, filepath.Join(filepath.Dir(vaultPath), "key"))
	if err != nil {
		os.Stdout.WriteString("open failed\n")
		os.Exit(3)
	}
	if mode == "broker" {
		// Take the broker lock, then exit without releasing it.
		if _, err := store.PrepareAccountLocks(); err != nil {
			os.Exit(3)
		}
		os.Stdout.WriteString("broker\n")
		os.Exit(4)
	}
	if store.UseAccountLocks() != nil {
		os.Exit(3)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	release, err := store.LockAccount(ctx, lockTestDID)
	if err != nil {
		os.Stdout.WriteString("busy\n")
		os.Exit(1)
	}
	if mode == "hold" {
		os.Stdout.WriteString("held\n")
		time.Sleep(time.Minute)
	}
	release()
	os.Exit(0)
}

// BenchmarkAccountLock measures one uncontended lock and release, the extra
// work AcquireDoer now does. BenchmarkAccountLockBaselineRead is one vault
// record read; AcquireDoer already does at least one when it resumes.
func BenchmarkAccountLock(b *testing.B) {
	dir := b.TempDir()
	_ = os.Chmod(dir, 0o700)
	store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		b.Fatal(err)
	}
	if _, err := store.PrepareAccountLocks(); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		release, err := store.LockAccount(context.Background(), lockTestDID)
		if err != nil {
			b.Fatal(err)
		}
		release()
	}
}

func BenchmarkAccountLockBaselineRead(b *testing.B) {
	dir := b.TempDir()
	_ = os.Chmod(dir, 0o700)
	store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		b.Fatal(err)
	}
	if err := store.CreateRecord(context.Background(), "bench", []byte("value"), time.Time{}); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := store.GetRecord(context.Background(), "bench"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestBrokerMarkerNamesItsExactVault(t *testing.T) {
	first, _ := lockTestStores(t)
	dir := filepath.Dir(first.vaultPath)
	data, err := os.ReadFile(first.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	// A copied vault beside the live one: same lock directory, other file.
	if err := os.WriteFile(filepath.Join(dir, "vault-copy"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	copied, err := Open(filepath.Join(dir, "vault-copy"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	if copied.LockAwareBrokerRunning() {
		t.Fatal("a copied vault was treated as the live broker's vault")
	}
	same, err := Open(first.vaultPath, filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	if !same.LockAwareBrokerRunning() {
		t.Fatal("the live broker's own vault was not recognized")
	}
}

func TestPrepareAccountLocksFailsWhenTheMarkerCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("synthetic disk full")
	previous := writeBrokerMarker
	writeBrokerMarker = func(*os.File, string) error { return failed }
	t.Cleanup(func() { writeBrokerMarker = previous })
	if _, err := store.PrepareAccountLocks(); !errors.Is(err, failed) {
		t.Fatalf("failed marker write: err = %v", err)
	}
	if store.AccountLocksEnabled() || LockAwareBrokerRunning(store.vaultPath) {
		t.Fatal("a broker with a broken marker was treated as lock-aware")
	}
}

func TestBrokerCheckNeedsOnlyTheVaultPathAndCreatesNothing(t *testing.T) {
	first, _ := lockTestStores(t)
	dir := filepath.Dir(first.vaultPath)
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if LockAwareBrokerRunning(filepath.Join(dir, "vault-copy")) {
		t.Fatal("a vault path the broker does not serve was accepted")
	}
	if !LockAwareBrokerRunning(first.vaultPath) {
		t.Fatal("the served vault path was not accepted")
	}
	after, err := os.ReadDir(dir)
	if err != nil || len(after) != len(before) {
		t.Fatalf("the check created files: before=%d after=%d", len(before), len(after))
	}
}
