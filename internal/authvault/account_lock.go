package authvault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ErrAccountBusy means another process holds the account's session lock, or
// the lock file cannot be used. Callers treat it as temporarily unavailable.
var ErrAccountBusy = errors.New("authvault: account session is busy")

const (
	accountLockDir = "account-locks"
	// brokerLockName carries the lock protocol version. A broker that takes
	// account locks holds a shared lock on it for its whole life.
	brokerLockName     = "broker-v1.lock"
	accountLockMaxWait = 30 * time.Second
	accountLockPoll    = 25 * time.Millisecond
)

// accountLock is one per lock file in this process. The first in-process
// holder takes the flock; later holders share it, so in-process behavior is
// unchanged and re-entry cannot deadlock. The kernel drops the flock when the
// process exits, so a killed holder never leaves a stale lock.
type accountLock struct {
	turn  chan struct{}
	count int
	file  *os.File
}

var (
	accountLocksMu sync.Mutex
	accountLocks   = map[string]*accountLock{}
)

func accountLockName(did string) string {
	sum := sha256.Sum256([]byte(did))
	return hex.EncodeToString(sum[:]) + ".lock"
}

// LockAccount excludes other processes from one account's durable OAuth
// session until the returned release runs.
//
// Lock order: the in-process Manager lease, then this account lock, then
// vault.lock for each single read or write. Vault operations never take an
// account lock, so the order cannot invert.
//
// It does nothing until PrepareAccountLocks or UseAccountLocks enabled locks
// for this vault. The wait obeys ctx and never exceeds accountLockMaxWait.
// Only the broker creates the directory; if a lock file cannot be used, this
// fails closed for this account only. Files are one
// small empty file per account and are never deleted, so a held lock file is
// never removed.
func (s *Store) LockAccount(ctx context.Context, did string) (func(), error) {
	if s == nil || did == "" {
		return nil, ErrAccountBusy
	}
	if !s.accountLocks.Load() {
		// Vaults other than the broker's mail vault keep today's behavior.
		return func() {}, nil
	}
	path := filepath.Join(filepath.Dir(s.vaultPath), accountLockDir, accountLockName(did))
	accountLocksMu.Lock()
	lock := accountLocks[path]
	if lock == nil {
		lock = &accountLock{turn: make(chan struct{}, 1)}
		accountLocks[path] = lock
	}
	accountLocksMu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, accountLockMaxWait)
	defer cancel()
	select {
	case lock.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrAccountBusy, ctx.Err())
	}
	defer func() { <-lock.turn }()
	if lock.count == 0 {
		file, err := openAccountLock(path)
		if err != nil {
			return nil, fmt.Errorf("%w: lock file unavailable", ErrAccountBusy)
		}
		if err := pollFlock(ctx, file); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("%w: %w", ErrAccountBusy, err)
		}
		lock.file = file
	}
	lock.count++
	var once sync.Once
	return func() {
		once.Do(func() {
			lock.turn <- struct{}{}
			lock.count--
			if lock.count == 0 {
				_ = unix.Flock(int(lock.file.Fd()), unix.LOCK_UN)
				_ = lock.file.Close()
				lock.file = nil
			}
			<-lock.turn
		})
	}, nil
}

func openAccountLock(path string) (*os.File, error) {
	if info, err := os.Lstat(filepath.Dir(path)); err != nil || !info.IsDir() {
		return nil, errors.New("authvault: account lock directory is missing")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := requirePrivateFile(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func pollFlock(ctx context.Context, file *os.File) error {
	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(accountLockPoll):
		}
	}
}

// PrepareAccountLocks is called once when the broker starts. It creates or
// checks the owner-only lock directory and holds a shared lock on the broker
// marker until the returned release runs or the process exits. Startup must
// fail if this fails.
func (s *Store) PrepareAccountLocks() (func(), error) {
	dir := filepath.Join(filepath.Dir(s.vaultPath), accountLockDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("authvault: create account lock directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("authvault: account lock directory must be an owner-only directory")
	}
	file, err := openAccountLock(filepath.Join(dir, brokerLockName))
	if err != nil {
		return nil, fmt.Errorf("authvault: open broker lock: %w", err)
	}
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_SH)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("authvault: hold broker lock: %w", err)
	}
	// The marker names the exact vault this broker serves, so a command
	// pointed at a copy beside it is never treated as safe.
	if err := writeBrokerMarker(file, filepath.Clean(s.vaultPath)); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("authvault: write broker lock: %w", err)
	}
	s.accountLocks.Store(true)
	var once sync.Once
	return func() { once.Do(func() { _ = file.Close() }) }, nil
}

// AccountLocksEnabled reports whether this vault takes account locks.
func (s *Store) AccountLocksEnabled() bool { return s != nil && s.accountLocks.Load() }

// UseAccountLocks lets an operator command take the same account locks as
// the broker. It never creates the directory: only a broker that prepared it
// can be safe to run beside.
func (s *Store) UseAccountLocks() error {
	info, err := os.Lstat(filepath.Join(filepath.Dir(s.vaultPath), accountLockDir))
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("authvault: the broker has not prepared account locks")
	}
	s.accountLocks.Store(true)
	return nil
}

// writeBrokerMarker replaces the marker's content with the served vault path.
var writeBrokerMarker = func(file *os.File, vaultPath string) error {
	if err := file.Truncate(0); err != nil {
		return err
	}
	_, err := file.WriteAt([]byte(vaultPath), 0)
	return err
}

// LockAwareBrokerRunning reports whether a live broker holds the marker lock
// and serves this exact vault.
func (s *Store) LockAwareBrokerRunning() bool { return LockAwareBrokerRunning(s.vaultPath) }

// LockAwareBrokerRunning needs only the vault path and creates no file, so a
// command can check it before it opens a vault. The kernel releases the lock
// when the broker exits, so a stopped, killed or older broker is never
// reported.
func LockAwareBrokerRunning(vaultPath string) bool {
	file, err := os.OpenFile(filepath.Join(filepath.Dir(vaultPath), accountLockDir, brokerLockName), os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err == nil {
		_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		return false
	}
	if !errors.Is(err, unix.EWOULDBLOCK) {
		return false
	}
	served := make([]byte, 4097)
	n, _ := file.ReadAt(served, 0)
	return n > 0 && n < len(served) && string(served[:n]) == filepath.Clean(vaultPath)
}
