package authvault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"golang.org/x/sys/unix"
)

var (
	ErrNotFound      = errors.New("authvault: item not found")
	ErrAlreadyExists = errors.New("authvault: item already exists")
	ErrDecrypt       = errors.New("authvault: decrypt failed")
	ErrPermissions   = errors.New("authvault: insecure permissions")
	ErrClosed        = errors.New("authvault: store is closed")
)

const (
	formatVersion = 2
	keyBytes      = 32
	// An Inbox account stores about 4.3 KiB, or 7 KiB with long access tokens
	// and a certified admission: 1024 accounts need 4.4 to 7.1 MiB.
	maxVaultBytes = 16 * 1024 * 1024
	// The admission registry is one record: about 770 bytes per account with a
	// provider certification, so 1024 accounts need about 790 KiB.
	maxRecordBytes = 2 * 1024 * 1024
	// An account keeps up to four records: client key, ready session and two
	// discarded-session lists.
	maxRecords     = 8192
	authRequestTTL = 15 * time.Minute
)

var magic = []byte("CMPDSV02")

type diskState struct {
	Version  int                                `json:"version"`
	Sessions map[string]oauth.ClientSessionData `json:"sessions"`
	Requests map[string]storedAuthRequest       `json:"requests"`
	Records  map[string]storedRecord            `json:"records,omitempty"`
}

type storedAuthRequest struct {
	Data    oauth.AuthRequestData `json:"data"`
	SavedAt string                `json:"savedAt"`
}

type storedRecord struct {
	Value     []byte `json:"value"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

type Store struct {
	mu        sync.Mutex
	vaultPath string
	keyPath   string
	lockPath  string
	key       []byte
	now       func() time.Time
	closed    bool
	// accountLocks is set by PrepareAccountLocks or UseAccountLocks.
	accountLocks atomic.Bool
}

var _ oauth.ClientAuthStore = (*Store)(nil)

// Create initializes a new encrypted OAuth vault and a separate 256-bit key.
// Both files are create-only and mode 0600. Their containing directories must
// not be accessible by group or other users.
func Create(vaultPath, keyPath string) (*Store, error) {
	if err := validatePaths(vaultPath, keyPath); err != nil {
		return nil, err
	}
	if err := ensurePrivateParent(vaultPath); err != nil {
		return nil, err
	}
	if filepath.Dir(vaultPath) != filepath.Dir(keyPath) {
		if err := ensurePrivateParent(keyPath); err != nil {
			return nil, err
		}
	}
	if err := writeNewKey(keyPath); err != nil {
		return nil, err
	}
	key, err := readKey(keyPath)
	if err != nil {
		return nil, err
	}
	store := &Store{vaultPath: vaultPath, keyPath: keyPath, lockPath: vaultPath + ".lock", key: key, now: time.Now}
	state := newDiskState()
	if err := store.withLock(context.Background(), func() error {
		if _, err := os.Lstat(vaultPath); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return store.writeLocked(state)
	}); err != nil {
		_ = os.Remove(keyPath)
		return nil, err
	}
	return store, nil
}

// Open validates permissions and decrypts the vault once before returning.
func Open(vaultPath, keyPath string) (*Store, error) {
	if err := validatePaths(vaultPath, keyPath); err != nil {
		return nil, err
	}
	if err := requirePrivateRegular(vaultPath); err != nil {
		return nil, err
	}
	key, err := readKey(keyPath)
	if err != nil {
		return nil, err
	}
	store := &Store{vaultPath: vaultPath, keyPath: keyPath, lockPath: vaultPath + ".lock", key: key, now: time.Now}
	if err := store.withLock(context.Background(), func() error {
		_, err := store.readLocked()
		return err
	}); err != nil {
		return nil, err
	}
	return store, nil
}

// Close clears the resident encryption-key copy. The durable owner-only key
// file is unchanged and may open a new independent Store later.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	clear(s.key)
	s.key = nil
	s.closed = true
	return nil
}

func (s *Store) GetSession(ctx context.Context, did syntax.DID, sessionID string) (*oauth.ClientSessionData, error) {
	var out oauth.ClientSessionData
	err := s.read(ctx, func(state diskState) error {
		value, ok := state.Sessions[sessionKey(did, sessionID)]
		if !ok {
			return ErrNotFound
		}
		out = value
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) SaveSession(ctx context.Context, session oauth.ClientSessionData) error {
	if session.AccountDID == "" || session.SessionID == "" {
		return errors.New("authvault: session DID and ID are required")
	}
	return s.mutate(ctx, func(state *diskState) error {
		state.Sessions[sessionKey(session.AccountDID, session.SessionID)] = session
		return nil
	})
}

func (s *Store) DeleteSession(ctx context.Context, did syntax.DID, sessionID string) error {
	return s.mutate(ctx, func(state *diskState) error {
		delete(state.Sessions, sessionKey(did, sessionID))
		return nil
	})
}

func (s *Store) GetAuthRequestInfo(ctx context.Context, stateID string) (*oauth.AuthRequestData, error) {
	var out oauth.AuthRequestData
	err := s.read(ctx, func(state diskState) error {
		value, ok := state.Requests[stateID]
		if !ok {
			return ErrNotFound
		}
		savedAt, err := time.Parse(time.RFC3339Nano, value.SavedAt)
		if err != nil || !savedAt.Add(authRequestTTL).After(s.now().UTC()) {
			return ErrNotFound
		}
		out = value.Data
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) SaveAuthRequestInfo(ctx context.Context, info oauth.AuthRequestData) error {
	if info.State == "" {
		return errors.New("authvault: request state is required")
	}
	return s.mutate(ctx, func(state *diskState) error {
		s.pruneExpired(state)
		if _, ok := state.Requests[info.State]; ok {
			return ErrAlreadyExists
		}
		state.Requests[info.State] = storedAuthRequest{Data: info, SavedAt: s.now().UTC().Format(time.RFC3339Nano)}
		return nil
	})
}

func (s *Store) DeleteAuthRequestInfo(ctx context.Context, stateID string) error {
	return s.mutate(ctx, func(state *diskState) error {
		delete(state.Requests, stateID)
		return nil
	})
}

// CreateRecord persists one bounded encrypted application record without
// replacing an existing live value. Record names and values are encrypted as
// part of the vault and never appear in a filename.
func (s *Store) CreateRecord(ctx context.Context, name string, value []byte, expiresAt time.Time) error {
	if err := validateRecord(name, value, expiresAt, s.now().UTC()); err != nil {
		return err
	}
	return s.mutate(ctx, func(state *diskState) error {
		s.pruneExpired(state)
		if _, exists := state.Records[name]; exists {
			return ErrAlreadyExists
		}
		if len(state.Records) >= maxRecords {
			return errors.New("authvault: record count exceeds safety bound")
		}
		state.Records[name] = newStoredRecord(value, expiresAt)
		return nil
	})
}

// SetRecord atomically replaces one bounded encrypted application record.
func (s *Store) SetRecord(ctx context.Context, name string, value []byte, expiresAt time.Time) error {
	if err := validateRecord(name, value, expiresAt, s.now().UTC()); err != nil {
		return err
	}
	return s.mutate(ctx, func(state *diskState) error {
		s.pruneExpired(state)
		if _, exists := state.Records[name]; !exists && len(state.Records) >= maxRecords {
			return errors.New("authvault: record count exceeds safety bound")
		}
		state.Records[name] = newStoredRecord(value, expiresAt)
		return nil
	})
}

// CompareAndSwapRecord atomically replaces a live encrypted application
// record only when its current plaintext value exactly matches expected. A nil
// expected value means the record must be absent (or expired). The boolean is
// false for a stale comparison and no write is performed.
func (s *Store) CompareAndSwapRecord(
	ctx context.Context,
	name string,
	expected, replacement []byte,
	expiresAt time.Time,
) (bool, error) {
	if err := validateRecord(name, replacement, expiresAt, s.now().UTC()); err != nil {
		return false, err
	}
	swapped := false
	unchanged := errors.New("authvault: record comparison did not match")
	err := s.mutate(ctx, func(state *diskState) error {
		current, exists := state.Records[name]
		exists = exists && !recordExpired(current, s.now().UTC())
		if expected == nil {
			if exists {
				return unchanged
			}
		} else if !exists || subtle.ConstantTimeCompare(current.Value, expected) != 1 {
			return unchanged
		}
		if !exists {
			s.pruneExpired(state)
			if len(state.Records) >= maxRecords {
				return errors.New("authvault: record count exceeds safety bound")
			}
		}
		state.Records[name] = newStoredRecord(replacement, expiresAt)
		swapped = true
		return nil
	})
	if errors.Is(err, unchanged) {
		return false, nil
	}
	return swapped, err
}

// CompareAndDeleteRecord atomically deletes one live encrypted application
// record only when its current plaintext value exactly matches expected. It is
// the destructive counterpart to CompareAndSwapRecord: callers that perform a
// remote cleanup first can prove they are deleting the exact state they acted
// on rather than a concurrently replaced value.
func (s *Store) CompareAndDeleteRecord(ctx context.Context, name string, expected []byte) (bool, error) {
	if err := validateRecordName(name); err != nil {
		return false, err
	}
	if len(expected) == 0 || len(expected) > maxRecordBytes {
		return false, errors.New("authvault: record comparison exceeds safety bound")
	}
	deleted := false
	err := s.mutate(ctx, func(state *diskState) error {
		s.pruneExpired(state)
		current, exists := state.Records[name]
		if !exists || subtle.ConstantTimeCompare(current.Value, expected) != 1 {
			return nil
		}
		delete(state.Records, name)
		deleted = true
		return nil
	})
	return deleted, err
}

func (s *Store) GetRecord(ctx context.Context, name string) ([]byte, error) {
	if err := validateRecordName(name); err != nil {
		return nil, err
	}
	var out []byte
	err := s.read(ctx, func(state diskState) error {
		record, exists := state.Records[name]
		if !exists || recordExpired(record, s.now().UTC()) {
			return ErrNotFound
		}
		out = append([]byte(nil), record.Value...)
		return nil
	})
	return out, err
}

// GetRecords returns one bounded snapshot of the named live records. Missing
// and expired records are omitted. Returned values are independent copies.
func (s *Store) GetRecords(ctx context.Context, names []string) (map[string][]byte, error) {
	if len(names) > maxRecords {
		return nil, errors.New("authvault: record batch exceeds safety bound")
	}
	for _, name := range names {
		if err := validateRecordName(name); err != nil {
			return nil, err
		}
	}
	out := make(map[string][]byte, len(names))
	if len(names) == 0 {
		return out, nil
	}
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[name] = struct{}{}
	}
	err := s.read(ctx, func(state diskState) error {
		if len(state.Records) > maxRecords {
			return ErrDecrypt
		}
		now := s.now().UTC()
		for name := range wanted {
			if record, exists := state.Records[name]; exists && !recordExpired(record, now) {
				out[name] = append([]byte(nil), record.Value...)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListRecords returns a bounded snapshot of one application namespace prefix
// ending in "/". It does not consume records or include expired values, OAuth
// sessions or requests.
func (s *Store) ListRecords(ctx context.Context, prefix string) (map[string][]byte, error) {
	if err := validateRecordName(prefix); err != nil || !strings.HasSuffix(prefix, "/") {
		return nil, errors.New("authvault: record namespace is invalid")
	}
	out := make(map[string][]byte)
	err := s.read(ctx, func(state diskState) error {
		if len(state.Records) > maxRecords {
			return ErrDecrypt
		}
		now := s.now().UTC()
		for name, record := range state.Records {
			if strings.HasPrefix(name, prefix) && !recordExpired(record, now) {
				out[name] = append([]byte(nil), record.Value...)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ConsumeRecord atomically returns and deletes a live application record.
// It is intended for single-use browser and OAuth flow state.
func (s *Store) ConsumeRecord(ctx context.Context, name string) ([]byte, error) {
	if err := validateRecordName(name); err != nil {
		return nil, err
	}
	var out []byte
	err := s.mutate(ctx, func(state *diskState) error {
		record, exists := state.Records[name]
		if !exists || recordExpired(record, s.now().UTC()) {
			delete(state.Records, name)
			return ErrNotFound
		}
		out = append([]byte(nil), record.Value...)
		delete(state.Records, name)
		return nil
	})
	return out, err
}

func (s *Store) DeleteRecord(ctx context.Context, name string) error {
	if err := validateRecordName(name); err != nil {
		return err
	}
	return s.mutate(ctx, func(state *diskState) error {
		delete(state.Records, name)
		return nil
	})
}

func (s *Store) read(ctx context.Context, use func(diskState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	return s.withLock(ctx, func() error {
		state, err := s.readLocked()
		if err != nil {
			return err
		}
		return use(state)
	})
}

func (s *Store) mutate(ctx context.Context, change func(*diskState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	return s.withLock(ctx, func() error {
		state, err := s.readLocked()
		if err != nil {
			return err
		}
		if err := change(&state); err != nil {
			return err
		}
		return s.writeLocked(state)
	})
}

func (s *Store) withLock(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lock, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := requirePrivateFile(lock); err != nil {
		return err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN) //nolint:errcheck
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

func (s *Store) readLocked() (diskState, error) {
	if err := requirePrivateRegular(s.vaultPath); err != nil {
		return diskState{}, err
	}
	data, err := os.ReadFile(s.vaultPath)
	if err != nil {
		return diskState{}, err
	}
	if len(data) > maxVaultBytes || len(data) < len(magic)+12+16 || subtle.ConstantTimeCompare(data[:len(magic)], magic) != 1 {
		return diskState{}, ErrDecrypt
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return diskState{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return diskState{}, err
	}
	nonceStart := len(magic)
	nonceEnd := nonceStart + aead.NonceSize()
	if len(data) < nonceEnd+aead.Overhead() {
		return diskState{}, ErrDecrypt
	}
	plaintext, err := aead.Open(nil, data[nonceStart:nonceEnd], data[nonceEnd:], magic)
	if err != nil {
		return diskState{}, ErrDecrypt
	}
	var state diskState
	if err := json.Unmarshal(plaintext, &state); err != nil || state.Version != formatVersion || state.Sessions == nil || state.Requests == nil {
		return diskState{}, ErrDecrypt
	}
	if state.Records == nil {
		state.Records = map[string]storedRecord{}
	}
	return state, nil
}

func (s *Store) writeLocked(state diskState) error {
	plaintext, err := json.Marshal(state)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, magic)
	data := make([]byte, 0, len(magic)+len(nonce)+len(ciphertext))
	data = append(data, magic...)
	data = append(data, nonce...)
	data = append(data, ciphertext...)
	if len(data) > maxVaultBytes {
		return errors.New("authvault: encrypted vault exceeds safety bound")
	}
	parent := filepath.Dir(s.vaultPath)
	tmp, err := os.CreateTemp(parent, ".oauth-vault-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, s.vaultPath); err != nil {
		return err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func newDiskState() diskState {
	return diskState{
		Version: formatVersion, Sessions: map[string]oauth.ClientSessionData{}, Requests: map[string]storedAuthRequest{},
		Records: map[string]storedRecord{},
	}
}

func (s *Store) pruneExpired(state *diskState) {
	now := s.now().UTC()
	for stateID, request := range state.Requests {
		savedAt, err := time.Parse(time.RFC3339Nano, request.SavedAt)
		if err != nil || !savedAt.Add(authRequestTTL).After(now) {
			delete(state.Requests, stateID)
		}
	}
	for name, record := range state.Records {
		if recordExpired(record, now) {
			delete(state.Records, name)
		}
	}
}

func validateRecord(name string, value []byte, expiresAt, now time.Time) error {
	if err := validateRecordName(name); err != nil {
		return err
	}
	if len(value) == 0 || len(value) > maxRecordBytes {
		return errors.New("authvault: record value exceeds safety bound")
	}
	if !expiresAt.IsZero() && !expiresAt.UTC().After(now) {
		return errors.New("authvault: record expiry must be in the future")
	}
	return nil
}

func validateRecordName(name string) error {
	if len(name) == 0 || len(name) > 160 || strings.TrimSpace(name) != name || strings.ContainsAny(name, "\x00\r\n\t ") {
		return errors.New("authvault: record name is invalid")
	}
	return nil
}

func newStoredRecord(value []byte, expiresAt time.Time) storedRecord {
	record := storedRecord{Value: append([]byte(nil), value...)}
	if !expiresAt.IsZero() {
		record.ExpiresAt = expiresAt.UTC().Format(time.RFC3339Nano)
	}
	return record
}

func recordExpired(record storedRecord, now time.Time) bool {
	if record.ExpiresAt == "" {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, record.ExpiresAt)
	return err != nil || !expiresAt.After(now)
}

func sessionKey(did syntax.DID, sessionID string) string { return did.String() + "\x00" + sessionID }

func validatePaths(vaultPath, keyPath string) error {
	if vaultPath == "" || keyPath == "" || vaultPath == keyPath || !filepath.IsAbs(vaultPath) || !filepath.IsAbs(keyPath) {
		return errors.New("authvault: distinct absolute vault and key paths are required")
	}
	return nil
}

func ensurePrivateParent(path string) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(parent)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: directory %s must be mode 0700 or stricter", ErrPermissions, parent)
	}
	return nil
}

func writeNewKey(path string) error {
	key := make([]byte, keyBytes)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(key); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

func readKey(path string) ([]byte, error) {
	if err := requirePrivateRegular(path); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(key) != keyBytes {
		return nil, errors.New("authvault: key must contain exactly 32 bytes")
	}
	return key, nil
}

func requirePrivateRegular(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return requirePrivateFile(file)
}

func requirePrivateFile(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s must be a private regular file", ErrPermissions, file.Name())
	}
	return nil
}
