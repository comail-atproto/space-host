package authvault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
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
	// Only the legacy format has a whole-file size bound.
	maxVaultBytes = 16 * 1024 * 1024
	// Keep large legacy application records readable during migration.
	maxRecordBytes = 2 * 1024 * 1024
	// Bound application batches and total durable entries independently of the
	// configured account limit, with room for transient OAuth state.
	maxRecords     = 1000000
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
	mu           sync.RWMutex
	vaultPath    string
	keyPath      string
	lockPath     string
	key          []byte
	now          func() time.Time
	closed       bool
	db           *sql.DB
	databaseFile os.FileInfo
	pruneCursor  []byte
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
	initializing := false
	if err := store.withLock(context.Background(), func() error {
		if _, err := os.Lstat(vaultPath); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		initializing = true
		return store.initializeSQLite(state)
	}); err != nil {
		if _, statErr := os.Lstat(vaultPath); !initializing || errors.Is(statErr, os.ErrNotExist) {
			_ = os.Remove(keyPath)
		}
		clear(key)
		return nil, err
	}
	return store, nil
}

// Open validates permissions and decrypts the vault before returning. It
// migrates a legacy vault when no lock-aware broker is running on it.
func Open(vaultPath, keyPath string) (*Store, error) {
	return open(vaultPath, keyPath, true)
}

// OpenWithoutMigration requires an existing SQLite vault.
func OpenWithoutMigration(vaultPath, keyPath string) (*Store, error) {
	return open(vaultPath, keyPath, false)
}

func open(vaultPath, keyPath string, migrate bool) (*Store, error) {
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
		return store.openSQLite(migrate)
	}); err != nil {
		clear(key)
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
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			return err
		}
	}
	clear(s.key)
	s.key = nil
	s.closed = true
	return nil
}

func (s *Store) GetSession(ctx context.Context, did syntax.DID, sessionID string) (*oauth.ClientSessionData, error) {
	var out oauth.ClientSessionData
	err := s.readItems(ctx, []itemKey{{kind: "session", name: sessionKey(did, sessionID)}}, func(state diskState) error {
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
	return s.mutateItems(ctx, []itemKey{{kind: "session", name: sessionKey(session.AccountDID, session.SessionID)}}, func(state *diskState) error {
		state.Sessions[sessionKey(session.AccountDID, session.SessionID)] = session
		return nil
	})
}

func (s *Store) DeleteSession(ctx context.Context, did syntax.DID, sessionID string) error {
	return s.mutateItems(ctx, []itemKey{{kind: "session", name: sessionKey(did, sessionID)}}, func(state *diskState) error {
		delete(state.Sessions, sessionKey(did, sessionID))
		return nil
	})
}

func (s *Store) GetAuthRequestInfo(ctx context.Context, stateID string) (*oauth.AuthRequestData, error) {
	var out oauth.AuthRequestData
	err := s.readItems(ctx, []itemKey{{kind: "request", name: stateID}}, func(state diskState) error {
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
	return s.mutateItems(ctx, []itemKey{{kind: "request", name: info.State, prune: true}}, func(state *diskState) error {
		s.pruneExpired(state)
		if _, ok := state.Requests[info.State]; ok {
			return ErrAlreadyExists
		}
		state.Requests[info.State] = storedAuthRequest{Data: info, SavedAt: s.now().UTC().Format(time.RFC3339Nano)}
		return nil
	})
}

func (s *Store) DeleteAuthRequestInfo(ctx context.Context, stateID string) error {
	return s.mutateItems(ctx, []itemKey{{kind: "request", name: stateID}}, func(state *diskState) error {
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
	return s.mutateItems(ctx, []itemKey{{kind: "record", name: name, prune: true}}, func(state *diskState) error {
		s.pruneExpired(state)
		if _, exists := state.Records[name]; exists {
			return ErrAlreadyExists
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
	return s.mutateItems(ctx, []itemKey{{kind: "record", name: name, prune: true}}, func(state *diskState) error {
		s.pruneExpired(state)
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
	err := s.mutateItems(ctx, []itemKey{{kind: "record", name: name}}, func(state *diskState) error {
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
	err := s.mutateItems(ctx, []itemKey{{kind: "record", name: name}}, func(state *diskState) error {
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
	err := s.readItems(ctx, []itemKey{{kind: "record", name: name}}, func(state diskState) error {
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
	keys := make([]itemKey, 0, len(wanted))
	for name := range wanted {
		keys = append(keys, itemKey{kind: "record", name: name})
	}
	err := s.readItems(ctx, keys, func(state diskState) error {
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
	err := s.readItems(ctx, []itemKey{{kind: "record", prefix: prefix}}, func(state diskState) error {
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
	err := s.mutateItems(ctx, []itemKey{{kind: "record", name: name}}, func(state *diskState) error {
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
	return s.mutateItems(ctx, []itemKey{{kind: "record", name: name}}, func(state *diskState) error {
		delete(state.Records, name)
		return nil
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
	if vaultPath == "" || keyPath == "" || !filepath.IsAbs(vaultPath) || !filepath.IsAbs(keyPath) {
		return errors.New("authvault: distinct absolute vault and key paths are required")
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".legacy"} {
		if filepath.Clean(keyPath) == filepath.Clean(vaultPath)+suffix {
			return errors.New("authvault: key path conflicts with vault storage")
		}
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
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return checkPrivateRegular(path, info)
}

func requirePrivateFile(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	return checkPrivateRegular(file.Name(), info)
}

func checkPrivateRegular(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s must be a private regular file", ErrPermissions, path)
	}
	return nil
}
