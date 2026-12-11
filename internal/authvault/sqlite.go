package authvault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	_ "modernc.org/sqlite"
)

// Names and values stay encrypted. Keyed lookup hashes expose only equality
// and namespace membership, never DIDs, tokens or application record names.
type itemKey struct {
	kind, name, prefix string
	prune              bool
}
type encryptedItem struct {
	Kind  string          `json:"kind"`
	Name  string          `json:"name"`
	Value json.RawMessage `json:"value"`
}
type vaultManifest struct {
	Count  int      `json:"count"`
	Digest [32]byte `json:"digest"`
}
type vaultTransaction struct {
	store    *Store
	tx       *sql.Tx
	ctx      context.Context
	manifest vaultManifest
}

const sqliteDomain = "comail-authvault-sqlite-v1"

// A legacy session could occupy almost the entire old vault. Keep enough
// room for its row envelope while bounding new OAuth entries as well.
const maxEncryptedItemBytes = 2 * maxVaultBytes

func (s *Store) lookup(kind, name string) []byte {
	h := hmac.New(sha256.New, s.key)
	h.Write([]byte(sqliteDomain + "\x00" + kind + "\x00" + name))
	return h.Sum(nil)
}
func namespace(name string) string {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[:i+1]
	}
	return ""
}
func (s *Store) seal(id, value []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, value, append([]byte(sqliteDomain), id...)), nil
}
func (s *Store) unseal(id, value []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(value) < aead.NonceSize()+aead.Overhead() || len(value) > maxEncryptedItemBytes {
		return nil, ErrDecrypt
	}
	plain, err := aead.Open(nil, value[:aead.NonceSize()], value[aead.NonceSize():], append([]byte(sqliteDomain), id...))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}
func openDatabase(path string, wal bool) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{"mode": {"rw"}, "_pragma": {"busy_timeout(30000)", "synchronous(FULL)", "secure_delete(ON)", "max_page_count(262144)"}}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	if wal {
		if _, err = db.Exec("PRAGMA journal_mode=WAL"); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

type vaultDatabase struct {
	*sql.DB
	path string
	file os.FileInfo
	refs int
}

var vaultDatabases = struct {
	sync.Mutex
	byPath map[string]*vaultDatabase
}{byPath: make(map[string]*vaultDatabase)}

var errLegacyVault = errors.New("authvault: legacy vault format")

func acquireDatabase(path string, info os.FileInfo) (*vaultDatabase, error) {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	vaultDatabases.Lock()
	defer vaultDatabases.Unlock()
	if existing := vaultDatabases.byPath[path]; existing != nil {
		if !os.SameFile(info, existing.file) {
			return nil, ErrDecrypt
		}
		existing.refs++
		return existing, nil
	}
	for _, existing := range vaultDatabases.byPath {
		if os.SameFile(info, existing.file) {
			return nil, errors.New("authvault: vault already open at a different path")
		}
	}
	// SQLite can replay a rollback journal before checking the main file's
	// header. Check the format first, while this process has no SQLite locks
	// on the inode. On POSIX, closing an extra descriptor can release them.
	const sqliteHeader = "SQLite format 3\x00"
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var header [len(sqliteHeader)]byte
	_, readErr := io.ReadFull(file, header[:])
	if err := file.Close(); err != nil {
		return nil, err
	}
	if bytes.HasPrefix(header[:], magic) {
		return nil, errLegacyVault
	}
	if readErr != nil || string(header[:]) != sqliteHeader {
		return nil, ErrDecrypt
	}
	db, err := openDatabase(path, true)
	if err != nil {
		return nil, ErrDecrypt
	}
	shared := &vaultDatabase{DB: db, path: path, file: info, refs: 1}
	vaultDatabases.byPath[path] = shared
	return shared, nil
}

func (db *vaultDatabase) release() error {
	vaultDatabases.Lock()
	defer vaultDatabases.Unlock()
	db.refs--
	if db.refs != 0 {
		return nil
	}
	delete(vaultDatabases.byPath, db.path)
	return db.Close()
}

func (s *Store) initializeSQLite(state diskState) error {
	tmp, err := os.CreateTemp(filepath.Dir(s.vaultPath), ".oauth-vault-sqlite-*")
	if err != nil {
		return err
	}
	path := tmp.Name()
	tmp.Close()
	defer os.Remove(path)
	if err = s.buildSQLite(path, state); err != nil {
		return err
	}
	return s.publishSQLite(path)
}

func (s *Store) buildSQLite(path string, state diskState) error {
	db, err := openDatabase(path, false)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE entries (id BLOB PRIMARY KEY, kind TEXT NOT NULL, bucket BLOB NOT NULL, value BLOB NOT NULL) WITHOUT ROWID;
 CREATE INDEX entry_namespace ON entries(kind,bucket);
 CREATE TABLE manifest (id INTEGER PRIMARY KEY CHECK(id=1), value BLOB NOT NULL);`); err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	v := &vaultTransaction{store: s, tx: tx, ctx: context.Background()}
	for name, value := range state.Sessions {
		if err = v.put("session", name, value); err != nil {
			return err
		}
	}
	for name, value := range state.Requests {
		if err = v.put("request", name, value); err != nil {
			return err
		}
	}
	for name, value := range state.Records {
		if err = v.put("record", name, value); err != nil {
			return err
		}
	}
	if err = v.saveManifest(); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	// Verify every encrypted row and the authenticated set digest before publishing.
	if err = s.verifyDatabase(db); err != nil {
		return err
	}
	if err = db.Close(); err != nil {
		return err
	}
	return nil
}

func (s *Store) publishSQLite(path string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(s.vaultPath + suffix); !errors.Is(err, os.ErrNotExist) {
			return errors.New("authvault: refusing to publish with existing SQLite sidecars")
		}
	}
	var err error
	if original, statErr := os.Lstat(s.vaultPath); statErr == nil {
		if err = os.Link(s.vaultPath, s.vaultPath+".legacy"); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		backup, backupErr := os.Lstat(s.vaultPath + ".legacy")
		if backupErr != nil || !backup.Mode().IsRegular() || backup.Mode().Perm()&0o077 != 0 || !os.SameFile(original, backup) {
			return errors.New("authvault: legacy backup must be a private hard link to the original")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if err = syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if err = os.Rename(path, s.vaultPath); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	info, err := os.Stat(s.vaultPath)
	if err != nil {
		return err
	}
	s.db, err = acquireDatabase(s.vaultPath, info)
	return err
}
func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (s *Store) openSQLite(migrate bool) error {
	if err := ensurePrivateParent(s.vaultPath); err != nil {
		return err
	}
	info, err := os.Stat(s.vaultPath)
	if err != nil {
		return err
	}
	if err := checkPrivateRegular(s.vaultPath, info); err != nil {
		return err
	}
	if info.Size() < int64(len(magic)) {
		return ErrDecrypt
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if err := requirePrivateRegular(s.vaultPath + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	db, err := acquireDatabase(s.vaultPath, info)
	if errors.Is(err, errLegacyVault) {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Lstat(s.vaultPath + suffix); !errors.Is(err, os.ErrNotExist) {
				return errors.New("authvault: legacy vault has SQLite sidecars")
			}
		}
		if !migrate || info.Size() > maxVaultBytes {
			return ErrDecrypt
		}
		if LockAwareBrokerRunning(s.vaultPath) {
			return errors.New("authvault: stop the legacy broker before migration")
		}
		state, err := s.readLocked()
		if err != nil {
			return err
		}
		return s.initializeSQLite(state)
	}
	if err != nil {
		return err
	}
	if err = s.verifyDatabase(db.DB); err != nil {
		_ = db.release()
		return err
	}
	s.db = db
	return nil
}

// The encrypted manifest authenticates the complete row set at open. Each
// independently authenticated ciphertext contributes once to this digest;
// inserts and replacements update it without reading unrelated rows.
func xorDigest(digest *[32]byte, id, value []byte) {
	h := sha256.New()
	h.Write(id)
	h.Write(value)
	for i, b := range h.Sum(nil) {
		digest[i] ^= b
	}
}
func (s *Store) readManifest(ctx context.Context, tx *sql.Tx) (vaultManifest, error) {
	var value []byte
	var m vaultManifest
	if err := tx.QueryRowContext(ctx, "SELECT value FROM manifest WHERE id=1").Scan(&value); err != nil {
		return m, ErrDecrypt
	}
	plain, err := s.unseal([]byte("manifest"), value)
	if err != nil {
		return m, err
	}
	if json.Unmarshal(plain, &m) != nil || m.Count < 0 || m.Count > maxRecords*3 {
		return m, ErrDecrypt
	}
	return m, nil
}
func (s *Store) verifyDatabase(db *sql.DB) error {
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErrDecrypt
	}
	defer tx.Rollback()
	want, err := s.readManifest(ctx, tx)
	if err != nil {
		return err
	}
	var got vaultManifest
	rows, err := tx.Query("SELECT id,kind,bucket,value FROM entries")
	if err != nil {
		return ErrDecrypt
	}
	defer rows.Close()
	for rows.Next() {
		var id, bucket, value []byte
		var kind string
		if rows.Scan(&id, &kind, &bucket, &value) != nil {
			return ErrDecrypt
		}
		item, err := s.decodeItem(id, value)
		if err != nil || item.Kind != kind || !hmac.Equal(bucket, s.lookup("namespace:"+kind, namespace(item.Name))) {
			return ErrDecrypt
		}
		got.Count++
		xorDigest(&got.Digest, id, value)
	}
	if rows.Err() != nil || got != want {
		return ErrDecrypt
	}
	return nil
}
func (s *Store) decodeItem(id, value []byte) (encryptedItem, error) {
	var item encryptedItem
	plain, err := s.unseal(id, value)
	if err != nil {
		return item, err
	}
	if json.Unmarshal(plain, &item) != nil || !hmac.Equal(id, s.lookup(item.Kind, item.Name)) {
		return item, ErrDecrypt
	}
	switch item.Kind {
	case "record":
		var r storedRecord
		if json.Unmarshal(item.Value, &r) != nil || validateRecordName(item.Name) != nil || len(r.Value) == 0 || len(r.Value) > maxRecordBytes {
			return item, ErrDecrypt
		}
	case "session":
		var v json.RawMessage
		if json.Unmarshal(item.Value, &v) != nil {
			return item, ErrDecrypt
		}
	case "request":
		var v storedAuthRequest
		if json.Unmarshal(item.Value, &v) != nil {
			return item, ErrDecrypt
		}
	default:
		return item, ErrDecrypt
	}
	return item, nil
}
func (v *vaultTransaction) get(kind, name string) (json.RawMessage, error) {
	id := v.store.lookup(kind, name)
	var value []byte
	if err := v.tx.QueryRowContext(v.ctx, "SELECT value FROM entries WHERE id=?", id).Scan(&value); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	item, err := v.store.decodeItem(id, value)
	return item.Value, err
}
func (v *vaultTransaction) put(kind, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(encryptedItem{kind, name, raw})
	if err != nil {
		return err
	}
	id := v.store.lookup(kind, name)
	sealed, err := v.store.seal(id, plain)
	if err != nil {
		return err
	}
	if len(sealed) > maxEncryptedItemBytes {
		return errors.New("authvault: item value exceeds safety bound")
	}
	if err = v.remove(kind, name); err != nil {
		return err
	}
	if v.manifest.Count >= maxRecords*3 {
		return errors.New("authvault: item count exceeds safety bound")
	}
	if _, err = v.tx.ExecContext(v.ctx, "INSERT INTO entries(id,kind,bucket,value) VALUES(?,?,?,?)", id, kind, v.store.lookup("namespace:"+kind, namespace(name)), sealed); err != nil {
		return err
	}
	v.manifest.Count++
	xorDigest(&v.manifest.Digest, id, sealed)
	return nil
}
func (v *vaultTransaction) remove(kind, name string) error {
	id := v.store.lookup(kind, name)
	var value []byte
	if err := v.tx.QueryRowContext(v.ctx, "SELECT value FROM entries WHERE id=?", id).Scan(&value); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := v.store.decodeItem(id, value); err != nil {
		return err
	}
	if _, err := v.tx.ExecContext(v.ctx, "DELETE FROM entries WHERE id=?", id); err != nil {
		return err
	}
	v.manifest.Count--
	xorDigest(&v.manifest.Digest, id, value)
	return nil
}
func (v *vaultTransaction) saveManifest() error {
	plain, err := json.Marshal(v.manifest)
	if err != nil {
		return err
	}
	sealed, err := v.store.seal([]byte("manifest"), plain)
	if err != nil {
		return err
	}
	_, err = v.tx.ExecContext(v.ctx, "INSERT OR REPLACE INTO manifest(id,value) VALUES(1,?)", sealed)
	return err
}
func (s *Store) transaction(ctx context.Context, change func(*vaultTransaction) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	if err := s.requireDatabase(); err != nil {
		return err
	}
	return s.withLock(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		m, err := s.readManifest(ctx, tx)
		if err != nil {
			return err
		}
		v := &vaultTransaction{s, tx, ctx, m}
		if err = change(v); err != nil {
			return err
		}
		if v.manifest == m {
			return nil
		}
		if err = v.saveManifest(); err != nil {
			return err
		}
		return tx.Commit()
	})
}
func (v *vaultTransaction) load(keys []itemKey) (diskState, error) {
	state := newDiskState()
	add := func(item encryptedItem) error {
		switch item.Kind {
		case "record":
			var x storedRecord
			if json.Unmarshal(item.Value, &x) != nil {
				return ErrDecrypt
			}
			state.Records[item.Name] = x
		case "session":
			var x oauth.ClientSessionData
			if json.Unmarshal(item.Value, &x) != nil {
				return ErrDecrypt
			}
			state.Sessions[item.Name] = x
		case "request":
			var x storedAuthRequest
			if json.Unmarshal(item.Value, &x) != nil {
				return ErrDecrypt
			}
			state.Requests[item.Name] = x
		}
		return nil
	}
	if keys != nil {
		for _, key := range keys {
			if key.prefix != "" {
				if err := v.scan(key.kind, key.prefix, add); err != nil {
					return state, err
				}
				continue
			}
			raw, err := v.get(key.kind, key.name)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return state, err
			}
			if err = add(encryptedItem{key.kind, key.name, raw}); err != nil {
				return state, err
			}
		}
	} else {
		if err := v.scan("", "", add); err != nil {
			return state, err
		}
	}
	return state, nil
}
func (v *vaultTransaction) scan(kind, prefix string, visit func(encryptedItem) error) error {
	query := "SELECT id,value FROM entries"
	var args []any
	if kind != "" {
		query += " WHERE kind=? AND bucket=?"
		args = []any{kind, v.store.lookup("namespace:"+kind, namespace(prefix))}
	}
	rows, err := v.tx.QueryContext(v.ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, value []byte
		if err = rows.Scan(&id, &value); err != nil {
			return err
		}
		item, err := v.store.decodeItem(id, value)
		if err != nil {
			return err
		}
		if strings.HasPrefix(item.Name, prefix) {
			if err = visit(item); err != nil {
				return err
			}
		}
	}
	return rows.Err()
}
func (s *Store) readItems(ctx context.Context, keys []itemKey, use func(diskState) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	if err := s.requireDatabase(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = s.readManifest(ctx, tx); err != nil {
		return err
	}
	v := &vaultTransaction{store: s, tx: tx, ctx: ctx}
	state, err := v.load(keys)
	if err != nil {
		return err
	}
	return use(state)
}
func (s *Store) mutateItems(ctx context.Context, keys []itemKey, change func(*diskState) error) error {
	return s.transaction(ctx, func(v *vaultTransaction) error {
		state, err := v.load(keys)
		if err != nil {
			return err
		}
		if err = change(&state); err != nil {
			return err
		}
		if len(keys) > 0 && keys[0].prune {
			if err = v.pruneExpiredRows(); err != nil {
				return err
			}
		}
		for _, key := range keys {
			var value any
			var exists bool
			switch key.kind {
			case "record":
				value, exists = state.Records[key.name]
			case "session":
				value, exists = state.Sessions[key.name]
			case "request":
				value, exists = state.Requests[key.name]
			}
			if exists {
				if err = v.put(key.kind, key.name, value); err != nil {
					return err
				}
			} else if err = v.remove(key.kind, key.name); err != nil {
				return err
			}
		}
		return nil
	})
}

// RecordTransaction makes a group of encrypted record changes atomic. Callers
// must not retain it or call Store methods from its callback.
type RecordTransaction struct{ v *vaultTransaction }

func (s *Store) UpdateRecords(ctx context.Context, change func(*RecordTransaction) error) error {
	return s.transaction(ctx, func(v *vaultTransaction) error { return change(&RecordTransaction{v}) })
}
func (r *RecordTransaction) Get(name string) ([]byte, error) {
	if err := validateRecordName(name); err != nil {
		return nil, err
	}
	raw, err := r.v.get("record", name)
	if err != nil {
		return nil, err
	}
	var record storedRecord
	if json.Unmarshal(raw, &record) != nil {
		return nil, ErrDecrypt
	}
	if recordExpired(record, r.v.store.now().UTC()) {
		return nil, ErrNotFound
	}
	return record.Value, nil
}
func (r *RecordTransaction) Set(name string, value []byte) error {
	if err := validateRecord(name, value, time.Time{}, r.v.store.now()); err != nil {
		return err
	}
	return r.v.put("record", name, newStoredRecord(value, time.Time{}))
}
func (r *RecordTransaction) Delete(name string) error {
	if err := validateRecordName(name); err != nil {
		return err
	}
	return r.v.remove("record", name)
}
func (r *RecordTransaction) List(prefix string) (map[string][]byte, error) {
	if validateRecordName(prefix) != nil || !strings.HasSuffix(prefix, "/") {
		return nil, errors.New("authvault: record namespace is invalid")
	}
	out := map[string][]byte{}
	err := r.v.scan("record", prefix, func(item encryptedItem) error {
		var record storedRecord
		if json.Unmarshal(item.Value, &record) != nil {
			return ErrDecrypt
		}
		if !recordExpired(record, r.v.store.now()) {
			out[item.Name] = record.Value
		}
		return nil
	})
	return out, err
}

// Check permissions on live reads and writes as well as at open. An operator
// must stop the process before replacing its database file.
func (s *Store) requireDatabase() error {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(s.vaultPath + suffix)
		if suffix != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return ErrPermissions
		}
		if suffix == "" && !os.SameFile(info, s.db.file) {
			return ErrDecrypt
		}
	}
	return nil
}

// Inspect at most sixteen rows per state creation. Expiry stays encrypted;
// cleanup never scans the account set and needs no background goroutine.
func (v *vaultTransaction) pruneExpiredRows() error {
	cursor := v.store.pruneCursor
	if cursor == nil {
		cursor = []byte{}
	}
	rows, err := v.tx.QueryContext(v.ctx, "SELECT id,value FROM entries WHERE id>? ORDER BY id LIMIT 16", cursor)
	if err != nil {
		return err
	}
	var expired []encryptedItem
	var last []byte
	now := v.store.now().UTC()
	for rows.Next() {
		var id, value []byte
		if err = rows.Scan(&id, &value); err != nil {
			rows.Close()
			return err
		}
		item, err := v.store.decodeItem(id, value)
		if err != nil {
			rows.Close()
			return err
		}
		last = append(last[:0], id...)
		switch item.Kind {
		case "record":
			var record storedRecord
			if json.Unmarshal(item.Value, &record) != nil {
				rows.Close()
				return ErrDecrypt
			}
			if recordExpired(record, now) {
				expired = append(expired, item)
			}
		case "request":
			var request storedAuthRequest
			if json.Unmarshal(item.Value, &request) != nil {
				rows.Close()
				return ErrDecrypt
			}
			saved, err := time.Parse(time.RFC3339Nano, request.SavedAt)
			if err != nil || !saved.Add(authRequestTTL).After(now) {
				expired = append(expired, item)
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	v.store.pruneCursor = last
	for _, item := range expired {
		if err = v.remove(item.Kind, item.Name); err != nil {
			return err
		}
	}
	return nil
}
