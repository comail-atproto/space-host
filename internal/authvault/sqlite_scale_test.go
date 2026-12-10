package authvault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

func TestLegacyMigrationPreservesThousandAccounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	if err := writeNewKey(key); err != nil {
		t.Fatal(err)
	}
	secret, err := readKey(key)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &Store{vaultPath: path, key: secret}
	state := newDiskState()
	for i := 0; i < 1000; i++ {
		did := syntax.DID(fmt.Sprintf("did:web:synthetic-%04d.example.test", i))
		state.Sessions[sessionKey(did, "one")] = oauth.ClientSessionData{AccountDID: did, SessionID: "one", AccessToken: "synthetic-access-token"}
		state.Records[fmt.Sprintf("synthetic/%04d", i)] = newStoredRecord([]byte("synthetic-secret"), time.Time{})
	}
	if err := legacy.writeLocked(state); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if store, err := OpenWithoutMigration(path, key); store != nil || !errors.Is(err, ErrDecrypt) {
		if store != nil {
			_ = store.Close()
		}
		t.Fatalf("open legacy vault without migration: %v", err)
	}
	if _, err := os.Lstat(path + ".legacy"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("open without migration created a legacy backup: %v", err)
	}
	store, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	backup, err := os.ReadFile(path + ".legacy")
	if err != nil || !bytes.Equal(backup, before) {
		t.Fatalf("legacy backup differs: %v", err)
	}
	for i := 0; i < 1000; i++ {
		did := syntax.DID(fmt.Sprintf("did:web:synthetic-%04d.example.test", i))
		got, err := store.GetSession(t.Context(), did, "one")
		if err != nil || got.AccessToken != "synthetic-access-token" {
			t.Fatalf("migrated session %d: %v", i, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.GetRecord(t.Context(), "synthetic/0999"); err != nil {
		t.Fatal(err)
	}
}

func TestStoreSupportsTwelveThousandIndependentAccounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	store, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := 0; i < 12000; i++ {
		if err := store.SetRecord(t.Context(), fmt.Sprintf("synthetic/%05d", i), []byte("synthetic-secret"), time.Time{}); err != nil {
			t.Fatalf("account %d: %v", i, err)
		}
		if i == 9999 {
			if err = store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = Open(path, key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.GetRecord(t.Context(), "synthetic/09999"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.GetRecord(t.Context(), "synthetic/11999")
	if err != nil || string(got) != "synthetic-secret" {
		t.Fatalf("restart: %v", err)
	}
}

func TestMigrationCrashHelper(t *testing.T) {
	if os.Getenv("AUTHVAULT_MIGRATION_CHILD") != "1" {
		return
	}
	dir, stage := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
	path := filepath.Join(dir, "vault")
	key, err := readKey(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{vaultPath: path, key: key}
	state, err := store.readLocked()
	if err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(dir, ".oauth-vault-sqlite-interrupted")
	file, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	if stage == "uncommitted" {
		db, err := openDatabase(candidate, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`CREATE TABLE entries (id BLOB PRIMARY KEY, kind TEXT NOT NULL, bucket BLOB NOT NULL, value BLOB NOT NULL) WITHOUT ROWID`); err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		v := &vaultTransaction{store: store, tx: tx, ctx: t.Context()}
		if err = v.put("record", "synthetic/partial", newStoredRecord([]byte("partial"), time.Time{})); err != nil {
			t.Fatal(err)
		}
	} else {
		if err = store.buildSQLite(candidate, state); err != nil {
			t.Fatal(err)
		}
		if stage == "backup-linked" {
			if err = os.Link(path, path+".legacy"); err != nil {
				t.Fatal(err)
			}
			if err = syncDirectory(dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Exit without running Close, Rollback or cleanup, as a killed process would.
	os.Exit(77)
}

func TestMigrationCrashLeavesLegacyUsable(t *testing.T) {
	for _, stage := range []string{"uncommitted", "verified", "backup-linked"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path, keyPath := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
			if err := writeNewKey(keyPath); err != nil {
				t.Fatal(err)
			}
			key, err := readKey(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			legacy := &Store{vaultPath: path, key: key}
			state := newDiskState()
			state.Records["synthetic/retained"] = newStoredRecord([]byte("synthetic-secret"), time.Time{})
			if err = legacy.writeLocked(state); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			child := exec.Command(os.Args[0], "-test.run=^TestMigrationCrashHelper$", "--", dir, stage)
			child.Env = append(os.Environ(), "AUTHVAULT_MIGRATION_CHILD=1")
			output, err := child.CombinedOutput()
			var status *exec.ExitError
			if !errors.As(err, &status) || status.ExitCode() != 77 {
				t.Fatalf("child: %v %s", err, output)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("crash changed the old vault: %v", err)
			}
			if _, err = legacy.readLocked(); err != nil {
				t.Fatalf("older reader cannot open legacy after crash: %v", err)
			}
			recovered, err := Open(path, keyPath)
			if err != nil {
				t.Fatal(err)
			}
			defer recovered.Close()
			value, err := recovered.GetRecord(t.Context(), "synthetic/retained")
			if err != nil || string(value) != "synthetic-secret" {
				t.Fatalf("recovery: %v", err)
			}
		})
	}
}

func TestSQLiteIntegrityAndPrivateSidecars(t *testing.T) {
	for _, attack := range []string{"replace", "swap", "delete", "bucket", "manifest"} {
		t.Run(attack, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path, key := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
			store, err := Create(path, key)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			for _, name := range []string{"synthetic/one", "synthetic/two"} {
				if err = store.SetRecord(t.Context(), name, []byte("synthetic-secret"), time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			for _, suffix := range []string{"", "-wal", "-shm"} {
				if err = requirePrivateRegular(path + suffix); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(path + suffix)
				if err != nil {
					t.Fatal(err)
				}
				for _, secret := range []string{"synthetic/one", "synthetic-secret"} {
					if bytes.Contains(raw, []byte(secret)) {
						t.Fatal("plaintext in database or sidecar")
					}
				}
			}
			first, second := store.lookup("record", "synthetic/one"), store.lookup("record", "synthetic/two")
			var query string
			var args []any
			switch attack {
			case "replace":
				query = "UPDATE entries SET value=zeroblob(length(value)) WHERE id=?"
				args = []any{first}
			case "swap":
				query = "UPDATE entries SET value=(SELECT value FROM entries WHERE id=?) WHERE id=?"
				args = []any{second, first}
			case "delete":
				query = "DELETE FROM entries WHERE id=?"
				args = []any{first}
			case "bucket":
				query = "UPDATE entries SET bucket=zeroblob(32) WHERE id=?"
				args = []any{first}
			case "manifest":
				query = "UPDATE manifest SET value=zeroblob(length(value))"
			}
			if _, err = store.db.Exec(query, args...); err != nil {
				t.Fatal(err)
			}
			if attack == "replace" || attack == "swap" {
				if _, err = store.GetRecord(t.Context(), "synthetic/one"); !errors.Is(err, ErrDecrypt) {
					t.Fatalf("read accepted corrupt row: %v", err)
				}
			}
			if err = store.Close(); err != nil {
				t.Fatal(err)
			}
			if reopened, err := Open(path, key); !errors.Is(err, ErrDecrypt) {
				if reopened != nil {
					reopened.Close()
				}
				t.Fatalf("reopen accepted tampering: %v", err)
			}
		})
	}
}

func TestLiveStoreRejectsChangedPermissions(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	store, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = store.GetRecord(t.Context(), "synthetic/missing"); !errors.Is(err, ErrPermissions) {
		t.Fatalf("read ignored insecure permissions: %v", err)
	}
	if err = store.SetRecord(t.Context(), "synthetic/new", []byte("secret"), time.Time{}); !errors.Is(err, ErrPermissions) {
		t.Fatalf("write ignored insecure permissions: %v", err)
	}
}

func TestExpiredRowsAreReclaimedWithBoundedWork(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	store.now = func() time.Time { return now }
	for i := 0; i < 256; i++ {
		if err = store.CreateRecord(t.Context(), fmt.Sprintf("expired/%04d", i), []byte("synthetic-secret"), now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(2 * time.Minute)
	for i := 0; i < 64; i++ {
		if err = store.SetRecord(t.Context(), fmt.Sprintf("live/%04d", i), []byte("synthetic-secret"), time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err = store.db.QueryRow("SELECT COUNT(*) FROM entries").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 64 {
		t.Fatalf("expired rows accumulated: %d rows, want 64", count)
	}
}

func TestRecordUpdateLeavesOtherEncryptedRowsUnchanged(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.transaction(t.Context(), func(v *vaultTransaction) error {
		for i := 0; i < 12000; i++ {
			if err := v.put("record", fmt.Sprintf("synthetic/%05d", i), newStoredRecord([]byte("before"), time.Time{})); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	rows, err := store.db.Query("SELECT id,value FROM entries")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, value []byte
		if err = rows.Scan(&id, &value); err != nil {
			t.Fatal(err)
		}
		before[string(id)] = value
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if swapped, err := store.CompareAndSwapRecord(t.Context(), "synthetic/05999", []byte("before"), []byte("after"), time.Time{}); err != nil || !swapped {
		t.Fatalf("update: %v", err)
	}
	rows, err = store.db.Query("SELECT id,value FROM entries")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	changed := 0
	for rows.Next() {
		var id, value []byte
		if err = rows.Scan(&id, &value); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before[string(id)], value) {
			changed++
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if changed != 1 {
		t.Fatalf("one account update changed %d encrypted rows", changed)
	}
}

func TestMigrationRefusesRunningLegacyBroker(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, keyPath := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	if err := writeNewKey(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &Store{vaultPath: path, key: key}
	if err = legacy.writeLocked(newDiskState()); err != nil {
		t.Fatal(err)
	}
	release, err := legacy.PrepareAccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	opened, err := Open(path, keyPath)
	if opened != nil {
		opened.Close()
	}
	if err == nil {
		t.Fatal("migration changed a running older broker's store")
	}
	if _, err = legacy.readLocked(); err != nil {
		t.Fatalf("running broker lost its vault: %v", err)
	}
	release()
	opened, err = Open(path, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
}

func TestMigrationAcceptsLargeLegacySession(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, keyPath := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	if err := writeNewKey(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &Store{vaultPath: path, key: key}
	state := newDiskState()
	did := syntax.DID("did:web:synthetic.example.test")
	token := strings.Repeat("x", 9<<20)
	state.Sessions[sessionKey(did, "one")] = oauth.ClientSessionData{AccountDID: did, SessionID: "one", AccessToken: token}
	if err = legacy.writeLocked(state); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(path, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	got, err := opened.GetSession(t.Context(), did, "one")
	if err != nil || got.AccessToken != token {
		t.Fatalf("legacy session changed: %v", err)
	}
}
