package authvault

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoredLegacyVaultRejectsSQLiteJournal(t *testing.T) {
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
	if err := legacy.writeLocked(newDiskState()); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	journal := make([]byte, 4096) // A stale, inactive SQLite journal.
	if err := os.WriteFile(path+"-journal", journal, 0600); err != nil {
		t.Fatal(err)
	}
	for _, open := range []func(string, string) (*Store, error){Open, OpenWithoutMigration} {
		store, err := open(path, key)
		if store != nil {
			store.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "legacy vault has SQLite sidecars") {
			t.Errorf("open with a leftover journal: %v", err)
		}
	}
	for name, want := range map[string][]byte{path: before, path + "-journal": journal} {
		got, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s changed: %v", filepath.Base(name), err)
		}
	}
}

func TestVaultOpensShareDatabasePool(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, key := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	first, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	second, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	if first.db != second.db {
		t.Fatal("opens of the same vault use separate connection pools")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.GetRecord(t.Context(), "absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closing the first store interrupted the second: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if stats := second.db.Stats(); stats.OpenConnections != 0 {
		t.Fatalf("last close left %d SQLite connections open", stats.OpenConnections)
	}
}

func TestOpenRejectsNonRegularSQLiteSidecar(t *testing.T) {
	// Unix sockets have a short path limit, including the temporary directory.
	dir, err := os.MkdirTemp("/tmp", "vault-sidecar-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path, key := filepath.Join(dir, "vault"), filepath.Join(dir, "key")
	store, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	socket, err := net.Listen("unix", path+"-shm")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	store, err = Open(path, key)
	if store != nil {
		defer store.Close()
	}
	if !errors.Is(err, ErrPermissions) {
		t.Fatalf("open with a non-regular SQLite sidecar: %v", err)
	}
}

func TestVaultRejectsReservedKeyPathsBeforeFileAccess(t *testing.T) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".legacy"} {
		for _, operation := range []string{"create", "open"} {
			t.Run(operation+"/vault"+suffix, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "absent")
				path := filepath.Join(dir, "vault")
				// Include a redundant path component to check equivalent paths.
				key := dir + "/./vault" + suffix
				open := Open
				if operation == "create" {
					open = Create
				}
				store, err := open(path, key)
				if store != nil {
					store.Close()
				}
				if err == nil || errors.Is(err, os.ErrNotExist) {
					t.Fatalf("reserved path was not rejected before file access: %v", err)
				}
				if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("reserved path created its parent: %v", err)
				}
			})
		}
	}
}

func TestFreshVaultRejectsExistingSQLiteSidecars(t *testing.T) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		for _, kind := range []string{"file", "symlink", "directory"} {
			t.Run(suffix+"/"+kind, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Chmod(dir, 0700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "vault")
				sidecar := path + suffix
				var err error
				switch kind {
				case "file":
					err = os.WriteFile(sidecar, []byte("unrelated file"), 0600)
				case "symlink":
					err = os.Symlink("absent", sidecar)
				case "directory":
					err = os.Mkdir(sidecar, 0700)
				}
				if err != nil {
					t.Fatal(err)
				}
				before, err := os.Lstat(sidecar)
				if err != nil {
					t.Fatal(err)
				}
				store, err := Create(path, filepath.Join(dir, "key"))
				if store != nil {
					store.Close()
				}
				if err == nil {
					t.Error("accepted pre-existing SQLite sidecar")
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("published database despite sidecar: %v", err)
				}
				after, err := os.Lstat(sidecar)
				if err != nil || !os.SameFile(before, after) {
					t.Fatalf("sidecar was replaced: %v", err)
				}
				if kind == "file" {
					value, err := os.ReadFile(sidecar)
					if err != nil || string(value) != "unrelated file" {
						t.Fatalf("sidecar contents changed: %q, %v", value, err)
					}
				}
			})
		}
	}
}

func TestLegacyMigrationValidatesExistingBackup(t *testing.T) {
	for _, kind := range []string{"symlink", "dangling-symlink", "directory", "copy", "public-hard-link", "hard-link"} {
		t.Run(kind, func(t *testing.T) {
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
			if err := legacy.writeLocked(newDiskState()); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			original, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			backup := path + ".legacy"
			switch kind {
			case "symlink":
				err = os.Symlink(path, backup)
			case "dangling-symlink":
				err = os.Symlink("absent", backup)
			case "directory":
				err = os.Mkdir(backup, 0700)
			case "copy":
				err = os.WriteFile(backup, before, 0600)
			case "public-hard-link", "hard-link":
				err = os.Link(path, backup)
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind == "public-hard-link" {
				if err := os.Chmod(backup, 0644); err != nil {
					t.Fatal(err)
				}
			}
			store, err := Open(path, key)
			if store != nil {
				store.Close()
			}
			if kind == "hard-link" {
				if err != nil {
					t.Fatalf("rejected private hard-link backup: %v", err)
				}
				info, err := os.Lstat(backup)
				if err != nil || !os.SameFile(original, info) {
					t.Fatalf("backup no longer names the legacy inode: %v", err)
				}
			} else if err == nil {
				t.Error("accepted invalid legacy backup")
			}
			retained := path
			if kind == "hard-link" {
				retained = backup
			}
			after, err := os.ReadFile(retained)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("legacy bytes were not preserved: %v", err)
			}
		})
	}
}
