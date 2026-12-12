//go:build linux

package warmcache

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSealedStore(t *testing.T) {
	data, _ := Encode([]byte(`[]`))
	f, err := sealedFile(data)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("memfd is writable")
	}
	if err := f.Truncate(0); err == nil {
		t.Fatal("memfd is resizable")
	}
	if got, err := readFile(f); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("sealed read: %v", err)
	}
	plain, err := os.CreateTemp(t.TempDir(), "ordinary")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if _, err := readFile(plain); err == nil {
		t.Fatal("accepted ordinary file")
	}
}

func TestPeerTransferWhileActive(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := Encode([]byte(`[]`))
	closePeer, err := Serve(filepath.Join(dir, "primary"), func() ([]byte, error) { return data, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer closePeer()
	for range 2 {
		got, err := Pull(filepath.Join(dir, "primary"))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("handoff: %v", err)
		}
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Pull(filepath.Join(dir, "primary")); err == nil {
		t.Fatal("accepted public directory")
	}
}

func TestFDStoreNotification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetReadDeadline(time.Now().Add(5 * time.Second))
	t.Setenv("NOTIFY_SOCKET", path)
	data, _ := Encode([]byte(`[]`))
	if err := Save(data); err != nil {
		t.Fatal(err)
	}
	message, rights := make([]byte, 128), make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := listener.ReadMsgUnix(message, rights)
	if err != nil || string(message[:n]) != "FDSTOREREMOVE=1\nFDNAME=comail-warmcache" || oobn != 0 {
		t.Fatalf("old generation was not removed first: %q %v", message[:n], err)
	}
	n, oobn, _, _, err = listener.ReadMsgUnix(message, rights)
	if err != nil {
		t.Fatal(err)
	}
	if string(message[:n]) != "FDSTORE=1\nFDNAME=comail-warmcache\nFDPOLL=0" {
		t.Fatalf("notification: %q", message[:n])
	}
	msgs, err := unix.ParseSocketControlMessage(rights[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("rights: %v", err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("fd: %v", err)
	}
	f := os.NewFile(uintptr(fds[0]), "test")
	defer f.Close()
	if _, err := readFile(f); err != nil {
		t.Fatal(err)
	}
}

func TestInheritedStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	data, _ := Encode([]byte(`[]`))
	f, err := sealedFile(data)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestInheritedStoreHelper$")
	cmd.Env = append(os.Environ(), "WARM_CACHE_HELPER=1", "NOTIFY_SOCKET="+path)
	cmd.ExtraFiles = []*os.File{f}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restore subprocess: %s %v", output, err)
	}
	// A second crash before the next save must still inherit this generation.
	listener.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, err := listener.Read(make([]byte, 128)); err == nil {
		t.Fatal("restore removed the stored generation before replacing it")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
}

func TestInheritedStoreHelper(t *testing.T) {
	if os.Getenv("WARM_CACHE_HELPER") != "1" {
		t.Skip("subprocess only")
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", fdName)
	data, err := Restore()
	if err != nil || len(data) == 0 {
		t.Fatalf("inherited cache: %v", err)
	}
	if os.Getenv("LISTEN_PID") != "" {
		t.Fatal("retained activation environment")
	}
	if _, err := unix.FcntlInt(3, unix.F_GETFD, 0); err == nil {
		t.Fatal("inherited fd was not closed")
	}
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	if dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || dumpable != 0 {
		t.Fatal("process is dumpable")
	}
}

// systemd puts a DynamicUser unit's preserved runtime directory under
// /run/private and leaves a symlink. The check must judge the real directory
// and hand back a path inside it.
func TestPrivateDirectoryFollowsRuntimeSymlink(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "private", "cache")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "cache")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	resolvedDir, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := privateDirectory(filepath.Join(link, "primary.sock"))
	if err != nil || got != filepath.Join(resolvedDir, "primary.sock") {
		t.Fatalf("resolved path = %q, %v", got, err)
	}
	if err := os.Chmod(realDir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := privateDirectory(filepath.Join(link, "primary.sock")); err == nil {
		t.Fatal("accepted a symlink to a directory other users can read")
	}
	if _, err := privateDirectory(filepath.Join(root, "missing", "primary.sock")); err == nil {
		t.Fatal("accepted a missing directory")
	}
}

// A symlink swapped after validation must not redirect cleanup or binding.
func TestServeUsesTheValidatedDirectory(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "private", "cache")
	other := filepath.Join(root, "other")
	for _, dir := range []string{realDir, other} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	victim := filepath.Join(other, "primary.sock")
	if err := os.WriteFile(victim, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "cache")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	validated, err := privateDirectory(filepath.Join(link, "primary.sock"))
	if err != nil {
		t.Fatal(err)
	}
	// Swap the symlink as another local user could between check and use.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(validated) == other {
		t.Fatal("validated path follows the swapped symlink")
	}
	stop, err := Serve(validated, func() ([]byte, error) { return Encode([]byte("[]")) })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if data, err := os.ReadFile(victim); err != nil || string(data) != "keep" {
		t.Fatalf("file in the swapped directory was touched: %q %v", data, err)
	}
}
