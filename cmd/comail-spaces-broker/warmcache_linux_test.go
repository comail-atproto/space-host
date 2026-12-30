//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
	"golang.org/x/sys/unix"
)

// Model FileDescriptorStoreMax=1, retain its descriptor across SIGKILL, and
// hand it to a fresh process through the real LISTEN_FDS restore path.
func TestPeriodicWarmCacheSurvivesKill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetReadDeadline(time.Now().Add(10 * time.Second))
	child := exec.Command(os.Args[0], "-test.run=^TestPeriodicWarmCacheProcess$")
	child.Env = append(os.Environ(), "CRASHWARM_PROCESS=save", "NOTIFY_SOCKET="+path)
	var output bytes.Buffer
	child.Stdout, child.Stderr = &output, &output
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Process.Kill(); child.Wait() })
	var stored *os.File
	defer func() {
		if stored != nil {
			stored.Close()
		}
	}()
	for range 2 {
		stored = receiveWarmCacheStore(t, listener, stored)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("save process exited without being killed")
	}
	restarted := exec.Command(os.Args[0], "-test.run=^TestPeriodicWarmCacheProcess$")
	restarted.Env = append(os.Environ(), "CRASHWARM_PROCESS=restore", "NOTIFY_SOCKET=")
	restarted.ExtraFiles = []*os.File{stored}
	if got, err := restarted.CombinedOutput(); err != nil {
		t.Fatalf("restore after SIGKILL: %s %v; save process: %s", got, err, output.Bytes())
	}
}

func TestRestoredWarmCacheSurvivesQuietSaveAndKill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetReadDeadline(time.Now().Add(10 * time.Second))
	t.Setenv("NOTIFY_SOCKET", path)
	empty, err := warmcache.Encode([]byte(`[]`))
	if err != nil {
		t.Fatal(err)
	}
	summaries, err := warmcache.Encode([]byte(fmt.Sprintf(`[{"LastVerified":%q,"Reader":"did:example:quiet-restart","CID":"synthetic-blob","SHA256":"synthetic-digest","Size":12,"Summary":{"Subject":"Quiet restart"},"Versions":[["synthetic-message","synthetic-source"]]}]`, time.Now().UTC().Format(time.RFC3339Nano))))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(warmHints{empty, summaries})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := warmcache.Encode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := warmcache.Save(seed); err != nil {
		t.Fatal(err)
	}
	// Each Save sends removal and addition. Keep only the one stored FD.
	var stored *os.File
	defer func() {
		if stored != nil {
			stored.Close()
		}
	}()
	stored = receiveWarmCacheStore(t, listener, stored)
	socketDir := t.TempDir()
	if err := os.Chmod(socketDir, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestPeriodicWarmCacheProcess$")
	child.Env = append(os.Environ(), "CRASHWARM_PROCESS=quiet", "COMAIL_WARM_CACHE_INTERVAL=20ms", "COMAIL_WARM_CACHE_SOCKET="+filepath.Join(socketDir, "warm.sock"), "COMAIL_WARM_CACHE_PEER=")
	child.ExtraFiles = []*os.File{stored}
	var output bytes.Buffer
	child.Stdout, child.Stderr = &output, &output
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Process.Kill(); child.Wait() })
	stored = receiveWarmCacheStore(t, listener, stored)
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("quiet process exited without being killed")
	}
	restarted := exec.Command(os.Args[0], "-test.run=^TestPeriodicWarmCacheProcess$")
	restarted.Env = append(os.Environ(), "CRASHWARM_PROCESS=restore-hints", "NOTIFY_SOCKET=")
	restarted.ExtraFiles = []*os.File{stored}
	if got, err := restarted.CombinedOutput(); err != nil {
		t.Fatalf("restore after quiet save and SIGKILL: %s %v; quiet process: %s", got, err, output.Bytes())
	}
}

func receiveWarmCacheStore(t *testing.T, listener *net.UnixConn, stored *os.File) *os.File {
	t.Helper()
	for {
		message, rights := make([]byte, 128), make([]byte, unix.CmsgSpace(4))
		n, oobn, flags, _, err := listener.ReadMsgUnix(message, rights)
		if err != nil || flags&unix.MSG_CTRUNC != 0 {
			t.Fatalf("notification: %v (flags %d)", err, flags)
		}
		if string(message[:n]) == "FDSTOREREMOVE=1\nFDNAME=comail-warmcache" && oobn == 0 {
			if stored != nil {
				stored.Close()
				stored = nil
			}
			continue
		}
		msgs, err := unix.ParseSocketControlMessage(rights[:oobn])
		if err != nil || len(msgs) != 1 {
			t.Fatalf("descriptor rights: %v", err)
		}
		fds, err := unix.ParseUnixRights(&msgs[0])
		if err != nil || len(fds) != 1 {
			t.Fatalf("descriptor: %v", err)
		}
		incoming := os.NewFile(uintptr(fds[0]), "stored")
		if stored != nil {
			incoming.Close()
			t.Fatal("new generation exceeded the one-descriptor limit")
		}
		return incoming
	}
}

func TestPeriodicWarmCacheProcess(t *testing.T) {
	switch os.Getenv("CRASHWARM_PROCESS") {
	case "quiet", "restore-hints":
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		t.Setenv("LISTEN_FDS", "1")
		t.Setenv("LISTEN_FDNAMES", "comail-warmcache")
		if os.Getenv("CRASHWARM_PROCESS") == "quiet" {
			startWarmCache() // SIGKILL must bypass the shutdown save.
			time.Sleep(20 * time.Second)
			t.Fatal("process was not killed")
		}
		data, err := warmcache.Restore()
		if err != nil {
			t.Fatal(err)
		}
		if err := importWarmHints(data); err != nil {
			t.Fatal(err)
		}
		data, err = exportWarmHints()
		if err == nil {
			data, err = warmcache.Decode(data)
		}
		if err != nil || !bytes.Contains(data, []byte("did:example:quiet-restart")) {
			t.Fatalf("lost restored hints after quiet periodic save: %v", err)
		}
	case "save":
		revision := 0
		stop := startPeriodicWarmCache(200*time.Millisecond, func() ([]byte, error) {
			revision++
			return warmcache.Encode([]byte(fmt.Sprintf(`{"revision":%d}`, revision)))
		}, warmcache.Save)
		defer stop()
		time.Sleep(20 * time.Second)
		t.Fatal("process was not killed")
	case "restore":
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		t.Setenv("LISTEN_FDS", "1")
		t.Setenv("LISTEN_FDNAMES", "comail-warmcache")
		data, err := warmcache.Restore()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := warmcache.Decode(data)
		if err != nil || string(decoded) != `{"revision":2}` {
			t.Fatalf("last periodic copy: %q %v", decoded, err)
		}
	default:
		t.Skip("subprocess only")
	}
}
