//go:build capacity && linux

package authorityv3

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
	"golang.org/x/sys/unix"
)

// Like receiveWarmCacheStore in the command's Linux tests, this receiver enforces
// FileDescriptorStoreMax=1. It keeps running while the HTTP workload is active.
type capacityFDStore struct {
	conn     *net.UnixConn
	path     string
	done     chan struct{}
	barrier  chan struct{}
	mu       sync.Mutex
	stored   *os.File
	received time.Time
	err      error
}

func capacityNewFDStore(t testing.TB) *capacityFDStore {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	s := &capacityFDStore{conn: conn, path: path, done: make(chan struct{}), barrier: make(chan struct{}, 1)}
	go s.receive()
	t.Cleanup(func() {
		conn.Close()
		<-s.done
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.stored != nil {
			s.stored.Close()
		}
		if s.err != nil {
			t.Error(s.err)
		}
	})
	return s
}

func (s *capacityFDStore) receive() {
	defer close(s.done)
	for {
		message, rights := make([]byte, 256), make([]byte, unix.CmsgSpace(4*16))
		n, oobn, flags, _, err := s.conn.ReadMsgUnix(message, rights)
		if err != nil {
			return
		}
		s.mu.Lock()
		err = s.accept(string(message[:n]), rights[:oobn], flags)
		if err != nil && s.err == nil {
			s.err = err
		}
		s.mu.Unlock()
	}
}

func (s *capacityFDStore) accept(message string, rights []byte, flags int) error {
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	msgs, err := unix.ParseSocketControlMessage(rights)
	if err != nil {
		return err
	}
	for _, msg := range msgs {
		fds, err := unix.ParseUnixRights(&msg)
		if err != nil {
			return err
		}
		for _, fd := range fds {
			unix.CloseOnExec(fd)
			files = append(files, os.NewFile(uintptr(fd), "stored"))
		}
	}
	if flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
		return fmt.Errorf("truncated FDSTORE notification")
	}
	switch message {
	case "capacity-barrier":
		if len(files) != 0 {
			return fmt.Errorf("barrier contained descriptors")
		}
		s.barrier <- struct{}{}
	case "FDSTOREREMOVE=1\nFDNAME=comail-warmcache":
		if len(files) != 0 {
			return fmt.Errorf("removal contained descriptors")
		}
		if s.stored != nil {
			s.stored.Close()
			s.stored = nil
		}
	case "FDSTORE=1\nFDNAME=comail-warmcache\nFDPOLL=0":
		if len(files) != 1 || s.stored != nil {
			return fmt.Errorf("FDSTORE exceeded one-descriptor limit")
		}
		seals, err := unix.FcntlInt(files[0].Fd(), unix.F_GET_SEALS, 0)
		required := unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
		if err != nil || seals&required != required {
			return fmt.Errorf("FDSTORE is not sealed")
		}
		s.stored, s.received = files[0], time.Now()
		files = nil
	default:
		return fmt.Errorf("unexpected capacity notification")
	}
	return nil
}

// After the killed process exits, consume all prior notifications before
// recording absence or passing the last completed generation.
func (s *capacityFDStore) sync(t testing.TB) {
	t.Helper()
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: s.path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write([]byte("capacity-barrier"))
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.barrier:
	case <-time.After(5 * time.Second):
		t.Fatal("FDSTORE receiver did not drain")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		t.Fatal(s.err)
	}
}

func (s *capacityFDStore) copyAt(at time.Time) (bool, *float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stored == nil {
		return false, nil
	}
	age := max(0, at.Sub(s.received).Seconds())
	return true, &age
}

func (s *capacityFDStore) configure(t testing.TB, cmd *exec.Cmd, inherit bool) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd.Env = append(cmd.Env, "NOTIFY_SOCKET="+s.path, "LISTEN_PID=", "LISTEN_FDS=", "LISTEN_FDNAMES=", "COMAIL_CAPACITY_INHERITED=")
	if inherit && s.stored != nil {
		cmd.ExtraFiles = []*os.File{s.stored}
		cmd.Env = append(cmd.Env, "COMAIL_CAPACITY_INHERITED=1", "LISTEN_FDS=1", "LISTEN_FDNAMES=comail-warmcache")
	}
}

func (s *capacityFDStore) hintCount(t testing.TB) int {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stored == nil {
		return 0
	}
	stat, err := s.stored.Stat()
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, stat.Size())
	if _, err := s.stored.ReadAt(data, 0); err != nil {
		t.Fatal(err)
	}
	hints, err := capacityDecodeWarmHints(data)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, section := range []json.RawMessage{hints.Snapshots, hints.Summaries} {
		raw, err := warmcache.Decode(section)
		if err != nil {
			t.Fatal(err)
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatal(err)
		}
		count += len(entries)
	}
	return count
}

func capacityProcessGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func (p *capacityProcess) kill(t testing.TB) capacityBrokerSummary {
	t.Helper()
	// Model a service cgroup kill so SDK children cannot survive as orphan workers.
	if err := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	err := p.cmd.Wait()
	exit, ok := err.(*exec.ExitError)
	if !ok || !exit.Sys().(syscall.WaitStatus).Signaled() || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("broker did not exit with SIGKILL: %v", err)
	}
	usage := exit.SysUsage().(*syscall.Rusage)
	return capacityBrokerSummary{Killed: true, SelfPeakRSS: capacityRSSBytes(usage.Maxrss), SelfCPU: exit.UserTime().Seconds() + exit.SystemTime().Seconds()}
}
