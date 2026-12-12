//go:build linux

package warmcache

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const fdName = "comail-warmcache"
const seals = unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE

var saveMu sync.Mutex

// Harden denies same-UID ptrace and /proc/PID/fd access. Root and processes
// already holding a transferred descriptor remain trusted.
func Harden() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }

func sealedFile(data []byte) (*os.File, error) {
	if len(data) > MaxBytes {
		return nil, ErrInvalid
	}
	fd, err := unix.MemfdCreate(fdName, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), fdName)
	if err = f.Chmod(0); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func readFile(f *os.File) ([]byte, error) {
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0 || stat.Size() < 1 || stat.Size() > MaxBytes {
		return nil, ErrInvalid
	}
	actual, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || actual&seals != seals {
		return nil, ErrInvalid
	}
	data := make([]byte, int(stat.Size()))
	if _, err := f.ReadAt(data, 0); err != nil {
		return nil, err
	}
	if _, err := Decode(data); err != nil {
		return nil, err
	}
	return data, nil
}

// Restore implements sd_listen_fds_with_names for this one named store. The
// descriptors are never inherited by Node workers. Keep systemd's copy until
// Save replaces it, so another crash during startup can restore it again.
func Restore() ([]byte, error) {
	pid, _ := strconv.Atoi(os.Getenv("LISTEN_PID"))
	count, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	for _, key := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PIDFDID"} {
		os.Unsetenv(key)
	}
	if pid != os.Getpid() || count < 1 || count > 16 || len(names) != count {
		return nil, nil
	}
	var data []byte
	var result error
	for i, name := range names {
		fd := i + 3
		unix.CloseOnExec(fd)
		if name != fdName {
			continue
		}
		f := os.NewFile(uintptr(fd), fdName)
		data, result = readFile(f)
		f.Close()
	}
	return data, result
}

// Save uses the documented sd_pid_notify_with_fds protocol. There is no
// sd_notify dependency in the broker. FDPOLL=0 retains regular memfds.
func Save(data []byte) error {
	saveMu.Lock()
	defer saveMu.Unlock()
	f, err := sealedFile(data)
	if err != nil {
		return err
	}
	defer f.Close()
	// Prepare and seal before removing the old generation. Systemd has no
	// atomic replacement with a one-FD limit; queue removal and addition on
	// the same socket in order. Never combine them: removal takes precedence.
	return notify([]string{
		"FDSTOREREMOVE=1\nFDNAME=" + fdName,
		"FDSTORE=1\nFDNAME=" + fdName + "\nFDPOLL=0",
	}, f)
}

func notify(messages []string, f *os.File) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	for i, message := range messages {
		var rights []byte
		if f != nil && i == len(messages)-1 {
			rights = unix.UnixRights(int(f.Fd()))
		}
		var sendErr error
		err = raw.Write(func(fd uintptr) bool {
			_, sendErr = unix.SendmsgN(int(fd), []byte(message), rights, nil, 0)
			return sendErr != unix.EAGAIN && sendErr != unix.EWOULDBLOCK
		})
		if err != nil {
			return err
		}
		if sendErr != nil {
			return sendErr
		}
	}
	return nil
}

// privateDirectory returns the socket path inside its resolved directory.
// systemd puts a DynamicUser unit's preserved RuntimeDirectory under
// /run/private and leaves a symlink at the public name. Callers must use the
// returned path for every later step, so a symlink replaced after this check
// cannot point removal or binding at another directory.
func privateDirectory(path string) (string, error) {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", ErrInvalid
	}
	var raw unix.Stat_t
	if unix.Lstat(dir, &raw) != nil || raw.Mode&unix.S_IFMT != unix.S_IFDIR ||
		raw.Mode&0777 != 0700 || raw.Uid != uint32(os.Geteuid()) {
		return "", ErrInvalid
	}
	return filepath.Join(dir, filepath.Base(path)), nil
}

func sameUser(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	valid := false
	err = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		valid = err == nil && cred.Uid == uint32(os.Geteuid())
	})
	return err == nil && valid
}

func Pull(path string) ([]byte, error) {
	path, err := privateDirectory(path)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	u := conn.(*net.UnixConn)
	if !sameUser(u) {
		return nil, ErrInvalid
	}
	u.SetReadDeadline(time.Now().Add(15 * time.Second))
	message, rights := make([]byte, 1), make([]byte, unix.CmsgSpace(4*16))
	raw, err := u.SyscallConn()
	if err != nil {
		return nil, err
	}
	var n, oobn, flags int
	var receiveErr error
	err = raw.Read(func(fd uintptr) bool {
		n, oobn, flags, _, receiveErr = unix.Recvmsg(int(fd), message, rights, unix.MSG_CMSG_CLOEXEC)
		return receiveErr != unix.EAGAIN && receiveErr != unix.EWOULDBLOCK
	})
	if err != nil {
		return nil, err
	}
	if receiveErr != nil {
		return nil, receiveErr
	}
	msgs, err := unix.ParseSocketControlMessage(rights[:oobn])
	if err != nil {
		return nil, ErrInvalid
	}
	var fds []int
	for _, msg := range msgs {
		got, err := unix.ParseUnixRights(&msg)
		if err != nil {
			continue
		}
		fds = append(fds, got...)
	}
	defer func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}()
	if n != 1 || message[0] != 1 || flags&unix.MSG_CTRUNC != 0 || len(fds) != 1 {
		return nil, ErrInvalid
	}
	unix.CloseOnExec(fds[0])
	// Dup gives os.File sole ownership without racing the deferred fd cleanup.
	fd, err := unix.FcntlInt(uintptr(fds[0]), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), fdName)
	defer f.Close()
	return readFile(f)
}

// Serve transfers a fresh sealed memfd while the active broker keeps serving.
// One export runs at a time, so a reconnect burst cannot multiply its memory.
func Serve(path string, export func() ([]byte, error)) (func(), error) {
	path, err := privateDirectory(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil, ErrInvalid
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			if sameUser(conn) {
				if data, err := export(); err == nil {
					if f, err := sealedFile(data); err == nil {
						conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
						conn.WriteMsgUnix([]byte{1}, unix.UnixRights(int(f.Fd())), nil)
						f.Close()
					}
				}
			}
			conn.Close()
		}
	}()
	return func() { listener.Close(); <-done }, nil
}
