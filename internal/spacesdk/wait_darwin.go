package spacesdk

import "golang.org/x/sys/unix"

// waitExit blocks until the process exits but leaves it unreaped, so its
// process and group IDs cannot be reused yet. Darwin has no waitid in x/sys.
func waitExit(pid int) {
	kq, err := unix.Kqueue()
	if err != nil {
		return
	}
	defer unix.Close(kq)
	event := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}}
	for {
		if _, err := unix.Kevent(kq, event, event, nil); err != unix.EINTR {
			return
		}
	}
}
