package spacesdk

import "golang.org/x/sys/unix"

// waitExit blocks until the process exits but leaves it unreaped, so its
// process and group IDs cannot be reused yet.
func waitExit(pid int) {
	var info unix.Siginfo
	for unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil) == unix.EINTR {
	}
}
