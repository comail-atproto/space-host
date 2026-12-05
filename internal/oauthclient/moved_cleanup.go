package oauthclient

import (
	"context"
	"sync/atomic"
)

type movedCheck func(ctx context.Context, did, origin string) bool

var movedSessionCheck atomic.Pointer[movedCheck]

// KeepSessionsOfMovedAccounts installs the check that resume runs before it
// cleans up a session that failed validation. The check returns true when the
// member's DID document no longer names origin, or when that cannot be
// confirmed; the session is then kept and the error returned. A member whose
// PDS moved keeps the only session that can still read the old mailbox. The
// broker installs it once at start; nil restores cleanup for every failure.
func KeepSessionsOfMovedAccounts(check func(ctx context.Context, did, origin string) bool) {
	if check == nil {
		movedSessionCheck.Store(nil)
		return
	}
	stored := movedCheck(check)
	movedSessionCheck.Store(&stored)
}

// MovedAccountCheckInstalled reports whether resume asks before cleanup.
func MovedAccountCheckInstalled() bool { return movedSessionCheck.Load() != nil }

func (m *Manager) keepMovedSession(ctx context.Context) bool {
	check := movedSessionCheck.Load()
	return check != nil && (*check)(ctx, m.did.String(), m.origin)
}
