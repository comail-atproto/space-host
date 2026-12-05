package oauthclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
)

// acquireWaitLimit bounds how long AcquireDoer waits for an account whose
// vault uses account locks, across the in-process lease and the
// cross-process lock together. Other vaults keep the caller's own deadline.
var acquireWaitLimit = 30 * time.Second

// accountLocker is implemented by the encrypted vault. It excludes other
// processes, such as an operator command, from one account's session.
type accountLocker interface {
	AccountLocksEnabled() bool
	LockAccount(context.Context, string) (func(), error)
}

// acquireAccountLock takes the cross-process account lock after the
// in-process lease and before any session is resumed. Stores without the
// lock, such as test stores, keep the in-process lease only.
func (m *Manager) acquireAccountLock(ctx context.Context) (func(), error) {
	locker, ok := m.app.Store.(accountLocker)
	if !ok {
		return func() {}, nil
	}
	return locker.LockAccount(ctx, m.did.String())
}

// accountWaitContext applies the wait limit only to vaults with account locks.
func (m *Manager) accountWaitContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if locker, ok := m.app.Store.(accountLocker); ok && locker.AccountLocksEnabled() {
		return context.WithTimeout(ctx, acquireWaitLimit)
	}
	return ctx, func() {}
}

// accountBusy marks a wait that ended at the limit, not at the caller's
// deadline, as a busy account.
func accountBusy(ctx context.Context, err error) error {
	if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, authvault.ErrAccountBusy) {
		return fmt.Errorf("%w: %w", authvault.ErrAccountBusy, err)
	}
	return err
}
