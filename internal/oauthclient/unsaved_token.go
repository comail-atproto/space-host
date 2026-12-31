package oauthclient

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
)

const (
	// A refresh and its save have limits of their own: once the auth server has
	// replaced the one-use refresh token, only the reply holds the new one.
	refreshLimit     = 20 * time.Second
	refreshSaveLimit = 5 * time.Second
	// RefreshStopLimit is the longest that one refresh and its save can take.
	RefreshStopLimit = refreshLimit + refreshSaveLimit
)

// unsavedSession is a refreshed session that the store did not take. The store
// still holds one of the replaced refresh tokens, which the server refuses.
type unsavedSession struct {
	replaced []string
	data     oauth.ClientSessionData
}

func (m *Manager) saveSession(ctx context.Context, data oauth.ClientSessionData) error {
	if err := m.app.Store.SaveSession(ctx, data); err != nil {
		return err
	}
	m.forgetUnsaved(data.SessionID)
	return nil
}

// keepUnsaved holds a refreshed session in memory until a save succeeds.
func (m *Manager) keepUnsaved(replaced string, data oauth.ClientSessionData) {
	slog.Warn("a refreshed sign-in could not be saved; it stays in memory until the next use saves it")
	m.unsavedMu.Lock()
	defer m.unsavedMu.Unlock()
	if m.unsaved == nil {
		m.unsaved = map[string]unsavedSession{}
	}
	// The store can miss more than one refresh, or take a save it reported as failed.
	m.unsaved[data.SessionID] = unsavedSession{replaced: append(m.unsaved[data.SessionID].replaced, replaced), data: data}
}

func (m *Manager) forgetUnsaved(sessionID string) {
	m.unsavedMu.Lock()
	defer m.unsavedMu.Unlock()
	delete(m.unsaved, sessionID)
}

// restoreUnsaved puts a kept session in place of the stored copy it replaces
// and tries to save it again. A stored copy that has changed since then wins.
func (m *Manager) restoreUnsaved(ctx context.Context, stored *oauth.ClientSessionData) {
	m.unsavedMu.Lock()
	kept, ok := m.unsaved[stored.SessionID]
	m.unsavedMu.Unlock()
	if !ok {
		return
	}
	if !slices.Contains(kept.replaced, stored.RefreshToken) {
		m.forgetUnsaved(stored.SessionID)
		return
	}
	*stored = kept.data
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshSaveLimit)
	defer cancel()
	_ = m.saveSession(saveCtx, kept.data)
}

// runningRefreshes lets the process wait for refreshes before it exits.
var runningRefreshes struct {
	sync.Mutex
	count int
	idle  chan struct{}
}

func beginRefresh() (end func()) {
	runningRefreshes.Lock()
	defer runningRefreshes.Unlock()
	if runningRefreshes.count == 0 {
		runningRefreshes.idle = make(chan struct{})
	}
	runningRefreshes.count++
	return func() {
		runningRefreshes.Lock()
		defer runningRefreshes.Unlock()
		runningRefreshes.count--
		if runningRefreshes.count == 0 {
			close(runningRefreshes.idle)
		}
	}
}

// WaitForRefreshes returns when no token refresh is running, or when ctx ends.
// Call it before the process exits, after its callers have been stopped.
func WaitForRefreshes(ctx context.Context) error {
	for {
		runningRefreshes.Lock()
		count, idle := runningRefreshes.count, runningRefreshes.idle
		runningRefreshes.Unlock()
		if count == 0 {
			return nil
		}
		select {
		case <-idle:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
