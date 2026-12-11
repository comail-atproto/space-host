package spacesdk

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	maxLeaseCalls = 16
	leaseTimeout  = 15 * time.Second
)

type leaseKey struct{}
type leasedCall struct {
	worker *sdkWorker
	cancel context.CancelFunc
}
type isolateLease struct {
	mu          sync.Mutex
	closing     atomic.Bool
	active      atomic.Pointer[leasedCall]
	ctx         context.Context
	cancel      context.CancelFunc
	stop        func() bool
	timer       *time.Timer
	deadline    time.Time
	repo, space string
	pool        *workerPool
	worker      *sdkWorker
	binding     [32]byte
	calls       int
	ended       bool
}

// WithLease scopes SDK reuse to one operation on an already selected member's
// repository and space. Always defer close. Never put this context in a cache
// or pass it to another operation. Credentials and targets are checked per call.
// Reuse stops after 15 seconds or 16 calls; cleanup has one more second.
// Queue admission keeps its own deadline. Calls after close use fresh isolates.
func WithLease(ctx context.Context, repo, space string) (context.Context, func()) {
	timed, cancel := context.WithCancel(ctx)
	l := &isolateLease{ctx: timed, cancel: cancel, repo: repo, space: spaceuri.Wire(space)}
	l.mu.Lock()
	l.stop = context.AfterFunc(timed, func() { l.close(false) })
	l.mu.Unlock()
	return context.WithValue(ctx, leaseKey{}, l), func() { l.close(true) }
}

func (l *isolateLease) close(healthy bool) {
	l.closing.Store(true)
	if call := l.active.Load(); call != nil {
		call.cancel()
		if call.worker != nil {
			call.worker.kill()
		}
		healthy = false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.finish(healthy)
}

// finish runs under mu. Only the manager survives a successful lease: its end
// frame is emitted after terminating the isolate, before the pool can reuse it.
func (l *isolateLease) finish(healthy bool) {
	if l.ended {
		return
	}
	l.ended = true
	if l.stop != nil {
		l.stop()
	}
	if l.timer != nil {
		l.timer.Stop()
	}
	if l.worker != nil {
		l.pool.release(l.worker, healthy && l.ctx.Err() == nil && l.worker.endLease() == nil)
		l.worker = nil
	}
	l.cancel()
}

func endFailedLease(ctx context.Context) {
	if l, ok := ctx.Value(leaseKey{}).(*isolateLease); ok {
		l.close(false)
	}
}

// reserveCall serializes calls in a lease, including their HTTP exchanges.
// Unknown or changed credentials force a fresh isolate before inputs are sent.
func reserveCall(ctx context.Context, header []byte, paired bool) (context.Context, *sdkWorker, func(bool), error) {
	l, _ := ctx.Value(leaseKey{}).(*isolateLease)
	if l == nil {
		return reserveFreshCall(ctx, paired)
	}
	l.mu.Lock()
	if l.ended {
		l.mu.Unlock()
		return reserveFreshCall(ctx, paired)
	}
	if l.closing.Load() || ctx.Err() != nil || l.ctx.Err() != nil || (!l.deadline.IsZero() && !time.Now().Before(l.deadline)) {
		l.finish(false)
		l.mu.Unlock()
		return ctx, nil, nil, ErrVerification
	}
	var call struct {
		Input map[string]json.RawMessage `json:"input"`
	}
	err := json.Unmarshal(header, &call)
	fields := call.Input
	text := func(k string) string { var s string; _ = json.Unmarshal(fields[k], &s); return s }
	if err != nil || l.repo == "" || l.space == "" ||
		(text("repo") != "" && text("repo") != l.repo) ||
		(text("audience") != "" && text("audience") != l.repo) ||
		(text("space") != "" && text("space") != l.space) {
		l.finish(false)
		l.mu.Unlock()
		return ctx, nil, nil, ErrVerification
	}
	// Unpaired verification has no credential identity; it gets a fresh isolate.
	if text("token") == "" {
		l.finish(true)
		l.mu.Unlock()
		return reserveFreshCall(ctx, paired)
	}
	identity, _ := json.Marshal([]string{text("token"), text("key"), text("keyID")})
	binding := sha256.Sum256(identity)
	if l.worker != nil && binding != l.binding {
		if err := l.worker.endLease(); err != nil {
			l.finish(false)
			l.mu.Unlock()
			return ctx, nil, nil, ErrVerification
		}
	}
	callCtx, cancel := context.WithCancel(ctx)
	l.active.Store(&leasedCall{cancel: cancel})
	if l.closing.Load() {
		cancel()
	}
	if l.worker == nil {
		l.pool = defaultPool()
		l.worker, err = l.pool.acquire(callCtx, paired)
		if err != nil {
			cancel()
			l.active.Store(nil)
			l.finish(false)
			l.mu.Unlock()
			return ctx, nil, nil, err
		}
	} else {
		capacityReusedCall(ctx)
	}
	if l.deadline.IsZero() {
		l.deadline = time.Now().Add(leaseTimeout)
		l.timer = time.AfterFunc(leaseTimeout, func() { l.close(false) })
	}
	callCtx, timedCancel := context.WithDeadline(callCtx, l.deadline)
	queueCancel := cancel
	cancel = func() { timedCancel(); queueCancel() }
	l.binding = binding
	l.worker.leased = true
	l.calls++
	l.active.Store(&leasedCall{worker: l.worker, cancel: cancel})
	if l.closing.Load() {
		cancel()
		l.worker.kill()
	}
	return callCtx, l.worker, func(healthy bool) {
		cancel()
		l.active.Store(nil)
		healthy = healthy && !l.closing.Load()
		if !healthy || l.calls >= maxLeaseCalls {
			l.finish(healthy)
		}
		l.mu.Unlock()
	}, nil
}

func reserveFreshCall(ctx context.Context, paired bool) (context.Context, *sdkWorker, func(bool), error) {
	p := defaultPool()
	w, err := p.acquire(ctx, paired)
	if err != nil {
		return ctx, nil, nil, err
	}
	return ctx, w, func(healthy bool) { p.release(w, healthy) }, nil
}

func (w *sdkWorker) endLease() error {
	// Bound cleanup even if an isolate or its manager no longer answers.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, w.kill)
	err := w.startFrame('<', nil)
	if err == nil {
		err = w.finish()
	}
	if !stop() || ctx.Err() != nil {
		return ErrVerification
	}
	w.leased = false
	w.leaseKey = nil
	w.leaseCalls = 0
	return err
}
