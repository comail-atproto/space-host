package spacesdk

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

type Class string

const (
	Interactive                Class = "interactive"
	Background                 Class = "background"
	Delivery                   Class = "delivery"
	backgroundQueueWaitBudget        = 250 * time.Millisecond
	interactiveQueueWaitBudget       = time.Second
)

var ErrBusy = errors.New("spacesdk: worker capacity unavailable")

type admissionKey struct{}
type admission struct {
	class Class
	shed  atomic.Bool
}

func WithClass(ctx context.Context, class Class) context.Context {
	if class != Background && class != Delivery {
		class = Interactive
	}
	return context.WithValue(ctx, admissionKey{}, &admission{class: class})
}

// WorkClass returns the scheduling class attached to ctx, defaulting to Interactive.
func WorkClass(ctx context.Context) Class {
	if a, ok := ctx.Value(admissionKey{}).(*admission); ok {
		return a.class
	}
	return Interactive
}

// AdmissionHandler keeps overload separate from sanitized verification errors.
// Earlier SDK calls in the same HTTP request may already have completed.
func AdmissionHandler(class Class, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithClass(r.Context(), class)
		next.ServeHTTP(&admissionWriter{ResponseWriter: w, ctx: ctx}, r.WithContext(ctx))
	})
}

type admissionWriter struct {
	http.ResponseWriter
	ctx context.Context
}

func (w *admissionWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *admissionWriter) WriteHeader(status int) {
	if a, ok := w.ctx.Value(admissionKey{}).(*admission); ok && a.shed.Load() && status >= 400 {
		status = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", strconv.Itoa(1+rand.IntN(2)))
	}
	w.ResponseWriter.WriteHeader(status)
}

type QueueObserver func(Class, time.Duration, bool)
type queueObserverKey struct{}

func WithQueueObserver(ctx context.Context, observe QueueObserver) context.Context {
	return context.WithValue(ctx, queueObserverKey{}, observe)
}

type waiter struct {
	class    Class
	ready    chan struct{}
	admitted bool
}

func (p *workerPool) reserve(ctx context.Context) (err error) {
	class := WorkClass(ctx)
	start := time.Now()
	defer func() {
		if observe, ok := ctx.Value(queueObserverKey{}).(QueueObserver); ok && observe != nil {
			observe(class, time.Since(start), errors.Is(err, ErrBusy))
		}
	}()
	if ctx.Err() != nil {
		return ErrVerification
	}
	a, _ := ctx.Value(admissionKey{}).(*admission)
	if a != nil && a.shed.Load() {
		return ErrBusy
	}
	entry := &waiter{class: class, ready: make(chan struct{})}
	p.mu.Lock()
	p.waiters = append(p.waiters, entry)
	p.dispatch()
	p.mu.Unlock()
	var timeout <-chan time.Time
	if class != Delivery && a != nil {
		timer := time.NewTimer(queueWaitBudgetFor(class))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-entry.ready:
	case <-ctx.Done():
		err = ErrVerification
	case <-timeout:
		err = ErrBusy
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil {
		err = ErrVerification
	}
	if err != nil {
		if entry.admitted {
			p.free(class)
		} else {
			p.waiters = slices.DeleteFunc(p.waiters, func(w *waiter) bool { return w == entry })
		}
		p.dispatch()
		if errors.Is(err, ErrBusy) && a != nil {
			a.shed.Store(true)
		}
	}
	return err
}

// dispatch runs under mu. Background and delivery together hold at most a
// quarter of the pool (one worker minimum); queued interactive calls go first.
func (p *workerPool) dispatch() {
	backgroundLimit := max(1, cap(p.busy)/4)
	for len(p.busy) < cap(p.busy) {
		index := slices.IndexFunc(p.waiters, func(w *waiter) bool { return w.class == Interactive })
		if index < 0 && p.backgroundBusy < backgroundLimit && len(p.waiters) > 0 {
			index = 0
		}
		if index < 0 {
			return
		}
		w := p.waiters[index]
		p.waiters = slices.Delete(p.waiters, index, index+1)
		p.busy <- struct{}{}
		if w.class != Interactive {
			p.backgroundBusy++
		}
		w.admitted = true
		close(w.ready)
	}
}
func (p *workerPool) free(class Class) {
	<-p.busy
	if class != Interactive {
		p.backgroundBusy--
	}
}
func (p *workerPool) unreserve(class Class) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.free(class)
	p.dispatch()
}

func queueWaitBudgetFor(class Class) time.Duration {
	if class == Interactive {
		return interactiveQueueWaitBudget
	}
	return backgroundQueueWaitBudget
}
