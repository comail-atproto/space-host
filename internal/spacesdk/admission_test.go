package spacesdk

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

func TestInteractiveAdmissionUnderBackgroundSaturation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &workerPool{busy: make(chan struct{}, 4)}
		bg := WithClass(t.Context(), Background)
		if err := p.reserve(bg); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- p.reserve(bg) }()
		synctest.Wait()
		// A full background share leaves three workers for people.
		for range 100 {
			start := time.Now()
			if err := p.reserve(WithClass(t.Context(), Interactive)); err != nil {
				t.Fatal(err)
			}
			if time.Since(start) > time.Millisecond {
				t.Fatal("interactive admission waited behind background")
			}
			p.unreserve(Interactive)
		}
		select {
		case err := <-done:
			t.Fatalf("background did not wait: %v", err)
		default:
		}
		p.unreserve(Background)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		p.unreserve(Background)
	})
}

// People get a longer queue wait than background work before a 503, so a
// short spike slows webmail instead of failing it.
func TestInteractiveQueueBudgetIsLonger(t *testing.T) {
	if queueWaitBudgetFor(Interactive) <= queueWaitBudgetFor(Background) {
		t.Fatal("interactive budget must exceed background budget")
	}
}

func TestAdmissionBudgetAndDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &workerPool{busy: make(chan struct{}, 1)}
		if err := p.reserve(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, class := range []Class{Interactive, Background} {
			start := time.Now()
			var got error
			h := AdmissionHandler(class, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = p.reserve(r.Context())
				http.Error(w, "unavailable", http.StatusBadGateway)
			}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", "/", nil))
			if !errors.Is(got, ErrBusy) || w.Code != 503 || (w.Header().Get("Retry-After") != "1" && w.Header().Get("Retry-After") != "2") {
				t.Fatalf("err=%v status=%d headers=%v", got, w.Code, w.Header())
			}
			if elapsed := time.Since(start); elapsed != queueWaitBudgetFor(class) {
				t.Fatalf("wait=%v", elapsed)
			}
		}
		delivery := make(chan error, 1)
		go func() { delivery <- p.reserve(WithClass(t.Context(), Delivery)) }()
		time.Sleep(2 * queueWaitBudgetFor(Interactive))
		select {
		case err := <-delivery:
			t.Fatalf("delivery shed: %v", err)
		default:
		}
		p.unreserve(Interactive)
		if err := <-delivery; err != nil {
			t.Fatal(err)
		}
		p.unreserve(Delivery)
	})
}

func TestInteractiveQueuedBeforeBackgroundAndCanceledSlotsReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &workerPool{busy: make(chan struct{}, 1)}
		_ = p.reserve(t.Context())
		order := make(chan Class, 2)
		for _, c := range []Class{Background, Interactive} {
			go func() {
				if p.reserve(WithClass(t.Context(), c)) == nil {
					order <- c
				}
			}()
			synctest.Wait()
		}
		p.unreserve(Interactive)
		if c := <-order; c != Interactive {
			t.Fatalf("first=%s", c)
		}
		p.unreserve(Interactive)
		if c := <-order; c != Background {
			t.Fatalf("second=%s", c)
		}
		p.unreserve(Background)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if p.reserve(ctx) == nil {
			t.Fatal("admitted canceled call")
		}
		if len(p.busy) != 0 {
			t.Fatal("leaked slot")
		}
	})
}

func TestSDKCallsKeepOverloadRetryableAfterSanitizing(t *testing.T) {
	previous := defaultPool
	p := &workerPool{busy: make(chan struct{}, 1)}
	defaultPool = func() *workerPool { return p }
	t.Cleanup(func() { defaultPool = previous })
	if err := p.reserve(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer p.unreserve(Interactive)
	for _, paired := range []bool{false, true} {
		h := AdmissionHandler(Interactive, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var err error
			if paired {
				_, _, err = CallPaired(r.Context(), map[string]string{"action": "commit"}, func(context.Context, PreparedRead) (PairedResponse, error) {
					t.Fatal("shed call reached exchange")
					return PairedResponse{}, nil
				}, new(any))
			} else {
				err = Call(r.Context(), map[string]string{"action": "sign"}, nil, new(any))
			}
			if !errors.Is(err, ErrBusy) {
				t.Errorf("SDK lost overload: %v", err)
			}
			http.Error(w, "sanitized failure", 502)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/", nil))
		if w.Code != 503 || w.Header().Get("Retry-After") == "" {
			t.Fatalf("status=%d headers=%v", w.Code, w.Header())
		}
	}
}

func TestQueueObservationsIncludeClassWaitAndShed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &workerPool{busy: make(chan struct{}, 1)}
		if err := p.reserve(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer p.unreserve(Interactive)
		observed := false
		ctx := WithQueueObserver(WithClass(t.Context(), Background), func(class Class, elapsed time.Duration, shed bool) {
			observed = true
			if class != Background || elapsed != queueWaitBudgetFor(Background) || !shed {
				t.Errorf("class=%s wait=%v shed=%t", class, elapsed, shed)
			}
		})
		if err := p.reserve(ctx); !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		if !observed {
			t.Fatal("missing queue observation")
		}
	})
}
