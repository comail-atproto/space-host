package spacesdk

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Worker occupancy is controlled here so PDS and cryptographic cost do not
// hide whether interactive work gets past a background backlog.
func TestAdmissionMixedLoad(t *testing.T) {
	p := &workerPool{busy: make(chan struct{}, 4)}
	var bg sync.WaitGroup
	var backgroundShed atomic.Int32
	queued := make(chan struct{}, 32)
	for range 32 {
		bg.Add(1)
		go func() {
			defer bg.Done()
			queued <- struct{}{}
			err := p.reserve(WithClass(t.Context(), Background))
			if errors.Is(err, ErrBusy) {
				backgroundShed.Add(1)
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			time.Sleep(50 * time.Millisecond)
			p.unreserve(Background)
		}()
	}
	for range 32 {
		<-queued
	}
	time.Sleep(20 * time.Millisecond)
	latencies := make(chan time.Duration, 20)
	var foreground sync.WaitGroup
	for range 20 {
		foreground.Add(1)
		go func() {
			defer foreground.Done()
			start := time.Now()
			if err := p.reserve(WithClass(context.Background(), Interactive)); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(5 * time.Millisecond)
			p.unreserve(Interactive)
			latencies <- time.Since(start)
		}()
	}
	foreground.Wait()
	bg.Wait()
	close(latencies)
	var samples []time.Duration
	for latency := range latencies {
		samples = append(samples, latency)
	}
	if len(samples) != 20 {
		t.Fatalf("interactive completions=%d", len(samples))
	}
	slices.Sort(samples)
	p95 := samples[18]
	encoded, _ := json.Marshal(map[string]any{"interactive_p95_ms": float64(p95) / float64(time.Millisecond), "interactive_completed": len(samples), "background_shed": backgroundShed.Load(), "background_completed": 32 - int(backgroundShed.Load()), "workers": 4, "background_jobs": 32, "background_hold_ms": 50, "interactive_jobs": 20, "interactive_hold_ms": 5})
	t.Log(string(encoded))
	if p95 > 350*time.Millisecond {
		t.Fatalf("interactive p95=%v", p95)
	}
	if len(p.busy) != 0 {
		t.Fatal("leaked reservations")
	}
}
