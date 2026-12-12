//go:build capacity

package spacesdk

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestCapacityCloseWaitsForRetiringWorker(t *testing.T) {
	p := useRealPool(t, 1)
	p.idleTimeout = time.Hour
	w, reaping, finishReap := slowReapingWorker(t)
	defer finishReap()
	if err := p.reserve(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.class = Interactive
	p.release(w, true)
	go p.retireIdle(w, w.idleGeneration)
	<-reaping
	closed := make(chan struct{})
	go func() { CloseCapacityWorkers(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("capacity shutdown returned before the retiring worker was reaped")
	case <-time.After(30 * time.Millisecond):
	}
	finishReap()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("capacity shutdown did not finish after reaping")
	}
}

func TestCapacityCountsGoSTARAndFallback(t *testing.T) {
	o := startOracle(t)
	p := useRealPool(t, 1)
	m := &CapacityMetrics{}
	ctx := WithCapacityMetrics(t.Context(), m)
	common := o.verifyCall(t, "a", "repo", "")
	if err := readGoRepoWithSDK(ctx, common.Input, bytes.NewReader(common.Body), new(any)); err != nil {
		t.Fatal(err)
	}
	if m.Calls != 0 || m.Reservations != 1 || len(poolPIDs(p)) != 0 {
		t.Fatalf("Go STAR counts=%+v", m)
	}
	input, body := starCandidate(t, o, map[string]any{"meta": map[string]any{"extension": "SDK fallback"}})
	if err := readGoRepoWithSDK(ctx, input, bytes.NewReader(body), new(any)); err != nil {
		t.Fatal(err)
	}
	if m.Calls != 1 || m.Reservations != 2 || m.Actions["readResponse/repo"] != 1 {
		t.Fatalf("fallback counts=%+v", m)
	}
}

func TestCapacityCountsCanceledQueueWait(t *testing.T) {
	p := &workerPool{busy: make(chan struct{}, 1)}
	p.busy <- struct{}{}
	metrics := &CapacityMetrics{}
	ctx, cancel := context.WithTimeout(WithCapacityMetrics(context.Background(), metrics), 20*time.Millisecond)
	defer cancel()
	if _, err := p.acquire(ctx, false); err == nil {
		t.Fatal("full pool accepted a reservation")
	}
	if metrics.Calls != 1 || metrics.QueueSeconds < .01 || metrics.BusySeconds != 0 || len(p.busy) != 1 {
		t.Fatalf("wrong canceled reservation: calls=%d queue=%g busy=%g", metrics.Calls, metrics.QueueSeconds, metrics.BusySeconds)
	}
	if metrics.Reservations != 1 || metrics.AllQueueSeconds < .01 || metrics.MaxQueueSeconds < .01 {
		t.Fatalf("reservation queue=%+v", metrics)
	}
}

func TestCapacityCountsLeasedCallsAndWholeReservation(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	a := o.accounts["a"]
	m := &CapacityMetrics{}
	ctx, end := WithLease(WithCapacityMetrics(t.Context(), m), a.Repo, a.Space)
	defer end()
	good := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	for range 2 {
		if err := good.check(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if m.Calls != 2 || m.BusySeconds != 0 {
		t.Fatalf("held metrics=%+v", m)
	}
	time.Sleep(20 * time.Millisecond)
	end()
	if m.Calls != 2 || m.BusySeconds < .02 {
		t.Fatalf("finished metrics=%+v", m)
	}
	if len(m.Actions) != 1 || m.Actions["prepareRead/commit"] != 2 {
		t.Fatalf("SDK action counts=%v", m.Actions)
	}
}
