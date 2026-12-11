//go:build capacity

package spacesdk

import (
	"context"
	"testing"
	"time"
)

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
}
