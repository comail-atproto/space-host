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
