package spacesdk

import (
	"testing"
	"time"
)

func TestIdleWorkerRetiresAndRestarts(t *testing.T) {
	o := startOracle(t)
	p := useRealPool(t, 1)
	p.idleTimeout = time.Hour
	call := benchOperations(t, o)["sign"](0)
	if err := call.check(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	w, err := p.acquire(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.idleTimeout = 30 * time.Millisecond
	p.release(w, true)
	select {
	case <-w.exited:
	case <-time.After(2 * time.Second):
		t.Fatal("idle worker did not exit")
	}
	if len(poolPIDs(p)) != 0 || len(p.busy) != 0 {
		t.Fatal("retired worker retained a process or admission slot")
	}
	p.idleTimeout = time.Hour
	if err := call.check(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.idle) != 1 || p.idle[0] == w {
		t.Fatal("next call did not start a new worker")
	}
}

func TestIdleWorkerTimerDoesNotInterruptReservation(t *testing.T) {
	p := useRealPool(t, 1)
	p.idleTimeout = 50 * time.Millisecond
	w, err := p.acquire(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.release(w, true)
	busy, err := p.acquire(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	if busy != w {
		t.Fatal("worker was not reused before idle timeout")
	}
	defer p.release(busy, true)
	time.Sleep(3 * p.idleTimeout)
	select {
	case <-w.exited:
		t.Fatal("idle timer stopped a reserved worker")
	default:
	}
}

func TestIdleWorkerIgnoresOldTimerAfterReuse(t *testing.T) {
	p := useRealPool(t, 1)
	p.idleTimeout = time.Hour
	w, err := p.acquire(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.release(w, true)
	p.mu.Lock()
	old := w.idleGeneration
	p.mu.Unlock()
	w, err = p.acquire(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.release(w, true)
	// Simulate an expired callback that was waiting for the pool lock.
	p.retireIdle(w, old)
	if pids := poolPIDs(p); len(pids) != 1 || pids[0] != w.process.Pid {
		t.Fatalf("old timer retired a reused worker: %v", pids)
	}
}
