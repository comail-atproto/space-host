package spacesdk

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

func slowReapingWorker(t *testing.T) (*sdkWorker, <-chan struct{}, func()) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = read.Close()
		_ = write.Close()
	})
	cmd := exec.Command("node", "-e", "setInterval(() => {}, 1000)")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Delay the reap notification after killing a real process.
	w := &sdkWorker{process: cmd.Process, input: write, output: read, exited: make(chan struct{}), reaping: true}
	reaping, finishReap := make(chan struct{}), make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(reaping)
		<-finishReap
		close(w.exited)
	}()
	finish := sync.OnceFunc(func() {
		close(finishReap)
		<-w.exited
	})
	t.Cleanup(func() {
		w.kill()
		finish()
	})
	return w, reaping, finish
}

func TestIdleWorkerSlowReapAllowsAcquisitionWithinLimit(t *testing.T) {
	p := useRealPool(t, 2)
	p.idleTimeout = time.Hour
	w, reaping, finishReap := slowReapingWorker(t)
	if err := p.reserve(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.class = Interactive
	p.release(w, true)
	retired := make(chan struct{})
	go func() {
		p.retireIdle(w, w.idleGeneration)
		close(retired)
	}()
	type result struct {
		worker *sdkWorker
		err    error
	}
	acquired := make(chan result, 1)
	go func() {
		<-reaping
		worker, err := p.acquire(t.Context(), false)
		acquired <- result{worker, err}
	}()
	// Cleanup also drains an acquisition blocked by a broken retirement lock.
	var got result
	received := false
	defer func() {
		finishReap()
		<-retired
		if !received {
			got = <-acquired
		}
		if got.worker != nil {
			p.release(got.worker, false)
		}
	}()
	select {
	case got = <-acquired:
		received = true
		if got.err != nil {
			t.Fatal(got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("acquisition waited for an unrelated worker reap")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if extra, err := p.acquire(ctx, false); !errors.Is(err, ErrVerification) {
		if extra != nil {
			p.release(extra, false)
		}
		t.Fatalf("retiring process did not retain its slot: %v", err)
	}
}

func TestIdleWorkerRetirementWaitsForReservation(t *testing.T) {
	p := useRealPool(t, 1)
	p.idleTimeout = 30 * time.Millisecond
	w, err := p.acquire(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.release(w, true)
	if err := p.reserve(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.retireIdle(w, w.idleGeneration)
	select {
	case <-w.exited:
		p.unreserve(Interactive)
		t.Fatal("retired worker while every admission slot was held")
	default:
	}
	p.unreserve(Interactive)
	select {
	case <-w.exited:
	case <-time.After(2 * time.Second):
		t.Fatal("retirement did not retry after a slot became free")
	}
}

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
	if len(poolPIDs(p)) != 0 {
		t.Fatal("retired worker retained a process")
	}
	p.idleTimeout = time.Hour
	if err := call.check(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if len(p.busy) != 0 {
		t.Fatal("completed call retained an admission slot")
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
