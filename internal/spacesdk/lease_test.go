package spacesdk

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func leaseFor(t *testing.T, o *workerOracle, account string) (context.Context, func()) {
	t.Helper()
	a := o.accounts[account]
	ctx, close := WithLease(t.Context(), a.Repo, a.Space)
	t.Cleanup(close)
	return ctx, close
}

func TestLeaseReusesOnlyItsIsolate(t *testing.T) {
	o := startOracle(t)
	log := withProbe(t, "observe", nil)
	p := useRealPool(t, 1)
	ctx, end := leaseFor(t, o, "a")
	call := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	for range 3 {
		if err := call.check(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := WorkerCounts(); n != 1 {
		t.Fatalf("held workers=%d", n)
	}
	end()
	if n, _ := WorkerCounts(); n != 0 {
		t.Fatalf("held after end=%d", n)
	}
	if err := call.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	ctx2, end2 := leaseFor(t, o, "a")
	if err := call.check(ctx2, o); err != nil {
		t.Fatal(err)
	}
	end2()
	closePool(p)
	_, calls := readProbe(t, log)
	if len(calls) != 5 {
		t.Fatalf("calls=%v", calls)
	}
	for i := 1; i < 3; i++ {
		if calls[i].Thread != calls[0].Thread || calls[i].PID != calls[0].PID {
			t.Fatal("lease did not reuse isolate")
		}
	}
	if calls[3].Thread == calls[0].Thread && calls[3].PID == calls[0].PID {
		t.Fatal("ended lease reused isolate")
	}
	if calls[4].Thread == calls[3].Thread && calls[4].PID == calls[3].PID {
		t.Fatal("two leases shared isolate")
	}
}

func TestLeaseConcurrentMembers(t *testing.T) {
	o := startOracle(t)
	log := withProbe(t, "observe", nil)
	p := useRealPool(t, 2)
	var wg sync.WaitGroup
	for _, account := range []string{"a", "b"} {
		ctx, end := leaseFor(t, o, account)
		call := o.pairedCall(account, "commit", "", o.verifyCall(t, account, "commit", "").Want)
		wg.Go(func() {
			defer end()
			for range 3 {
				if err := call.check(ctx, o); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	closePool(p)
	_, calls := readProbe(t, log)
	counts := map[[2]int]int{}
	for _, c := range calls {
		counts[[2]int{c.PID, c.Thread}]++
	}
	if len(counts) != 2 {
		t.Fatalf("isolate counts=%v", counts)
	}
	for _, n := range counts {
		if n != 3 {
			t.Fatalf("isolate calls=%d", n)
		}
	}
}

func TestLeaseErrorCancellationAndLimit(t *testing.T) {
	o := startOracle(t)
	for _, mode := range []string{"error", "cancel", "timeout", "abort", "limit", "deadline", "credential", "token", "target"} {
		t.Run(mode, func(t *testing.T) {
			log := withProbe(t, "observe", nil)
			p := useRealPool(t, 1)
			ctx, end := leaseFor(t, o, "a")
			good := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
			if err := good.check(ctx, o); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "error":
				bad := o.pairedCall("a", "commit", "bad-mac", nil)
				if err := bad.check(ctx, o); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				if err := Call(canceled, map[string]string{"action": "invalid"}, nil, new(any)); err == nil {
					t.Fatal("cancellation succeeded")
				}
			case "timeout":
				timed, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
				defer cancel()
				_, _, err := CallPaired(timed, good.Input, func(c context.Context, _ PreparedRead) (PairedResponse, error) {
					<-c.Done()
					return PairedResponse{}, c.Err()
				}, new(any))
				if err == nil {
					t.Fatal("timed out call succeeded")
				}
			case "abort":
				verified, _, err := CallPaired(ctx, good.Input, func(context.Context, PreparedRead) (PairedResponse, error) { return PairedResponse{}, nil }, new(any))
				if err != nil || verified {
					t.Fatalf("abort verified=%v error=%v", verified, err)
				}
			case "deadline":
				l := ctx.Value(leaseKey{}).(*isolateLease)
				l.mu.Lock()
				l.deadline = time.Now().Add(-time.Second)
				l.mu.Unlock()
				if err := good.check(ctx, o); err == nil {
					t.Fatal("expired lease succeeded")
				}
			case "limit":
				for range maxLeaseCalls - 1 {
					if err := good.check(ctx, o); err != nil {
						t.Fatal(err)
					}
				}
			case "credential", "token":
				other := o.pairedCall("a", "commit", "", good.Want)
				other.Input = maps.Clone(other.Input)
				if mode == "credential" {
					other.Input["key"] = o.accounts["b"].Key
				} else {
					other.Input["token"] = o.accounts["b"].Token
				}
				_, _, _ = CallPaired(ctx, other.Input, func(context.Context, PreparedRead) (PairedResponse, error) {
					return PairedResponse{}, errors.New("stop")
				}, new(any))
			case "target":
				other := o.pairedCall("b", "commit", "", nil)
				if err := other.check(ctx, o); err != nil {
					t.Fatal(err)
				}
			}
			if n, _ := WorkerCounts(); n != 0 {
				t.Fatalf("lease retained worker: %d", n)
			}
			if err := good.check(ctx, o); err != nil {
				t.Fatal(err)
			}
			end()
			closePool(p)
			_, calls := readProbe(t, log)
			if mode == "credential" || mode == "token" {
				if calls[0].PID == calls[1].PID && calls[0].Thread == calls[1].Thread {
					t.Fatal("changed credential reached old isolate")
				}
			}
			first, last := calls[0], calls[len(calls)-1]
			if first.PID == last.PID && first.Thread == last.Thread {
				t.Fatal("lease survived end condition")
			}
		})
	}
}

func TestLeaseReplayUsesFreshResponseKeys(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	ctx, end := leaseFor(t, o, "a")
	defer end()
	call := o.pairedCall("a", "commit", "", nil)
	var first PairedResponse
	var keyShare string
	exchange := func(_ context.Context, p PreparedRead) (PairedResponse, error) {
		if first.Body != nil {
			if keyShare == p.AcceptSignature {
				t.Error("response key share was reused")
			}
			return PairedResponse{Headers: first.Headers, Body: io.NopCloser(bytes.NewReader(call.Body)), Verify: true}, nil
		}
		var reply struct {
			Headers [][2]string `json:"headers"`
			Body    []byte      `json:"body"`
		}
		if err := o.request(map[string]any{"op": "respond", "account": "a", "kind": "commit", "acceptSignature": p.AcceptSignature}, &reply); err != nil {
			return PairedResponse{}, err
		}
		keyShare = p.AcceptSignature
		call.Body = reply.Body
		first = PairedResponse{Headers: reply.Headers, Body: io.NopCloser(bytes.NewReader(reply.Body)), Verify: true}
		return first, nil
	}
	if _, _, err := CallPaired(ctx, call.Input, exchange, new(any)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CallPaired(ctx, call.Input, exchange, new(any)); !errors.Is(err, ErrVerification) {
		t.Fatalf("replay error=%v", err)
	}
	if n, _ := WorkerCounts(); n != 0 {
		t.Fatalf("replay kept %d workers", n)
	}
}

func TestLeaseIdleCancellationAndAdmission(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 4)
	parent, cancel := context.WithCancel(WithClass(t.Context(), Background))
	a := o.accounts["a"]
	ctx, end := WithLease(parent, a.Repo, a.Space)
	defer end()
	good := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	// The held lease occupies the background quarter for its entire lifetime.
	queue := WithClass(t.Context(), Background)
	_, _, err := CallPaired(queue, good.Input, func(context.Context, PreparedRead) (PairedResponse, error) {
		t.Error("shed call started")
		return PairedResponse{}, nil
	}, new(any))
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("background admission=%v", err)
	}
	interactive := WithClass(t.Context(), Interactive)
	if err := good.check(interactive, o); err != nil {
		t.Fatal(err)
	}
	l := ctx.Value(leaseKey{}).(*isolateLease)
	l.mu.Lock()
	worker := l.worker
	l.mu.Unlock()
	cancel()
	select {
	case <-worker.exited:
	case <-time.After(2 * time.Second):
		t.Fatal("idle cancellation did not reap worker")
	}
	end()
	if n, _ := WorkerCounts(); n != 0 {
		t.Fatalf("canceled lease held %d workers", n)
	}
}

func TestLeaseRejectsNewGlobalsBetweenCalls(t *testing.T) {
	o := startOracle(t)
	withProbe(t, "", nil)
	useRealPool(t, 1)
	ctx, end := leaseFor(t, o, "a")
	defer end()
	good := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	if _, err := good.run(ctx, o); !errors.Is(err, ErrVerification) {
		t.Fatalf("global check=%v", err)
	}
	if n, _ := WorkerCounts(); n != 0 {
		t.Fatalf("global check kept %d workers", n)
	}
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
}

func TestLeaseEndInterruptsActiveCall(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	ctx, end := leaseFor(t, o, "a")
	good := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, _, err := CallPaired(ctx, good.Input, func(callCtx context.Context, _ PreparedRead) (PairedResponse, error) {
			close(entered)
			// The exchange observes its context too, not only pipe closure.
			<-callCtx.Done()
			return PairedResponse{}, callCtx.Err()
		}, new(any))
		done <- err
	}()
	<-entered
	ended := make(chan struct{})
	go func() { end(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("lease end waited for active call")
	}
	if err := <-done; err == nil {
		t.Fatal("closed call succeeded")
	}
	if n, _ := WorkerCounts(); n != 0 {
		t.Fatalf("active end kept %d workers", n)
	}
}

func TestLeaseCallAndPairedShareIsolate(t *testing.T) {
	o := startOracle(t)
	log := withProbe(t, "observe", nil)
	p := useRealPool(t, 1)
	ctx, end := leaseFor(t, o, "a")
	good := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	sign := maps.Clone(good.Input)
	sign["action"] = "sign"
	if err := Call(ctx, sign, nil, new(any)); err != nil {
		t.Fatal(err)
	}
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	end()
	closePool(p)
	_, calls := readProbe(t, log)
	if len(calls) != 3 {
		t.Fatalf("calls=%v", calls)
	}
	for _, c := range calls {
		if c.PID != calls[0].PID || c.Thread != calls[0].Thread {
			t.Fatal("Call and CallPaired did not reuse isolate")
		}
	}
}

func TestLeaseCompletionNonceStaysOffInputPipe(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	w := &sdkWorker{input: write, leaseKey: bytes.Repeat([]byte{7}, 32)}
	header := []byte("{\"phase\":\"call\"}\n")
	if err := w.startFrame('+', header); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, len(header)+1)
	if _, err := io.ReadFull(read, frame); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frame, append([]byte{'+'}, header...)) {
		t.Fatalf("leased frame=%q", frame)
	}
	old := w.done
	if err := w.startFrame('<', nil); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(read, frame[:1]); err != nil {
		t.Fatal(err)
	}
	if frame[0] != '<' || old == w.done {
		t.Fatal("lease end did not get a new private completion")
	}
	w.reader = bufio.NewReader(strings.NewReader(old))
	if w.finish() == nil {
		t.Fatal("old call completion ended the lease")
	}
}

func TestLeaseDeliveryQueueKeepsItsAdmissionBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := defaultPool
		p := &workerPool{busy: make(chan struct{}, 1)}
		defaultPool = func() *workerPool { return p }
		defer func() { defaultPool = old }()
		if err := p.reserve(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer p.unreserve(Interactive)
		parent, cancel := context.WithCancel(WithClass(t.Context(), Delivery))
		defer cancel()
		ctx, end := WithLease(parent, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/email.atmos.mailbox/primary")
		defer end()
		done := make(chan error, 1)
		go func() { done <- Call(ctx, map[string]string{"action": "sign", "token": "synthetic"}, nil, new(any)) }()
		time.Sleep(leaseTimeout + time.Second)
		select {
		case err := <-done:
			t.Fatalf("delivery stopped waiting before reservation: %v", err)
		default:
		}
		cancel()
		if err := <-done; !errors.Is(err, ErrVerification) {
			t.Fatalf("cancellation=%v", err)
		}
	})
}

func TestLeaseIdleExpiryReleasesWorker(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	ctx, end := leaseFor(t, o, "a")
	defer end()
	good := o.pairedCall("a", "commit", "", o.verifyCall(t, "a", "commit", "").Want)
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	l := ctx.Value(leaseKey{}).(*isolateLease)
	l.mu.Lock()
	worker := l.worker
	l.timer.Reset(20 * time.Millisecond)
	l.mu.Unlock()
	select {
	case <-worker.exited:
	case <-time.After(2 * time.Second):
		t.Fatal("idle expiry did not reap worker")
	}
	if err := good.check(ctx, o); err != nil {
		t.Fatal(err)
	}
	if n, _ := WorkerCounts(); n != 0 {
		t.Fatalf("expired lease retained %d workers", n)
	}
}
