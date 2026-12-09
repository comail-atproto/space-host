package spacesdk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

type stalledBody struct {
	closed chan struct{}
	once   sync.Once
}

func (b *stalledBody) Read([]byte) (int, error) {
	<-b.closed
	return 0, io.EOF
}
func (b *stalledBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestSequentialCallsReuseWorker(t *testing.T) {
	path := pairedFixtureNode(t, "real")
	input := privateReadInput(t)
	input["action"] = "encapsulate"
	var previous string
	for i := 0; i < 12; i++ {
		var output struct{ Header string }
		if err := Call(t.Context(), input, nil, &output); err != nil {
			t.Fatal(err)
		}
		if output.Header == "" || output.Header == previous {
			t.Fatal("SDK did not generate a fresh key share")
		}
		previous = output.Header
	}
	if pids := fixturePIDs(t, path); len(pids) != 1 {
		t.Fatalf("sequential calls started %d processes, want 1", len(pids))
	}
}

func TestWorkerCrashAndTimeoutReplaceProcess(t *testing.T) {
	for _, mode := range []string{"crash", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_WORKERS", "1")
			path := pairedFixtureNode(t, "real")
			input := privateReadInput(t)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			body := &stalledBody{closed: make(chan struct{})}
			defer body.Close()
			verified, _, err := CallPaired(ctx, input, func(context.Context, PreparedRead) (PairedResponse, error) {
				if mode == "crash" {
					if err := syscall.Kill(fixturePIDs(t, path)[0], syscall.SIGKILL); err != nil {
						t.Fatal(err)
					}
				}
				return PairedResponse{Headers: [][2]string{}, Verify: true, Body: body}, nil
			}, new(Commit))
			if verified || !errors.Is(err, ErrVerification) {
				t.Fatalf("failed worker result = (%t, %v)", verified, err)
			}
			if mode == "timeout" && ctx.Err() != context.DeadlineExceeded {
				t.Fatal("worker failed before the deadline")
			}
			assertPairedWorkerReaped(t, path)
			input["action"] = "encapsulate"
			if err := Call(t.Context(), input, nil, new(any)); err != nil {
				t.Fatalf("next call failed: %v", err)
			}
			if pids := fixturePIDs(t, path); len(pids) != 2 || pids[0] == pids[1] {
				t.Fatalf("worker PIDs = %v, want a replacement", pids)
			}
		})
	}
}

func TestWorkerPoolQueuesUntilSlotAvailable(t *testing.T) {
	t.Setenv("COMAIL_SPACES_WORKERS", "2")
	path := pairedFixtureNode(t, "real")
	input := privateReadInput(t)
	started, done := make(chan struct{}, 2), make(chan error, 2)
	release := make(chan struct{}, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var calls sync.WaitGroup
	defer calls.Wait()
	defer cancel()
	for i := 0; i < 2; i++ {
		calls.Add(1)
		go func() {
			defer calls.Done()
			_, _, err := CallPaired(ctx, input, func(ctx context.Context, _ PreparedRead) (PairedResponse, error) {
				started <- struct{}{}
				select {
				case <-release:
					return PairedResponse{}, nil
				case <-ctx.Done():
					return PairedResponse{}, ctx.Err()
				}
			}, new(Commit))
			done <- err
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("two paired calls did not run concurrently")
		}
	}
	if busy, limit := WorkerCounts(); busy != 2 || limit != 2 {
		t.Fatalf("worker counts: busy=%d limit=%d, want 2, 2", busy, limit)
	}
	queuedCtx, stopWaiting := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stopWaiting()
	called := false
	_, _, err := CallPaired(queuedCtx, input, func(context.Context, PreparedRead) (PairedResponse, error) {
		called = true
		return PairedResponse{}, nil
	}, new(Commit))
	if called || !errors.Is(err, ErrVerification) || queuedCtx.Err() != context.DeadlineExceeded {
		t.Fatalf("queued call did not wait for cancellation: callback=%t, err=%v", called, err)
	}
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_, _, err = CallPaired(ctx, input, func(context.Context, PreparedRead) (PairedResponse, error) {
		return PairedResponse{}, nil
	}, new(Commit))
	if err != nil {
		t.Fatalf("call with freed slot failed: %v", err)
	}
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if busy, limit := WorkerCounts(); busy != 0 || limit != 2 {
		t.Fatalf("worker counts after release: busy=%d limit=%d, want 0, 2", busy, limit)
	}
	if pids := fixturePIDs(t, path); len(pids) != 2 {
		t.Fatalf("concurrent calls started %d processes, want 2", len(pids))
	}
}

func TestFailedWorkerClosesStalledResponse(t *testing.T) {
	body := &stalledBody{closed: make(chan struct{})}
	defer body.Close()
	done := make(chan error, 1)
	go func() {
		var output any
		done <- Call(context.Background(), map[string]string{"action": "invalid"}, body, &output)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("invalid SDK operation succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SDK failure did not release the response reader")
	}
}

func TestCallPairedAbortsAfterNonVerifiedResponse(t *testing.T) {
	t.Parallel()
	input := privateReadInput(t)
	var output any
	var received PreparedRead
	var exchangeCtx context.Context
	verified, body, err := CallPaired(t.Context(), input, func(ctx context.Context, prepared PreparedRead) (PairedResponse, error) {
		exchangeCtx = ctx
		received = prepared
		return PairedResponse{Body: io.NopCloser(strings.NewReader("provider error"))}, nil
	}, &output)
	if err != nil || verified {
		t.Fatalf("unverified response result = (%t, %v)", verified, err)
	}
	if received.Phase != "prepared" || received.Headers["authorization"] != "Atproto-Space-Credential synthetic" || received.AcceptSignature == "" {
		t.Fatal("worker did not return only the prepared HTTP headers")
	}
	if output != nil {
		t.Fatal("unverified response produced verified output")
	}
	select {
	case <-exchangeCtx.Done():
		t.Fatal("worker call context ended before the provider response was consumed")
	default:
	}
	got, err := io.ReadAll(body)
	if err != nil || string(got) != "provider error" {
		t.Fatalf("unverified response body = %q, err=%v", got, err)
	}
	select {
	case <-exchangeCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("provider response EOF did not release the worker call context")
	}
}

func TestCallPairedPreservesExchangeErrorAndStopsWorker(t *testing.T) {
	t.Parallel()
	want := errors.New("exchange failed")
	verified, _, err := CallPaired(t.Context(), privateReadInput(t), func(_ context.Context, _ PreparedRead) (PairedResponse, error) {
		return PairedResponse{}, want
	}, new(any))
	if verified || !errors.Is(err, want) {
		t.Fatalf("exchange result = (%t, %v), want original error", verified, err)
	}
}

func TestCallPairedCancellationClosesBodyAndReapsWorker(t *testing.T) {
	body := &pairedStalledBody{started: make(chan struct{}), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		var output any
		_, _, err := CallPaired(ctx, privateReadInput(t), func(_ context.Context, _ PreparedRead) (PairedResponse, error) {
			return PairedResponse{Body: body, Verify: true}, nil
		}, &output)
		done <- err
	}()
	select {
	case <-body.started:
	case <-time.After(3 * time.Second):
		t.Fatal("paired worker did not start streaming the response")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled paired verification succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not close the response and reap the worker")
	}
	select {
	case <-body.closed:
	default:
		t.Fatal("paired verification did not close the response body")
	}
}

type pairedStalledBody struct {
	started   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func (b *pairedStalledBody) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.closed
	return 0, io.EOF
}

func (b *pairedStalledBody) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

type pairedReadErrorBody struct{ closed bool }

func (b *pairedReadErrorBody) Read([]byte) (int, error) { return 0, errors.New("response read failed") }
func (b *pairedReadErrorBody) Close() error             { b.closed = true; return nil }

func TestCallPairedReadErrorStopsWorkerAndClosesBody(t *testing.T) {
	t.Parallel()
	body := &pairedReadErrorBody{}
	verified, _, err := CallPaired(t.Context(), privateReadInput(t), func(_ context.Context, _ PreparedRead) (PairedResponse, error) {
		return PairedResponse{Headers: [][2]string{{"Signature", "synthetic"}}, Body: body, Verify: true}, nil
	}, new(any))
	if verified || err == nil || !body.closed {
		t.Fatalf("body failure result = (%t, %v), closed=%t", verified, err, body.closed)
	}
}

func TestCallPairedRejectsOversizedPreparedOutputAndReapsWorker(t *testing.T) {
	node := pairedFixtureNode(t, "oversized-prepared")
	called := false
	verified, body, err := CallPaired(t.Context(), privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
		called = true
		return PairedResponse{}, nil
	}, new(any))
	if verified || body != nil || !errors.Is(err, ErrVerification) || called {
		t.Fatalf("oversized prepared output result = (%t, %v), callback=%t", verified, err, called)
	}
	assertPairedWorkerReaped(t, node)
}

func TestCallPairedRejectsOversizedResponseHeadersAndReapsWorker(t *testing.T) {
	node := pairedFixtureNode(t, "oversized-headers")
	body := io.NopCloser(strings.NewReader("response"))
	verified, retained, err := CallPaired(t.Context(), privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
		return PairedResponse{Headers: [][2]string{{"Signature", strings.Repeat("x", 128<<10)}}, Body: body, Verify: true}, nil
	}, new(any))
	if verified || retained != nil || !errors.Is(err, ErrVerification) {
		t.Fatalf("oversized response headers result = (%t, %v)", verified, err)
	}
	assertPairedWorkerReaped(t, node)
}

func TestCallPairedRejectsOversizedVerifiedOutputAndReapsWorker(t *testing.T) {
	node := pairedFixtureNode(t, "oversized-verified")
	verified, body, err := CallPaired(t.Context(), privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
		return PairedResponse{Body: io.NopCloser(strings.NewReader("response")), Verify: true}, nil
	}, new(any))
	if verified || body != nil || !errors.Is(err, ErrVerification) {
		t.Fatalf("oversized verified output result = (%t, %v)", verified, err)
	}
	assertPairedWorkerReaped(t, node)
}

func TestCallPairedRejectsTrailingWorkerOutputAndReapsWorker(t *testing.T) {
	node := pairedFixtureNode(t, "trailing")
	verified, body, err := CallPaired(t.Context(), privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
		return PairedResponse{Body: io.NopCloser(strings.NewReader("response")), Verify: true}, nil
	}, new(any))
	if verified || body != nil || !errors.Is(err, ErrVerification) {
		t.Fatalf("trailing worker output result = (%t, %v)", verified, err)
	}
	assertPairedWorkerReaped(t, node)
}

func TestWorkerDoneLineMustCarryTheCallNonce(t *testing.T) {
	for _, mode := range []string{"real-nonce", "wrong-nonce", "bare-done"} {
		t.Run(mode, func(t *testing.T) {
			node := pairedFixtureNode(t, mode)
			verified, body, err := CallPaired(t.Context(), privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
				return PairedResponse{}, nil
			}, new(any))
			if mode == "real-nonce" {
				if verified || body != nil || err != nil {
					t.Fatalf("correct done nonce result = (%t, %v)", verified, err)
				}
				return
			}
			if verified || body != nil || !errors.Is(err, ErrVerification) {
				t.Fatalf("%s result = (%t, %v)", mode, verified, err)
			}
			assertPairedWorkerReaped(t, node)
		})
	}
}

func TestKilledWorkerStopsItsChildren(t *testing.T) {
	assertWorkerChildrenStopped(t, "stray-child")
}

// A worker that exits by itself must not leave children holding its pipes.
func TestExitedWorkerStopsItsChildren(t *testing.T) {
	assertWorkerChildrenStopped(t, "self-exit-child")
}

func assertWorkerChildrenStopped(t *testing.T, mode string) {
	t.Helper()
	node := pairedFixtureNode(t, mode)
	// Without the group kill, the stray child keeps the worker's pipes open
	// and the broker waits for it.
	start := time.Now()
	defer func() {
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("stopping the worker took %s", elapsed)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, _, err := CallPaired(ctx, privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
		return PairedResponse{}, nil
	}, new(any)); !errors.Is(err, ErrVerification) {
		t.Fatalf("stray child result = %v", err)
	}
	assertPairedWorkerReaped(t, node)
	data, err := os.ReadFile(node + ".child")
	if err != nil {
		t.Fatal(err)
	}
	child, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(child, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("child process %d outlived its worker", child)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCallRejectsDoneLineAsResult(t *testing.T) {
	node := pairedFixtureNode(t, "done-as-result")
	var output any
	if err := Call(t.Context(), map[string]any{"action": "sign"}, nil, &output); !errors.Is(err, ErrVerification) {
		t.Fatalf("done line accepted as result %v: %v", output, err)
	}
	assertPairedWorkerReaped(t, node)
}

func pairedFixtureNode(t *testing.T, mode string) string {
	t.Helper()
	root, err := os.MkdirTemp(t.TempDir(), "paired-node-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, mode)
	fixture, err := filepath.Abs("testdata/paired-node-fixture.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fixture, path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMAIL_SPACES_NODE", path)
	previousPool := defaultPool
	pool := newWorkerPool()
	defaultPool = func() *workerPool { return pool }
	t.Cleanup(func() {
		for _, worker := range pool.idle {
			worker.close()
		}
		defaultPool = previousPool
	})
	return path
}

func fixturePIDs(t *testing.T, path string) []int {
	t.Helper()
	data, err := os.ReadFile(path + ".pid")
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	for _, line := range strings.Fields(string(data)) {
		var pid int
		if _, err := fmt.Sscanf(line, "%d", &pid); err != nil {
			t.Fatal("worker fixture did not record a PID")
		}
		pids = append(pids, pid)
	}
	return pids
}

func assertPairedWorkerReaped(t *testing.T, path string) {
	t.Helper()
	pids := fixturePIDs(t, path)
	if len(pids) != 1 {
		t.Fatalf("worker PIDs = %v, want one reaped process", pids)
	}
	pid := pids[0]
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("paired worker process %d is still present: %v", pid, err)
	}
}

func privateReadInput(t *testing.T) map[string]any {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := kem.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"action": "prepareRead", "readAction": "commit", "key": key.Bytes(), "token": "synthetic",
		"audience": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "kem": public.DIDKey(),
		"repo": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "space": "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.mailbox/primary",
	}
}

func BenchmarkPrivateReadPreparation(b *testing.B) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		b.Fatal(err)
	}
	kem, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		b.Fatal(err)
	}
	public, err := kem.PublicKey()
	if err != nil {
		b.Fatal(err)
	}
	input := map[string]any{
		"key": key.Bytes(), "token": "synthetic", "audience": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
		"kem": public.DIDKey(),
	}
	for _, scenario := range []struct {
		name    string
		actions []string
	}{
		{"separate", []string{"sign", "encapsulate"}},
		{"combined", []string{"prepareRead"}},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			for b.Loop() {
				for _, action := range scenario.actions {
					input["action"] = action
					var output any
					if err := Call(context.Background(), input, nil, &output); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
