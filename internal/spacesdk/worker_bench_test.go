package spacesdk

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestWorkerPerformanceReport prints CPU, latency, throughput, and memory per
// operation. It is a report, not a gate: set COMAIL_SPACES_BENCH=1 to run it.
// COMAIL_SPACES_BENCH_CALLS sets calls per cell (default 64).
func TestWorkerPerformanceReport(t *testing.T) {
	if os.Getenv("COMAIL_SPACES_BENCH") == "" {
		t.Skip("set COMAIL_SPACES_BENCH=1 to print the worker performance report")
	}
	o := startOracle(t)
	calls := 64
	if n, err := strconv.Atoi(os.Getenv("COMAIL_SPACES_BENCH_CALLS")); err == nil && n > 0 {
		calls = n
	}
	ops := benchOperations(t, o)

	t.Logf("cold start: first call on a new pool (process start, bundle load, first isolate)")
	for _, name := range []string{"sign", "commit", "credential"} {
		var samples []time.Duration
		for i := 0; i < 5; i++ {
			pool := useRealPool(t, 8)
			call := ops[name](0)
			start := time.Now()
			if err := call.check(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			samples = append(samples, time.Since(start))
			closePool(pool)
		}
		slices.Sort(samples)
		t.Logf("  %-12s cold p50=%s max=%s", name, samples[len(samples)/2].Round(time.Millisecond), samples[len(samples)-1].Round(time.Millisecond))
	}

	t.Logf("%-12s %4s %9s %9s %9s %9s %10s %9s %9s", "op", "conc", "cpu/call", "p50", "p95", "p99", "calls/s", "nodeRSS", "goB/call")
	names := []string{"sign", "credential", "encapsulate", "commit", "record", "repoOps", "repo", "legacyCommit", "legacyRepo", "pairedCommit", "pairedRecord", "pairedRepo"}
	for _, name := range names {
		for _, concurrency := range []int{1, 8, 64} {
			workers := min(concurrency, 8)
			pool := useRealPool(t, workers)
			// Warm every process so the cold start is reported separately.
			warm := ops[name]
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); _ = warm(i).check(context.Background(), o) }()
			}
			wg.Wait()
			prepared := make([]workerCall, calls)
			for i := range prepared {
				prepared[i] = ops[name](i)
			}
			cpuBefore := poolCPU(pool)
			var memBefore, memAfter runtime.MemStats
			runtime.ReadMemStats(&memBefore)
			latencies := make([]time.Duration, calls)
			next := make(chan int)
			start := time.Now()
			var failed sync.Once
			for g := 0; g < concurrency; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range next {
						begin := time.Now()
						if err := prepared[i].check(context.Background(), o); err != nil {
							failed.Do(func() { t.Error(err) })
						}
						latencies[i] = time.Since(begin)
					}
				}()
			}
			for i := 0; i < calls; i++ {
				next <- i
			}
			close(next)
			wg.Wait()
			elapsed := time.Since(start)
			runtime.ReadMemStats(&memAfter)
			cpu := poolCPU(pool) - cpuBefore
			rss := poolRSS(pool)
			closePool(pool)
			slices.Sort(latencies)
			pct := func(p float64) time.Duration {
				return latencies[min(len(latencies)-1, int(p*float64(len(latencies))))].Round(time.Millisecond)
			}
			t.Logf("%-12s %4d %9s %9s %9s %9s %10.1f %8dM %9d", name, concurrency,
				(cpu / time.Duration(calls)).Round(time.Millisecond), pct(0.50), pct(0.95), pct(0.99),
				float64(calls)/elapsed.Seconds(), rss>>20, (memAfter.TotalAlloc-memBefore.TotalAlloc)/uint64(calls))
		}
	}
}

// benchOperations returns a builder of call i for each operation.
func benchOperations(t testing.TB, o *workerOracle) map[string]func(int) workerCall {
	pick := func(i int) string { return []string{"a", "b"}[i%2] }
	find := func(account, name string) workerCall {
		for _, call := range accountCalls(t, o, account) {
			if call.Name == name {
				return call
			}
		}
		t.Fatalf("no call %s", name)
		return workerCall{}
	}
	cache := map[string]workerCall{}
	for _, account := range []string{"a", "b"} {
		cache["sign/"+account] = find(account, "sign/"+account)
		cache["credential/"+account] = find(account, "credential/"+account)
		cache["legacyCommit/"+account] = find(account, "legacyCommit/"+account)
		cache["legacyRepo/"+account] = find(account, "legacyRepo/"+account)
		for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
			cache[kind+"/"+account] = o.verifyCall(t, account, kind, "")
		}
	}
	fixed := func(name string) func(int) workerCall {
		return func(i int) workerCall { return cache[name+"/"+pick(i)] }
	}
	paired := func(kind string) func(int) workerCall {
		return func(i int) workerCall {
			return o.pairedCall(pick(i), kind, "", cache[kind+"/"+pick(i)].Want)
		}
	}
	return map[string]func(int) workerCall{
		"sign": fixed("sign"), "credential": fixed("credential"), "legacyCommit": fixed("legacyCommit"),
		"legacyRepo": fixed("legacyRepo"), "commit": fixed("commit"), "record": fixed("record"),
		"repoOps": fixed("repoOps"), "repo": fixed("repo"),
		"encapsulate": func(i int) workerCall {
			return workerCall{Name: "encapsulate", Input: map[string]any{"action": "encapsulate", "kem": o.accounts[pick(i)].KEMDID}, Want: anyResult{}}
		},
		"pairedCommit": paired("commit"), "pairedRecord": paired("record"), "pairedRepo": paired("repo"),
	}
}

// probeNode, when set, replaces node with the probe wrapper (see withProbe).
var probeNode string

// useRealPool installs a fresh pool that runs the real worker.
func useRealPool(t testing.TB, workers int) *workerPool {
	t.Helper()
	node := "node"
	if probeNode != "" {
		node = probeNode
	}
	t.Setenv("COMAIL_SPACES_NODE", node)
	t.Setenv("COMAIL_SPACES_WORKERS", strconv.Itoa(workers))
	previous := defaultPool
	pool := newWorkerPool()
	defaultPool = func() *workerPool { return pool }
	t.Cleanup(func() {
		closePool(pool)
		defaultPool = previous
	})
	return pool
}

func closePool(pool *workerPool) {
	pool.mu.Lock()
	idle := pool.idle
	pool.idle = nil
	for _, worker := range idle {
		if worker.idleTimer != nil {
			worker.idleTimer.Stop()
			worker.idleTimer = nil
		}
	}
	pool.mu.Unlock()
	for _, worker := range idle {
		worker.close()
	}
	pool.retiring.Wait()
}

func poolPIDs(pool *workerPool) []int {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	var pids []int
	for _, worker := range pool.idle {
		pids = append(pids, worker.process.Pid)
	}
	return pids
}

// poolCPU sums user and system CPU of the pool's idle worker processes.
func poolCPU(pool *workerPool) time.Duration {
	var total time.Duration
	for _, pid := range poolPIDs(pool) {
		total += psDuration(pid)
	}
	return total
}

func psDuration(pid int) time.Duration {
	out, err := exec.Command("ps", "-o", "time=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	// Formats: [[dd-]hh:]mm:ss.cc
	value := strings.TrimSpace(string(out))
	var total float64
	for _, part := range strings.Split(strings.ReplaceAll(value, "-", ":"), ":") {
		n, _ := strconv.ParseFloat(part, 64)
		total = total*60 + n
	}
	return time.Duration(total * float64(time.Second))
}

func poolRSS(pool *workerPool) uint64 {
	var total uint64
	for _, pid := range poolPIDs(pool) {
		total += processRSS(pid)
	}
	return total
}

func processRSS(pid int) uint64 {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	kb, _ := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	return kb << 10
}
