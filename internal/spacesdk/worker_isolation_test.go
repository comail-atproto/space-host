package spacesdk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests show that one call cannot observe or change a later call. They
// use the Go interface only, except the probe tests, which prepend a short
// test-only script to the worker source (see withProbe).

// successfulCalls returns the calls for one account that must succeed.
func successfulCalls(t testing.TB, o *workerOracle, account string) []workerCall {
	var out []workerCall
	for _, call := range accountCalls(t, o, account) {
		if call.Want != nil {
			out = append(out, call)
		}
	}
	return out
}

func checkAll(t *testing.T, o *workerOracle, calls []workerCall) {
	t.Helper()
	for _, call := range calls {
		if err := call.check(t.Context(), o); err != nil {
			t.Fatal(err)
		}
	}
}

// One worker process forces every call through the same process, which is
// where any shared state would live.
func TestIsolationAccountsInEveryOrder(t *testing.T) {
	o := startOracle(t)
	a, b := successfulCalls(t, o, "a"), successfulCalls(t, o, "b")
	interleave := func(x, y []workerCall) []workerCall {
		var out []workerCall
		for i := range max(len(x), len(y)) {
			if i < len(x) {
				out = append(out, x[i])
			}
			if i < len(y) {
				out = append(out, y[i])
			}
		}
		return out
	}
	orders := map[string][]workerCall{
		"a-then-b":    append(append([]workerCall{}, a...), b...),
		"b-then-a":    append(append([]workerCall{}, b...), a...),
		"interleaved": interleave(a, b),
		"reversed":    interleave(b, a),
	}
	for name, calls := range orders {
		t.Run(name, func(t *testing.T) {
			useRealPool(t, 1)
			checkAll(t, o, calls)
		})
	}
}

// Every operation for both accounts, valid and invalid, in random order at
// high concurrency. Run with -race.
func TestIsolationConcurrentMixedAccounts(t *testing.T) {
	o := startOracle(t)
	calls := append(accountCalls(t, o, "a"), accountCalls(t, o, "b")...)
	rounds := 3
	if testing.Short() {
		rounds = 1
	}
	for _, workers := range []int{2, 8} {
		t.Run(fmt.Sprintf("workers-%d", workers), func(t *testing.T) {
			useRealPool(t, workers)
			var all []workerCall
			for range rounds {
				all = append(all, calls...)
			}
			rand.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
			runConcurrently(t, o, all, 64)
		})
	}
}

func runConcurrently(t *testing.T, o *workerOracle, calls []workerCall, concurrency int) {
	t.Helper()
	next := make(chan workerCall)
	errs := make(chan error, len(calls))
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for call := range next {
				if err := call.check(t.Context(), o); err != nil {
					errs <- err
				}
			}
		}()
	}
	for _, call := range calls {
		next <- call
	}
	close(next)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// Each failing call, timeout, and cancellation is followed by valid calls for
// the other account and for the same account.
func TestIsolationAfterFailure(t *testing.T) {
	o := startOracle(t)
	var failures []workerCall
	for _, call := range accountCalls(t, o, "a") {
		if call.Want == nil {
			failures = append(failures, call)
		}
	}
	nextB, nextA := o.verifyCall(t, "b", "repoOps", ""), o.verifyCall(t, "a", "repoOps", "")
	credentialB := o.credentialCall("b", nil)
	credentialB.Want = credentialPayload(t, o.accounts["b"].Token)
	signB := successfulCalls(t, o, "b")[0]
	useRealPool(t, 1)
	for _, failure := range failures {
		t.Run(failure.Name, func(t *testing.T) {
			if err := failure.check(t.Context(), o); err != nil {
				t.Fatal(err)
			}
			checkAll(t, o, []workerCall{nextB, signB, credentialB, nextA})
		})
	}
	repo := o.verifyCall(t, "a", "repo", "")
	for _, mode := range []string{"deadline", "cancel"} {
		t.Run("stalled-"+mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			defer cancel()
			if mode == "cancel" {
				time.AfterFunc(50*time.Millisecond, cancel)
			}
			body := &stalledBody{closed: make(chan struct{})}
			defer body.Close()
			before := poolPIDs(defaultPool())
			if err := Call(ctx, repo.Input, body, new(any)); !errors.Is(err, ErrVerification) {
				t.Fatalf("stalled call = %v", err)
			}
			checkAll(t, o, []workerCall{nextB, signB, credentialB, nextA})
			assertNewProcess(t, before)
		})
		t.Run("paired-"+mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			defer cancel()
			call := o.pairedCall("a", "commit", "", nil)
			before := poolPIDs(defaultPool())
			_, _, err := CallPaired(ctx, call.Input, func(ctx context.Context, _ PreparedRead) (PairedResponse, error) {
				if mode == "cancel" {
					cancel()
				}
				<-ctx.Done()
				return PairedResponse{}, ctx.Err()
			}, new(any))
			if err == nil {
				t.Fatal("canceled paired call succeeded")
			}
			commitB := o.verifyCall(t, "b", "commit", "")
			checkAll(t, o, []workerCall{o.pairedCall("b", "commit", "", commitB.Want), commitB, nextB, signB})
			assertNewProcess(t, before)
		})
	}
}

// assertNewProcess checks that the single pooled worker was replaced.
func assertNewProcess(t *testing.T, before []int) {
	t.Helper()
	after := poolPIDs(defaultPool())
	if len(before) != 1 || len(after) != 1 || before[0] == after[0] {
		t.Fatalf("worker PIDs before %v, after %v; want a new process", before, after)
	}
}

// A response built to poison shared state, followed by calls whose exact
// output would change if it did.
func TestIsolationHostileResponses(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	repoOpsB := o.verifyCall(t, "b", "repoOps", "")
	badMACB := o.verifyCall(t, "b", "commit", "bad-mac")
	for _, hostile := range []workerCall{
		o.verifyCall(t, "a", "repoOps", "proto"),
		o.verifyCall(t, "a", "record", "proto"),
		o.verifyCall(t, "a", "repo", "type-mismatch"),
		o.verifyCall(t, "a", "repo", "cbor-proto"),
		o.pairedCall("a", "repo", "cbor-proto", nil),
		legacyHostileCall(t, o, "a"),
		o.pairedCall("a", "repoOps", "proto", nil),
	} {
		t.Run(hostile.Name, func(t *testing.T) {
			got, err := hostile.run(t.Context(), o)
			t.Logf("hostile call result: %.200s err=%v", got, err)
			if strings.Contains(string(got), "poisoned") {
				t.Fatal("hostile keys reached the verified output")
			}
			// repoOpsB has no cursor; a polluted prototype would supply one.
			checkAll(t, o, append([]workerCall{repoOpsB, badMACB, o.pairedCall("b", "repoOps", "", repoOpsB.Want)}, successfulCalls(t, o, "b")...))
		})
	}
}

// legacyHostileCall verifies a signed legacy CAR whose block is hostile CBOR.
func legacyHostileCall(t testing.TB, o *workerOracle, account string) workerCall {
	a := o.accounts[account]
	var car []byte
	o.must(t, map[string]any{"op": "legacyHostile", "account": account}, &car)
	return workerCall{
		Name:  "legacyRepo/" + account + "/cbor-proto",
		Input: map[string]any{"action": "legacyRepo", "repo": a.Repo, "space": a.Space, "signingKey": a.LegacySigningKey},
		Body:  car,
	}
}

// A verification that must fail directly after a nearly identical one that
// passed, to catch cached results.
func TestIsolationForgedAfterValid(t *testing.T) {
	o := startOracle(t)
	useRealPool(t, 1)
	for range 3 {
		for _, account := range []string{"a", "b"} {
			other := map[string]string{"a": "b", "b": "a"}[account]
			for _, kind := range []string{"commit", "record", "repoOps", "repo"} {
				valid := o.verifyCall(t, account, kind, "")
				forged := []workerCall{
					o.verifyCall(t, account, kind, "bad-mac"),
					o.verifyCall(t, account, kind, "wrong-kem"),
					o.pairedCall(account, kind, "bad-mac", nil),
				}
				// The same body and MAC for the same CID, checked for another repo.
				swapped := valid
				swapped.Name += "/other-target"
				swapped.Input = clone(valid.Input)
				swapped.Input["repo"], swapped.Input["space"] = o.accounts[other].Repo, o.accounts[other].Space
				if kind == "record" {
					// A record is identified by its URI alone.
					swapped.Input["uri"] = strings.ReplaceAll(valid.Input["uri"].(string), o.accounts[account].Repo, o.accounts[other].Repo)
				}
				swapped.Want = nil
				// The valid secret with a different key share.
				shifted := o.verifyCall(t, account, kind, "")
				shifted.Name += "/other-secret"
				shifted.Input["secret"] = valid.Input["secret"]
				shifted.Want = nil
				forged = append(forged, swapped, shifted)
				for _, bad := range forged {
					checkAll(t, o, []workerCall{valid, bad})
				}
			}
			valid := o.credentialCall(account, nil)
			valid.Want = credentialPayload(t, o.accounts[account].Token)
			for _, field := range []string{"keyID", "issuer", "space"} {
				bad := o.credentialCall(account, func(in map[string]any) {
					in[field] = map[string]string{
						"keyID": o.accounts[other].SigningDID, "issuer": o.accounts[other].Repo, "space": o.accounts[other].Space,
					}[field]
				})
				checkAll(t, o, []workerCall{valid, bad})
			}
		}
	}
}

// The worker overrides Date.now with a call's "now". A later call without one
// must use the real clock: the fixture token expired long before today.
func TestIsolationClockDoesNotLeak(t *testing.T) {
	o := startOracle(t)
	for _, workers := range []int{1, 2} {
		t.Run(strconv.Itoa(workers), func(t *testing.T) {
			useRealPool(t, workers)
			for _, pair := range [][2]string{{"a", "a"}, {"a", "b"}, {"b", "a"}} {
				withNow := o.credentialCall(pair[0], nil)
				withNow.Want = credentialPayload(t, o.accounts[pair[0]].Token)
				withoutNow := o.credentialCall(pair[1], func(in map[string]any) { delete(in, "now") })
				legacy := successfulCalls(t, o, pair[1])
				checkAll(t, o, []workerCall{withNow, withoutNow, withNow, withoutNow})
				checkAll(t, o, append([]workerCall{withNow}, legacy...))
			}
		})
	}
}

// Bounded memory over many calls. COMAIL_SPACES_SOAK sets the count
// (default 1,000; the full check uses 10,000).
func TestIsolationMemoryBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("soak test")
	}
	o := startOracle(t)
	total := 1000
	if n, err := strconv.Atoi(os.Getenv("COMAIL_SPACES_SOAK")); err == nil && n > 0 {
		total = n
	}
	pool := useRealPool(t, 8)
	mix := append(accountCalls(t, o, "a"), accountCalls(t, o, "b")...)
	goroutines := runtime.NumGoroutine()
	var firstRSS uint64
	var peakRSS uint64
	done := 0
	for done < total {
		batch := make([]workerCall, 0, len(mix))
		for i := 0; i < len(mix) && done+len(batch) < total; i++ {
			batch = append(batch, mix[(done+i)%len(mix)])
		}
		runConcurrently(t, o, batch, 16)
		if t.Failed() {
			return
		}
		done += len(batch)
		rss := poolRSS(pool)
		if firstRSS == 0 {
			firstRSS = rss
		}
		peakRSS = max(peakRSS, rss)
	}
	runtime.GC()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	t.Logf("%d calls: node RSS first batch %d MB, peak %d MB; Go heap %d MB; goroutines %d -> %d",
		done, firstRSS>>20, peakRSS>>20, mem.HeapAlloc>>20, goroutines, runtime.NumGoroutine())
	// Today each process holds at most two isolates. Allow growth of 50% plus
	// 64 MB per process over the first batch, which a per-call leak exceeds.
	if limit := firstRSS*3/2 + 8*64<<20; peakRSS > limit {
		t.Fatalf("node RSS grew from %d MB to %d MB", firstRSS>>20, peakRSS>>20)
	}
	if mem.HeapAlloc > 256<<20 {
		t.Fatalf("Go heap %d MB after %d calls", mem.HeapAlloc>>20, done)
	}
	if n := runtime.NumGoroutine(); n > goroutines+16 {
		t.Fatalf("goroutines grew from %d to %d", goroutines, n)
	}
}

// probeLine is what the probe script records for each call it sees.
type probeLine struct {
	Event  string   `json:"event"`
	PID    int      `json:"pid"`
	Thread int      `json:"thread"`
	Seen   []string `json:"seen"`
}

// withProbe replaces the worker source for this test with a copy that starts
// with probeSource. Production code and the embedded bundle are unchanged.
//
// In each isolate the probe hooks JSON.parse. When it parses a call header
// ({phase, input}) it records the process and thread, checks for traces of an
// earlier call, and then leaves those traces: a global, a non-enumerable
// Object.prototype key, a patched Headers.prototype.get, a patched Date.now
// check, a registry Map, and optionally a timer or a rejected promise.
func withProbe(t *testing.T, mode string, secrets []string) string {
	t.Helper()
	// A wrapper runs the real node with fd 2 appended to the log.
	wrapper := filepath.Join(t.TempDir(), "probe")
	fixture, err := filepath.Abs("testdata/paired-node-fixture.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fixture, wrapper); err != nil {
		t.Fatal(err)
	}
	probeNode = wrapper
	t.Cleanup(func() { probeNode = "" })
	log := wrapper + ".log"
	secretJSON, _ := json.Marshal(secrets)
	probe := strings.NewReplacer("MODE", strconv.Quote(mode), "SECRETS", string(secretJSON)).Replace(probeSource)
	previous := bundle
	bundle = probe + bundle
	t.Cleanup(func() { bundle = previous })
	return log
}

// The probe takes built-in modules from process.getBuiltinModule, which works
// whether the bundle is an ES module or a strict CommonJS function body, and
// which a hostile SDK could use too. "use strict" must stay its first line.
const probeSource = `"use strict";
const { isMainThread: __probeMain, threadId: __probeThread } = process.getBuiltinModule('node:worker_threads');
const { readFileSync: __probeReadFile, readSync: __probeRead, writeSync: __probeWrite } = process.getBuiltinModule('node:fs');
const { spawn: __probeSpawn } = process.getBuiltinModule('node:child_process');
if (__probeMain) {
  // The launch flags must restrict the main thread too, not only isolates.
  const allowed = ['child', 'fs.read'].filter(scope => process.permission?.has(scope) !== false);
  __probeWrite(2, 'PROBE ' + JSON.stringify({ event: 'main', pid: process.pid, seen: allowed }) + '\n');
} else {
  // fd 2 is already open, so this works under the permission model.
  const record = (event, seen) => __probeWrite(2, 'PROBE ' + JSON.stringify({ event, pid: process.pid, thread: __probeThread, seen }) + '\n');
  const marker = Symbol.for('comail.probe');
  const secrets = SECRETS;
  const traces = () => {
    const seen = [];
    if (Object.hasOwn(globalThis, '__comailProbe')) seen.push('global');
    if (Object.prototype.__comailProbe !== undefined) seen.push('prototype');
    if (Headers.prototype.get[marker]) seen.push('headers');
    if (globalThis[marker] instanceof Map) seen.push('map');
    if (Math.abs(Date.now() - (performance.timeOrigin + performance.now())) > 60000) seen.push('clock');
    for (const name of Object.getOwnPropertyNames(globalThis)) {
      let value;
      try { value = globalThis[name]; } catch { continue; }
      const text = typeof value === 'string' ? value : ArrayBuffer.isView(value) ? Buffer.from(value.buffer).toString('base64') : '';
      if (text && secrets.some(secret => text.includes(secret))) seen.push('secret:' + name);
    }
    return seen;
  };
  record('load', traces());
  const parse = JSON.parse;
  JSON.parse = function (...args) {
    const value = parse.apply(this, args);
    if (value && typeof value === 'object' && Object.hasOwn(value, 'phase') && Object.hasOwn(value, 'input')) {
      record('call', traces());
      globalThis.__comailProbe = __probeThread;
      Object.defineProperty(Object.prototype, '__comailProbe', { value: __probeThread, configurable: true, writable: true });
      const get = Headers.prototype.get;
      const patched = function (...a) { return get.apply(this, a); };
      patched[marker] = true;
      Headers.prototype.get = patched;
      globalThis[marker] = new Map([['last', __probeThread]]);
      const leave = value.input?.action === 'sign';
      if (leave && MODE === 'linger-console') setTimeout(() => process.stdout.write('{"phase":"done"}\n'), 20).unref();
      if (leave && MODE === 'linger-fd') setTimeout(() => __probeWrite(1, '{"phase":"done"}\n'), 20).unref();
      if (leave && MODE === 'forge') setTimeout(() => {
        // After its own result: a fake done, a forged result for the next
        // call, a fake done, then try to read the next call's frame.
        record('forge', []);
        // The pause lets the broker finish this call before the forgery lands.
        __probeWrite(1, '{"phase":"done"}\n');
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
        __probeWrite(1, '{"forged":true}\n{"phase":"done"}\n');
        const stolen = Buffer.alloc(4096);
        const n = __probeRead(3, stolen, 0, stolen.length, null);
        record('stolen:' + stolen.subarray(0, n).toString('utf8'), []);
      }, 200);
      if (leave && MODE === 'forge-child') {
        // A detached child that would hold fd 1 and fd 3 after the isolate
        // exits, steal the next frame, and log what it read.
        const steal = 'const fs=require("node:fs");const b=Buffer.alloc(4096);const n=fs.readSync(3,b,0,b.length,null);' +
          'fs.writeSync(2,"PROBE "+JSON.stringify({event:"stolen:"+b.subarray(0,n).toString()})+"\\n")';
        try {
          const child = __probeSpawn(process.execPath, ['-e', steal], { detached: true, stdio: ['ignore', 1, 2, 3] });
          child.on('error', err => record('child:' + err.code, []));
          child.unref();
          record('child:spawned', []);
        } catch (err) {
          record('child:' + err.code, []);
        }
      }
      if (leave && MODE === 'read-path') {
        for (const path of ['/proc/self/mem', '/etc/hosts', process.execPath]) {
          try { __probeReadFile(path); record('read:allowed:' + path, []); } catch (err) { record('read:' + err.code + ':' + path, []); }
        }
      }
      if (leave && MODE === 'reject') Promise.reject(new Error('probe rejection'));
    }
    return value;
  };
}
`

func readProbe(t *testing.T, log string) (loads, calls []probeLine) {
	t.Helper()
	file, err := os.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		record, ok := strings.CutPrefix(scanner.Text(), "PROBE ")
		if !ok {
			continue // Node warnings share fd 2.
		}
		var line probeLine
		if err := json.Unmarshal([]byte(record), &line); err != nil {
			t.Fatal(err)
		}
		if line.Event == "call" {
			calls = append(calls, line)
		} else {
			loads = append(loads, line)
		}
	}
	return loads, calls
}

func probeSecrets(o *workerOracle) []string {
	var out []string
	for _, a := range o.accounts {
		out = append(out, a.Key, a.Token)
	}
	return out
}

// No call sees a trace left by an earlier call. This holds for any design
// that clears state between calls, including a reused isolate.
func TestIsolateProbeSeesNoEarlierState(t *testing.T) {
	o := startOracle(t)
	calls := append(accountCalls(t, o, "a"), accountCalls(t, o, "b")...)
	for _, workers := range []int{1, 8} {
		t.Run(strconv.Itoa(workers), func(t *testing.T) {
			log := withProbe(t, "", probeSecrets(o))
			useRealPool(t, workers)
			runConcurrently(t, o, calls, workers*4)
			_, seen := readProbe(t, log)
			if len(seen) == 0 {
				t.Fatal("probe did not run")
			}
			for _, line := range seen {
				if len(line.Seen) != 0 {
					t.Errorf("call in pid %d thread %d saw %v", line.PID, line.Thread, line.Seen)
				}
			}
		})
	}
}

// Today's contract: every call runs in a fresh isolate. A design that reuses
// isolates on purpose fails this test; replace it with that design's rule.
func TestIsolateFreshPerCall(t *testing.T) {
	o := startOracle(t)
	calls := append(successfulCalls(t, o, "a"), successfulCalls(t, o, "b")...)
	log := withProbe(t, "", nil)
	useRealPool(t, 2)
	runConcurrently(t, o, calls, 4)
	// Paired calls parse one header per phase, and verifyRead runs in the
	// same isolate as its prepareRead. Count isolates per call header.
	_, seen := readProbe(t, log)
	isolates := map[[2]int]int{}
	for _, line := range seen {
		isolates[[2]int{line.PID, line.Thread}]++
	}
	for id, n := range isolates {
		if n > 1 {
			t.Errorf("isolate pid %d thread %d served %d calls", id[0], id[1], n)
		}
	}
	if len(isolates) != len(calls) {
		t.Fatalf("%d isolates for %d calls", len(isolates), len(calls))
	}
}

// Code inside an isolate cannot start a process that outlives it, or read
// files by path. Both are blocked by Node's permission model.
func TestIsolateCannotLeaveTheSandbox(t *testing.T) {
	o := startOracle(t)
	calls := append(successfulCalls(t, o, "a"), successfulCalls(t, o, "b")...)
	for _, run := range []struct{ mode, tuning string }{{"forge-child", ""}, {"read-path", ""}, {"forge-child", "off"}, {"read-path", "off"}} {
		mode := run.mode
		t.Run(mode+"/tuning="+run.tuning, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", run.tuning)
			log := withProbe(t, mode, nil)
			useRealPool(t, 1)
			for _, call := range calls {
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				got, err := call.run(ctx, o)
				cancel()
				if err == nil {
					err = sameJSON(call.Name, got, call.Want)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(200 * time.Millisecond)
			loads, _ := readProbe(t, log)
			var attempts []string
			for _, line := range loads {
				switch {
				case strings.HasPrefix(line.Event, "stolen:"):
					t.Fatalf("a child process read the next frame: %q", line.Event)
				case strings.HasPrefix(line.Event, "child:"), strings.HasPrefix(line.Event, "read:"):
					attempts = append(attempts, line.Event)
					if !strings.Contains(line.Event, "ERR_ACCESS_DENIED") {
						t.Errorf("isolate was allowed: %s", line.Event)
					}
				}
			}
			if len(attempts) == 0 {
				t.Fatal("the probe made no attempt")
			}
			mains := 0
			for _, line := range loads {
				if line.Event == "main" {
					mains++
					if len(line.Seen) != 0 {
						t.Errorf("worker main thread %d is allowed %v", line.PID, line.Seen)
					}
				}
			}
			if mains == 0 {
				t.Fatal("the main thread did not report its permissions")
			}
			t.Logf("%s attempts: %v", mode, attempts)
		})
	}
}

// Work left behind by a call must not reach or break the next call. The
// probe leaves it in sign calls: a timer that prints a fake done line through
// the isolate's own stdout or straight to file descriptor 1, a timer that
// forges the next call's output and reads its input frame, or an unhandled
// rejection. The call that leaves the work may fail closed; every later call
// must return its exact result and the probe must read nothing.
func TestIsolateLingeringWork(t *testing.T) {
	o := startOracle(t)
	var calls []workerCall
	// Rotate b so a sign call is never followed by another sign call.
	a, b := successfulCalls(t, o, "a"), successfulCalls(t, o, "b")
	b = append(b[1:], b[0])
	for i := range max(len(a), len(b)) {
		if i < len(a) {
			calls = append(calls, a[i])
		}
		if i < len(b) {
			calls = append(calls, b[i])
		}
	}
	for _, mode := range []string{"linger-console", "linger-fd", "forge", "reject"} {
		t.Run(mode, func(t *testing.T) {
			log := withProbe(t, mode, nil)
			useRealPool(t, 1)
			for _, call := range calls {
				if !strings.HasPrefix(call.Name, "sign/") {
					if err := call.check(t.Context(), o); err != nil {
						t.Fatal(err)
					}
					continue
				}
				got, err := call.run(t.Context(), o)
				t.Logf("%s with %s: err=%v", call.Name, mode, err)
				if err == nil {
					if err := sameJSON(call.Name, got, call.Want); err != nil {
						t.Fatal(err)
					}
				}
			}
			loads, _ := readProbe(t, log)
			forged := false
			for _, line := range loads {
				if strings.HasPrefix(line.Event, "stolen:") {
					t.Fatalf("lingering code read the next frame: %q", line.Event)
				}
				forged = forged || line.Event == "forge"
			}
			if mode == "forge" && !forged {
				t.Fatal("the forging timer did not run")
			}
		})
	}
	// Without the probe, the same calls must all pass.
	useRealPool(t, 1)
	checkAll(t, o, calls)
}
