package spacesdk

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The bundle runs as the body of a compiled function. Reading caller on a
// strict function throws, so this checks that the bundle really runs strict.
func TestBundleRunsInStrictMode(t *testing.T) {
	node := os.Getenv("COMAIL_SPACES_NODE")
	if node == "" {
		node = "node"
	}
	cmd := exec.CommandContext(t.Context(), node, "--jitless", "-e", `
		const source = require('node:fs').readFileSync(0, 'utf8');
		const fn = require('node:vm').compileFunction(source, ['require']);
		try { fn.caller; console.log('sloppy'); } catch (error) { console.log(error instanceof TypeError ? 'strict' : 'other'); }`)
	cmd.Stdin = strings.NewReader(bundle)
	output, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(output)) != "strict" {
		t.Fatalf("bundle mode = %q, err %v", output, err)
	}
}

func TestIsolateTuningLoadsTheSDKFromTheCodeCache(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{{"", "accepted"}, {"off", "off"}} {
		t.Run("tuning="+tc.mode, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", tc.mode)
			t.Setenv("COMAIL_SPACES_WORKERS", "1")
			pairedFixtureNode(t, "real")
			input := privateReadInput(t)
			for _, action := range []string{"sign", "encapsulate", "sign"} {
				input["action"] = action
				var output any
				if err := Call(t.Context(), input, nil, &output); err != nil {
					t.Fatalf("%s: %v", action, err)
				}
			}
			pool := defaultPool()
			if len(pool.idle) != 1 || pool.idle[0].codeCache != tc.want {
				t.Fatalf("code cache = %q, want %q", pool.idle[0].codeCache, tc.want)
			}
		})
	}
}

func TestStartupCacheIncludesSDKInitializationWithoutReadingCallData(t *testing.T) {
	t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", "")
	log := withPrefix(t, `{ const wt = process.getBuiltinModule('node:worker_threads');
  const fs = process.getBuiltinModule('node:fs');
  if (wt.isMainThread) {
    const Worker = wt.Worker;
    wt.Worker = class extends Worker {
      constructor(entry, options) {
        if (String(entry).includes('postMessage')) {
          options.workerData = { ...options.workerData, cacheWarmupProbe: true };
          fs.writeSync(2, 'COLD-CACHE ' + options.workerData.cache.length + '\n');
        }
        super(entry, options);
      }
    };
  } else if (wt.workerData.cacheWarmupProbe) {
    let sdkLoaded = false;
    const load = require;
    require = name => {
      if (name === 'crypto' || name === 'node:crypto') sdkLoaded = true;
      return load(name);
    };
    const send = wt.parentPort.postMessage.bind(wt.parentPort);
    wt.parentPort.postMessage = message => {
      if (sdkLoaded) fs.writeSync(2, 'WARMUP-SDK\n');
      if (message?.cache) fs.writeSync(2, 'WARM-CACHE ' + message.cache.length + '\n');
      send(message);
    };
    const parse = JSON.parse;
    JSON.parse = (...args) => { fs.writeSync(2, 'WARMUP-READ\n'); return parse(...args); };
  }
}`)
	if err := signOnce(t); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var cold, warm int
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "COLD-CACHE "); ok {
			cold, _ = strconv.Atoi(value)
		}
		if value, ok := strings.CutPrefix(line, "WARM-CACHE "); ok {
			warm, _ = strconv.Atoi(value)
		}
	}
	if cold == 0 || warm <= cold || !strings.Contains(string(data), "WARMUP-SDK") || strings.Contains(string(data), "WARMUP-READ") {
		t.Fatalf("startup must cache SDK initialization without reading a call: %s", data)
	}
}

func TestIsolateTuningSwitchAcceptsOnlyOff(t *testing.T) {
	for value, want := range map[string]bool{"off": true, "": false, "OFF": false, "0": false, "false": false, " off": false} {
		t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", value)
		if got := slices.Contains(workerEnv(), "COMAIL_SPACES_ISOLATE_TUNING=off"); got != want {
			t.Errorf("%q: tuning off = %v, want %v", value, got, want)
		}
	}
}

// The cache status is reported once, before the first call. A status line in
// place of the done frame is an invalid frame.
func TestCallRejectsStatusLineInPlaceOfDone(t *testing.T) {
	for _, mode := range []string{"ready-done", "cache-done"} {
		t.Run(mode, func(t *testing.T) {
			node := pairedFixtureNode(t, mode)
			verified, body, err := CallPaired(t.Context(), privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
				return PairedResponse{Body: io.NopCloser(strings.NewReader("response")), Verify: true}, nil
			}, new(any))
			if verified || body != nil || !errors.Is(err, ErrVerification) {
				t.Fatalf("status line as done = (%t, %v)", verified, err)
			}
			assertPairedWorkerReaped(t, node)
		})
	}
}

// Loading the SDK must not add globals. An isolate whose SDK load added one
// fails before it reads any call data.
func TestSDKGlobalFailsCallBeforeCallDataIsRead(t *testing.T) {
	t.Setenv("COMAIL_SPACES_WORKERS", "1")
	previous := bundle
	// The probe fixture appends fd 2 to its log; the broker discards it otherwise.
	bundle = `"use strict";
if (!process.getBuiltinModule('node:worker_threads').isMainThread) {
  Promise.resolve().then(() => { globalThis.__leaked = 1; });
  const parse = JSON.parse;
  JSON.parse = (...args) => { process.getBuiltinModule('node:fs').writeSync(2, 'PARSED\n'); return parse(...args); };
}
` + bundle
	t.Cleanup(func() { bundle = previous })
	node := pairedFixtureNode(t, "probe")
	input := privateReadInput(t)
	input["action"] = "sign"
	var output any
	if err := Call(t.Context(), input, nil, &output); !errors.Is(err, ErrVerification) {
		t.Fatalf("call after the SDK added a global: %v", err)
	}
	if log, err := os.ReadFile(node + ".log"); err != nil && !errors.Is(err, os.ErrNotExist) || strings.Contains(string(log), "PARSED") {
		t.Fatalf("isolate read call data after the SDK added a global (err %v)", err)
	}
}

// Workers that report tuning off while the broker did not ask for it are
// logged once, like a rejected cache.
func TestUnrequestedTuningOffIsLoggedOnce(t *testing.T) {
	t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", "")
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	tuningOffReported = sync.Once{}
	for range 2 {
		pairedFixtureNode(t, "ready-done") // reports tuning off
		_, _, _ = CallPaired(t.Context(), privateReadInput(t), func(context.Context, PreparedRead) (PairedResponse, error) {
			return PairedResponse{}, nil
		}, new(any))
	}
	if n := strings.Count(logs.String(), "isolate tuning is off"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}
}

// Each call isolate compiles the bundle from the code cache, not only the
// startup check. A test-only prefix reports what V8 said in that isolate.
func TestCallIsolatesLoadTheSDKFromTheCodeCache(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{{"", "false"}, {"off", "undefined"}} {
		t.Run("tuning="+tc.mode, func(t *testing.T) {
			t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", tc.mode)
			t.Setenv("COMAIL_SPACES_WORKERS", "1")
			previous := bundle
			bundle = `"use strict";
{ const { isMainThread, workerData } = process.getBuiltinModule('node:worker_threads');
  if (!isMainThread) process.getBuiltinModule('node:fs').writeSync(2, 'CACHE-REJECTED ' + workerData.cacheRejected + '\n'); }
` + bundle
			t.Cleanup(func() { bundle = previous })
			node := pairedFixtureNode(t, "probe")
			input := privateReadInput(t)
			for _, action := range []string{"sign", "encapsulate", "sign"} {
				input["action"] = action
				var output any
				if err := Call(t.Context(), input, nil, &output); err != nil {
					t.Fatalf("%s: %v", action, err)
				}
			}
			log, err := os.ReadFile(node + ".log")
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			for _, line := range strings.Split(string(log), "\n") {
				if value, ok := strings.CutPrefix(line, "CACHE-REJECTED "); ok {
					lines = append(lines, value)
				}
			}
			if len(lines) < 3 {
				t.Fatalf("only %d isolates reported: %q", len(lines), log)
			}
			for _, got := range lines {
				if got != tc.want {
					t.Fatalf("call isolate cachedDataRejected = %s, want %s", got, tc.want)
				}
			}
		})
	}
}

// withPrefix runs code before the bundle, in the worker's main thread and in
// every isolate, with fd 2 appended to the returned log.
func withPrefix(t *testing.T, code string) (log string) {
	t.Helper()
	t.Setenv("COMAIL_SPACES_WORKERS", "1")
	previous := bundle
	bundle = "\"use strict\";\n" + code + "\n" + bundle
	t.Cleanup(func() { bundle = previous })
	return pairedFixtureNode(t, "probe") + ".log"
}

// checkWorkerPrefix wraps Worker in the main thread. The cache check is the
// isolate whose entry posts a message back.
const checkWorkerPrefix = `{ const wt = process.getBuiltinModule('node:worker_threads');
  if (wt.isMainThread) {
    const Worker = wt.Worker;
    wt.Worker = class extends Worker {
      constructor(entry, options) {
        if (String(entry).includes('postMessage')) {
          process.getBuiltinModule('node:fs').writeSync(2, 'CHECK-EXECARGV ' + JSON.stringify(options.execArgv) + '\n');
          if (MODE === 'throw') entry = new URL('data:text/javascript,' + encodeURIComponent('throw new Error("check failed")'));
        }
        super(entry, options);
      }
    };
  } }`

func signOnce(t *testing.T) error {
	t.Helper()
	input := privateReadInput(t)
	input["action"] = "sign"
	var output any
	return Call(t.Context(), input, nil, &output)
}

// A cache check that fails leaves the worker serving calls, without the cache.
func TestCacheCheckFailureLeavesCallsWorking(t *testing.T) {
	t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", "") // the cache check runs only when tuned
	withPrefix(t, strings.ReplaceAll(checkWorkerPrefix, "MODE", "'throw'"))
	if err := signOnce(t); err != nil {
		t.Fatalf("call after a failed cache check: %v", err)
	}
	if pool := defaultPool(); len(pool.idle) != 1 || pool.idle[0].codeCache != "rejected" {
		t.Fatal("a failed cache check was not reported as rejected")
	}
}

// The cache check runs under the same permission model as call isolates.
func TestCacheCheckIsolateRunsUnderThePermissionModel(t *testing.T) {
	t.Setenv("COMAIL_SPACES_ISOLATE_TUNING", "") // the cache check runs only when tuned
	log := withPrefix(t, strings.ReplaceAll(checkWorkerPrefix, "MODE", "''"))
	if err := signOnce(t); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(data), `CHECK-EXECARGV ["--permission"]`) {
		t.Fatalf("cache check execArgv not pinned to --permission: %q, %v", data, err)
	}
}

// The bundle's require refuses modules the bundle does not use.
func TestBundleRequireAllowsOnlyItsBuiltins(t *testing.T) {
	log := withPrefix(t, `if (!process.getBuiltinModule('node:worker_threads').isMainThread) {
  for (const name of ['node:vm', 'node:module', 'node:child_process']) {
    let result = 'allowed';
    try { require(name); } catch (error) { result = error.message; }
    process.getBuiltinModule('node:fs').writeSync(2, 'REQUIRE ' + name + ' ' + result + '\n');
  }
}`)
	if err := signOnce(t); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"node:vm", "node:module", "node:child_process"} {
		if !strings.Contains(string(data), "REQUIRE "+name+" module not allowed") {
			t.Fatalf("bundle require gave %s: %q", name, data)
		}
	}
}

// A global added by the bundle's eager top-level code is caught too.
func TestGlobalAddedByEagerBundleCodeFailsCall(t *testing.T) {
	withPrefix(t, `if (!process.getBuiltinModule('node:worker_threads').isMainThread) globalThis.__eager = 1;`)
	if err := signOnce(t); !errors.Is(err, ErrVerification) {
		t.Fatalf("call after eager bundle code added a global: %v", err)
	}
}
