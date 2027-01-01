package main

import (
	"math"
	"runtime/debug"
	"testing"
)

func TestConfigureMemoryLimitBoundsHeapWhenUnset(t *testing.T) {
	previous := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })

	debug.SetMemoryLimit(math.MaxInt64)
	t.Setenv("GOMEMLIMIT", "")
	t.Setenv("COMAIL_SPACES_SNAPSHOT_CACHE_BYTES", "4294967296")
	t.Setenv("COMAIL_SPACES_SUMMARY_CACHE_BYTES", "1073741824")
	t.Setenv("COMAIL_SPACES_HOT_MAILBOX_BYTES", "")
	t.Setenv("COMAIL_SPACES_DECODED_RECORD_BYTES", "")

	limit, applied := configureMemoryLimit()
	if !applied {
		t.Fatal("expected default memory limit when GOMEMLIMIT is unset")
	}
	want := defaultBrokerMemoryLimit()
	if limit != want || debug.SetMemoryLimit(-1) != want {
		t.Fatalf("limit=%d runtime=%d want=%d", limit, debug.SetMemoryLimit(-1), want)
	}
	// 4 GiB snapshots + 1 GiB summaries + 160 MiB auxiliary caches -> ~8.2 GiB.
	if limit < 8<<30 || limit > 9<<30 {
		t.Fatalf("10k-member default limit=%d outside expected 8..9 GiB range", limit)
	}
}

func TestConfigureMemoryLimitHonorsExplicitEnv(t *testing.T) {
	previous := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })

	for _, env := range []string{"3GiB", "8GiB", "off"} {
		t.Run(env, func(t *testing.T) {
			sentinel := int64(3 << 30)
			debug.SetMemoryLimit(sentinel)
			t.Setenv("GOMEMLIMIT", env)
			got, applied := configureMemoryLimit()
			if applied || got != sentinel || debug.SetMemoryLimit(-1) != sentinel {
				t.Fatalf("explicit GOMEMLIMIT=%q was overwritten: applied=%t got=%d", env, applied, got)
			}
		})
	}
}

func TestBrokerMemoryLimitFloorAndOverflow(t *testing.T) {
	if got := brokerMemoryLimitForCaches(0, -1, 1<<20); got != minBrokerMemoryLimit {
		t.Fatalf("small cache limit=%d want floor %d", got, minBrokerMemoryLimit)
	}
	if got := brokerMemoryLimitForCaches(math.MaxInt64, math.MaxInt64); got != maxBrokerMemoryLimit {
		t.Fatalf("overflow limit=%d want cap %d", got, maxBrokerMemoryLimit)
	}
}
