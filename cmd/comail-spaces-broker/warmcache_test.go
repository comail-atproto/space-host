package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

func TestWarmHintsRejectCorruptOrOldSections(t *testing.T) {
	empty, err := warmcache.Encode([]byte(`[]`))
	if err != nil {
		t.Fatal(err)
	}
	old := bytes.Replace(empty, []byte(`"version":2`), []byte(`"version":1`), 1)
	for _, hints := range []warmHints{{old, empty}, {empty, old}, {empty, json.RawMessage(`{}`)}} {
		data, err := json.Marshal(hints)
		if err != nil {
			t.Fatal(err)
		}
		store, err := warmcache.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := importWarmHints(store); err == nil {
			t.Fatal("accepted invalid cache section")
		}
	}
}

func TestPeriodicWarmCacheSavesChangesAndRetriesFailures(t *testing.T) {
	var revision atomic.Int64
	revision.Store(1)
	attempts := make(chan string, 32)
	var fail atomic.Bool
	fail.Store(true)
	stop := startPeriodicWarmCache(5*time.Millisecond, func() ([]byte, error) {
		return []byte{byte(revision.Load())}, nil
	}, func(data []byte) error {
		attempts <- string(data)
		if fail.Swap(false) {
			return errors.New("synthetic save failure")
		}
		return nil
	})
	defer stop()
	wait := func(want byte) {
		t.Helper()
		select {
		case got := <-attempts:
			if got != string([]byte{want}) {
				t.Fatalf("saved %q, want revision %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("periodic save did not happen")
		}
	}
	wait(1) // A failed save must leave the worker running and be retried.
	wait(1)
	select {
	case <-attempts:
		t.Fatal("saved unchanged hints")
	case <-time.After(30 * time.Millisecond):
	}
	revision.Store(2)
	wait(2)
}

func TestPeriodicWarmCacheRetriesExportFailure(t *testing.T) {
	var calls atomic.Int64
	saved := make(chan struct{}, 1)
	stop := startPeriodicWarmCache(time.Millisecond, func() ([]byte, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("synthetic export failure")
		}
		return []byte("hints"), nil
	}, func([]byte) error { saved <- struct{}{}; return nil })
	defer stop()
	select {
	case <-saved:
	case <-time.After(5 * time.Second):
		t.Fatal("export failure stopped periodic saves")
	}
}

func TestPeriodicWarmCacheRetriesAfterReplacementEmptiesStore(t *testing.T) {
	var revision atomic.Int64
	revision.Store(1)
	stored := make(chan byte, 4)
	stop := startPeriodicWarmCache(time.Millisecond, func() ([]byte, error) {
		return []byte{byte(revision.Load())}, nil
	}, func(data []byte) error {
		if data[0] == 2 {
			stored <- 0 // Removal succeeded, but adding the replacement failed.
			revision.Store(1)
			return errors.New("synthetic replacement failure")
		}
		stored <- data[0]
		return nil
	})
	defer stop()
	wait := func(want byte) {
		t.Helper()
		select {
		case got := <-stored:
			if got != want {
				t.Fatalf("stored revision %d, want %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("store was not restored after failed replacement")
		}
	}
	wait(1)
	revision.Store(2)
	wait(0)
	wait(1) // The same hints as the last successful save must be saved again.
}

func TestPeriodicWarmCacheRefreshesUnchangedHints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := make(chan time.Time, 4)
		stop := startPeriodicWarmCache(time.Minute, func() ([]byte, error) {
			return []byte("unchanged hints"), nil
		}, func([]byte) error {
			// A queued notification can succeed even if systemd drops the FD.
			attempts <- time.Now()
			return nil
		})
		defer stop()
		time.Sleep(29 * time.Minute)
		synctest.Wait()
		if len(attempts) != 1 {
			t.Fatalf("recent unchanged saves: %d, want 1", len(attempts))
		}
		previous := <-attempts
		for range 2 {
			time.Sleep(time.Until(previous.Add(30 * time.Minute)))
			synctest.Wait()
			if len(attempts) != 1 {
				t.Fatalf("unchanged saves: %d, want 1", len(attempts))
			}
			current := <-attempts
			if age := current.Sub(previous); age != 30*time.Minute {
				t.Fatalf("unchanged save age: %v", age)
			}
			previous = current
		}
	})
}

func TestWarmCacheInterval(t *testing.T) {
	for _, value := range []string{"", "bad", "0", "-1s", "999999999999h"} {
		t.Setenv("COMAIL_WARM_CACHE_INTERVAL", value)
		if got := warmCacheInterval(); got != 5*time.Minute {
			t.Fatalf("interval %q: %v", value, got)
		}
	}
	t.Setenv("COMAIL_WARM_CACHE_INTERVAL", "2s")
	if got := warmCacheInterval(); got != 2*time.Second {
		t.Fatalf("configured interval: %v", got)
	}
}

func TestWarmCacheDisabledWithoutSocket(t *testing.T) {
	t.Setenv("COMAIL_WARM_CACHE_SOCKET", "")
	closeCache := startWarmCache()
	closeCache()
}

// A warm cache is an optimization; a bad socket path must not stop the broker.
func TestWarmCacheUnavailableSocketStartsCold(t *testing.T) {
	t.Setenv("COMAIL_WARM_CACHE_SOCKET", t.TempDir()+"/missing/broker.sock")
	closeCache := startWarmCache()
	closeCache()
}

func TestWarmSourcesKeepCheckpointWhenPeerIsEmpty(t *testing.T) {
	var imported []string
	record := func(data []byte) error {
		imported = append(imported, string(data))
		return nil
	}
	// An idle peer answered with nothing useful; the stored checkpoint must
	// still be imported, after the peer's copy.
	if !importWarmSources(record, []byte("peer"), []byte("checkpoint")) {
		t.Fatal("import reported failure")
	}
	if len(imported) != 2 || imported[0] != "peer" || imported[1] != "checkpoint" {
		t.Fatalf("imported %q, want peer then checkpoint", imported)
	}
	imported = nil
	if !importWarmSources(record, nil, []byte("checkpoint")) || len(imported) != 1 || imported[0] != "checkpoint" {
		t.Fatalf("imported %q, want checkpoint only", imported)
	}
	failing := func([]byte) error { return warmcache.ErrInvalid }
	if importWarmSources(failing, []byte("peer"), []byte("checkpoint")) {
		t.Fatal("a rejected source must be reported")
	}
}
