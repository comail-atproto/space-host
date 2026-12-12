package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/warmcache"
)

type warmHints struct {
	Snapshots json.RawMessage
	Summaries json.RawMessage
}

const warmCacheRefreshInterval = 30 * time.Minute

func exportWarmHints() ([]byte, error) {
	snapshots, err := officialspaces.ExportSnapshotHints(warmcache.CacheBytes)
	if err != nil {
		return nil, err
	}
	summaries, err := authorityv3.ExportSummaryHints(warmcache.CacheBytes)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(warmHints{snapshots, summaries})
	if err != nil {
		return nil, err
	}
	return warmcache.Encode(data)
}

// importWarmSources imports the live peer's copy first, because it is the
// freshest, then this slot's own stored copy. Imports keep entries that are
// already present, so the stored copy only fills what the peer lacks. An idle
// peer with empty caches therefore cannot discard a crashed slot's checkpoint.
func importWarmSources(importHints func([]byte) error, sources ...[]byte) bool {
	ok := true
	for _, data := range sources {
		if len(data) > 0 && importHints(data) != nil {
			ok = false
		}
	}
	return ok
}

func importWarmHints(data []byte) error {
	decoded, err := warmcache.Decode(data)
	if err != nil {
		return err
	}
	var hints warmHints
	if json.Unmarshal(decoded, &hints) != nil {
		return warmcache.ErrInvalid
	}
	// Check both section versions and checksums before importing either.
	if _, err := warmcache.Decode(hints.Snapshots); err != nil {
		return err
	}
	if _, err := warmcache.Decode(hints.Summaries); err != nil {
		return err
	}
	if err := officialspaces.ImportSnapshotHints(hints.Snapshots); err != nil {
		return err
	}
	return authorityv3.ImportSummaryHints(hints.Summaries)
}

func warmCacheInterval() time.Duration {
	interval, err := time.ParseDuration(os.Getenv("COMAIL_WARM_CACHE_INTERVAL"))
	if err != nil || interval <= 0 {
		return 5 * time.Minute
	}
	return interval
}

// Saves run off the request path. Refresh unchanged hints periodically because
// a queued FDSTORE notification does not confirm that systemd kept the FD.
func startPeriodicWarmCache(interval time.Duration, export func() ([]byte, error), save func([]byte) error) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var last [sha256.Size]byte
		var lastSaved time.Time
		for {
			// Jitter the interval, but wake sooner when a refresh is due.
			jitter := interval / 10
			wait := interval - jitter + time.Duration(rand.Int64N(int64(jitter)+1))
			if !lastSaved.IsZero() {
				if refreshIn := time.Until(lastSaved.Add(warmCacheRefreshInterval)); refreshIn > 0 && refreshIn < wait {
					wait = refreshIn
				}
			}
			timer := time.NewTimer(wait)
			select {
			case <-stop:
				timer.Stop()
				return
			case <-timer.C:
			}
			data, err := export()
			if err == nil {
				sum := sha256.Sum256(data)
				if !lastSaved.IsZero() && sum == last && time.Since(lastSaved) < warmCacheRefreshInterval {
					continue
				}
				err = save(data)
				if err == nil {
					last = sum
					lastSaved = time.Now()
				} else {
					lastSaved = time.Time{}
				}
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "warm cache periodic store unavailable")
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stop); <-done }) }
}

// startWarmCache is best-effort: any failure starts the broker with cold
// caches instead of stopping it.
func startWarmCache() func() {
	path := os.Getenv("COMAIL_WARM_CACHE_SOCKET")
	if path == "" {
		return func() {}
	}
	if err := warmcache.Harden(); err != nil {
		fmt.Fprintln(os.Stderr, "warm cache disabled: cannot protect process memory")
		return func() {}
	}
	restored, err := warmcache.Restore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "warm cache restore ignored")
	}
	var pulled []byte
	if peer := os.Getenv("COMAIL_WARM_CACHE_PEER"); peer != "" {
		pulled, _ = warmcache.Pull(peer)
	}
	if !importWarmSources(importWarmHints, pulled, restored) {
		fmt.Fprintln(os.Stderr, "warm cache hints ignored")
	}
	// Peer pulls and periodic saves share the export budget.
	var exportMu sync.Mutex
	export := func() ([]byte, error) {
		exportMu.Lock()
		defer exportMu.Unlock()
		return exportWarmHints()
	}
	closePeer, err := warmcache.Serve(path, export)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warm cache handoff socket unavailable")
		closePeer = func() {}
	}
	stopPeriodic := startPeriodicWarmCache(warmCacheInterval(), export, warmcache.Save)
	return func() {
		stopPeriodic()
		closePeer()
		data, err := export()
		if err == nil {
			err = warmcache.Save(data)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "warm cache shutdown store unavailable")
		}
	}
}
