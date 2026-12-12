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

// Saves run off the request path. Hash only the encoded hints: unchanged
// exports need no new memfd, and a failed save must still be retried.
func startPeriodicWarmCache(interval time.Duration, export func() ([]byte, error), save func([]byte) error) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var last [sha256.Size]byte
		var saved bool
		for {
			// Jitter each wait between 90% and 100% of the configured interval.
			jitter := interval / 10
			timer := time.NewTimer(interval - jitter + time.Duration(rand.Int64N(int64(jitter)+1)))
			select {
			case <-stop:
				timer.Stop()
				return
			case <-timer.C:
			}
			data, err := export()
			if err == nil {
				sum := sha256.Sum256(data)
				if saved && sum == last {
					continue
				}
				err = save(data)
				saved = err == nil
				if err == nil {
					last = sum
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
	data, err := warmcache.Restore()
	if err != nil {
		fmt.Fprintln(os.Stderr, "warm cache restore ignored")
	}
	if peer := os.Getenv("COMAIL_WARM_CACHE_PEER"); peer != "" {
		// The live peer has a fresh copy of the active cache.
		if pulled, err := warmcache.Pull(peer); err == nil {
			data = pulled
		}
	}
	if len(data) > 0 {
		if err := importWarmHints(data); err != nil {
			fmt.Fprintln(os.Stderr, "warm cache hints ignored")
		}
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
