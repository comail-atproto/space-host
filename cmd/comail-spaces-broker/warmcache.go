package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	return exportWarmHintsWithin(warmcache.SnapshotBytes(), warmcache.SummaryBytes())
}

// exportWarmHintsWithin streams both sections into one compressed handover,
// so the export never holds the plain hints in memory. It halves both
// budgets until the result fits, so mail that compresses badly still hands
// over its newest part.
func exportWarmHintsWithin(snapshotBytes, summaryBytes int) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		out := warmcache.NewCompressed()
		err := writeWarmHints(out, snapshotBytes, summaryBytes)
		var encoded []byte
		if err == nil {
			encoded, err = out.Bytes()
		}
		if !errors.Is(err, warmcache.ErrInvalid) || attempt == 3 {
			return encoded, err
		}
		snapshotBytes, summaryBytes = snapshotBytes/2, summaryBytes/2
	}
}

// writeWarmHints writes the JSON of a warmHints value.
func writeWarmHints(w io.Writer, snapshotBytes, summaryBytes int) error {
	if _, err := io.WriteString(w, `{"Snapshots":`); err != nil {
		return err
	}
	if err := officialspaces.WriteSnapshotHints(w, snapshotBytes); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `,"Summaries":`); err != nil {
		return err
	}
	if err := authorityv3.WriteSummaryHints(w, summaryBytes); err != nil {
		return err
	}
	_, err := io.WriteString(w, "}")
	return err
}

// chooseWarmSource picks exactly one copy to import. The live peer's copy is
// the freshest and wins whenever it carries any hints. A peer with empty
// caches must not discard this slot's stored checkpoint, and the two copies
// are never merged, so an older copy cannot displace fresher entries.
func chooseWarmSource(pulled, restored []byte) []byte {
	if warmHintCount(pulled) > 0 {
		return pulled
	}
	return restored
}

// warmHintCount reports how many hints a copy carries; an unreadable copy
// counts as none.
func warmHintCount(data []byte) int {
	decoded, err := warmcache.Decode(data)
	if err != nil {
		return 0
	}
	var hints warmHints
	if json.Unmarshal(decoded, &hints) != nil {
		return 0
	}
	count := 0
	for _, section := range []json.RawMessage{hints.Snapshots, hints.Summaries} {
		entries, err := warmcache.Decode(section)
		if err != nil {
			return 0
		}
		var list []json.RawMessage
		if json.Unmarshal(entries, &list) != nil {
			return 0
		}
		count += len(list)
	}
	return count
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
	if data := chooseWarmSource(pulled, restored); len(data) > 0 {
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
