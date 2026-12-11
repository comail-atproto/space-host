package main

import (
	"encoding/json"
	"fmt"
	"os"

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
		// The live peer is newer than this slot's last shutdown store.
		if pulled, err := warmcache.Pull(peer); err == nil {
			data = pulled
		}
	}
	if len(data) > 0 {
		if err := importWarmHints(data); err != nil {
			fmt.Fprintln(os.Stderr, "warm cache hints ignored")
		}
	}
	closePeer, err := warmcache.Serve(path, exportWarmHints)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warm cache handoff socket unavailable")
		closePeer = func() {}
	}
	return func() {
		closePeer()
		data, err := exportWarmHints()
		if err == nil {
			err = warmcache.Save(data)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "warm cache shutdown store unavailable")
		}
	}
}
