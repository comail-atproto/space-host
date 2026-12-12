//go:build capacity && linux

package authorityv3

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

func TestCapacityCrashRestoresPeriodicCopy(t *testing.T) {
	c := capacityOptions
	c.Accounts, c.Tabs, c.Mailbox, c.Workers = 2, 1, 2, 1
	c.Scale, c.CacheBytes, c.SummaryBytes = 1, 1<<20, 1<<20
	c.Latency, c.Slow, c.Tail = 0, 0, 0
	c.WarmCacheInterval = 20 * time.Millisecond
	c.RestartMode = "kill-warm"
	pds := capacityPDS(t, c)
	store := capacityNewFDStore(t)
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	reservation.Close()
	broker := capacityStartBroker(t, c, pds, address, store, false)
	defer func() {
		if broker != nil {
			broker.stop(t)
		}
	}()
	handler := capacityHandler(t, pds, 0)
	client := &capacityClient{base: "http://" + address, client: &http.Client{Timeout: 10 * time.Second}, targets: []Target{handler.target}, started: time.Now()}
	if client.inventory(context.Background(), 0, "warmup") == nil {
		t.Fatal("warmup failed")
	}
	// Wait for a periodic copy containing both populated caches, not an empty startup copy.
	deadline := time.Now().Add(10 * time.Second)
	for {
		store.sync(t)
		if store.hintCount(t) >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no populated periodic copy")
		}
		time.Sleep(20 * time.Millisecond)
	}
	broker.kill(t)
	broker = nil
	store.sync(t)
	present, age := store.copyAt(time.Now())
	if !present || age == nil || *age < 0 {
		t.Fatal("periodic copy missing after SIGKILL")
	}
	for _, warm := range []bool{true, false} {
		before := capacityPDSStats(t, client.client, pds)
		broker = capacityStartBroker(t, c, pds, address, store, warm)
		if client.inventory(context.Background(), 0, "measured") == nil {
			t.Fatal("read after SIGKILL failed")
		}
		summary := broker.stop(t)
		broker = nil
		after := capacityPDSStats(t, client.client, pds)
		exports := capacityPDSRoute(after, "getRepo") - capacityPDSRoute(before, "getRepo")
		wantExports := 1
		if warm {
			wantExports = 0
		}
		if exports != wantExports {
			t.Fatalf("warm=%v: full repository exports=%d, want %d", warm, exports, wantExports)
		}
		if warm && (summary.RestoredSnapshots < 1 || summary.RestoredSummaries < 2) {
			t.Fatalf("restore did not populate both caches: %+v", summary)
		}
		if !warm && (summary.RestoredSnapshots != 0 || summary.RestoredSummaries != 0) {
			t.Fatal("cold broker inherited hints")
		}
	}
}

func TestCapacityFDStoreReplacementAndRemoval(t *testing.T) {
	store := capacityNewFDStore(t)
	t.Setenv("NOTIFY_SOCKET", store.path)
	if present, age := store.copyAt(time.Now()); present || age != nil {
		t.Fatal("empty store reported a copy")
	}
	var last []byte
	for _, raw := range []string{`{"generation":1}`, `{"generation":2}`} {
		data, err := warmcache.Encode([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := warmcache.Save(data); err != nil {
			t.Fatal(err)
		}
		store.sync(t)
		last = data
	}
	store.mu.Lock()
	data := make([]byte, len(last))
	_, err := store.stored.ReadAt(data, 0)
	store.mu.Unlock()
	if err != nil || !bytes.Equal(data, last) {
		t.Fatal("store did not retain the last completed generation")
	}
	// A crash in the remove/add window must leave the replacement cold.
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: store.path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Write([]byte("FDSTOREREMOVE=1\nFDNAME=comail-warmcache"))
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	store.sync(t)
	if present, age := store.copyAt(time.Now()); present || age != nil {
		t.Fatal("removed copy was retained")
	}
}
