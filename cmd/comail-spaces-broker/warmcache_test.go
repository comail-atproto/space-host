package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/comail-atproto/space-host/internal/warmcache"
)

func TestWarmHintsRejectCorruptOrOldSections(t *testing.T) {
	empty, err := warmcache.Encode([]byte(`[]`))
	if err != nil {
		t.Fatal(err)
	}
	old := bytes.Replace(empty, []byte(`"version":1`), []byte(`"version":0`), 1)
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
