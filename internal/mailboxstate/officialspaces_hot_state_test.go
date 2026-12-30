package mailboxstate

import (
	"crypto/sha256"
	"reflect"
	"testing"
)

// withHotMailboxes gives one test its own unpacked-mailbox cache.
func withHotMailboxes(t *testing.T, maxBytes int) *hotMailboxCache {
	t.Helper()
	previous := hotMailboxes
	hotMailboxes = newHotMailboxCache(maxBytes)
	t.Cleanup(func() { hotMailboxes = previous })
	return hotMailboxes
}

func TestHotMailboxServesPrivateCopyWithoutUnpacking(t *testing.T) {
	cache := withHotMailboxes(t, 64<<20)
	state, err := reduceOfficialSpacesInventory(t.Context(), validOfficialInventory(t))
	if err != nil {
		t.Fatal(err)
	}
	state.messageStates[0].Keywords = []string{}
	state.messageStates[0].MembershipEpochs = map[string]string{"folder": "epoch"}
	state.seal = state.snapshotSeal()
	cached, err := cacheSourceState(state)
	if err != nil {
		t.Fatal(err)
	}
	kept := cache.get(cached.seal)
	if kept == nil || kept == state || cached.unpacked <= 0 {
		t.Fatal("new reduction not kept as a private copy")
	}
	// Break the packed bytes but keep their hash, so only the kept copy
	// can answer.
	data := cached.data
	cached.data = append([]byte(nil), data...)
	cached.data[len(cached.data)-1] ^= 1
	cached.seal = sha256.Sum256(cached.data)
	cache.put(cached.seal, kept, cached.unpacked)
	first, err := cached.expand()
	if err != nil {
		t.Fatalf("kept copy not served: %v", err)
	}
	second, err := cached.expand()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, state) || first == kept || &first.messages[0] == &second.messages[0] || &first.messages[0] == &kept.messages[0] {
		t.Fatal("hit did not give a private, equal copy")
	}
	first.messages[0].Record.SourceKey = "changed by one request"
	first.messageStates[0].MembershipEpochs["folder"] = "changed"
	if again, err := cached.expand(); err != nil || !reflect.DeepEqual(again, state) {
		t.Fatal("one request's change reached the kept copy")
	}

	// Unpacked from the bytes, it matches the original and is kept.
	cached.data, cached.seal = data, sha256.Sum256(data)
	withHotMailboxes(t, 64<<20)
	unpacked, err := cached.expand()
	if err != nil || !reflect.DeepEqual(unpacked, state) {
		t.Fatalf("unpacked state differs: %v", err)
	}
	if kept := hotMailboxes.get(cached.seal); kept == nil || kept == unpacked {
		t.Fatal("unpacked state not kept as a private copy")
	}
}

func TestHotMailboxChangedInMemoryIsDropped(t *testing.T) {
	cache := withHotMailboxes(t, 64<<20)
	state, err := reduceOfficialSpacesInventory(t.Context(), validOfficialInventory(t))
	if err != nil {
		t.Fatal(err)
	}
	cached, err := cacheSourceState(state)
	if err != nil {
		t.Fatal(err)
	}
	kept := cache.get(cached.seal)
	kept.messages[0].Record.SourceKey = "changed after sealing"
	got, err := cached.expand()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, state) {
		t.Fatal("changed kept copy served")
	}
	if replacement := cache.get(cached.seal); replacement == nil || replacement == kept || replacement.ValidateSeal() != nil {
		t.Fatal("changed copy not replaced by the unpacked one")
	}
}

func TestHotMailboxBudget(t *testing.T) {
	cache := newHotMailboxCache(100)
	a, b, c := [32]byte{1}, [32]byte{2}, [32]byte{3}
	state := &ReducedSourceState{}
	cache.put(a, state, 60)
	cache.put(b, state, 40)
	cache.get(a)
	cache.put(c, state, 30)
	if cache.get(b) != nil || cache.get(a) == nil || cache.get(c) == nil || cache.bytes != 90 {
		t.Fatalf("least recently used copy not evicted first: bytes=%d", cache.bytes)
	}
	cache.put([32]byte{4}, state, 101)
	if cache.get([32]byte{4}) != nil || cache.bytes != 90 {
		t.Fatal("copy over the whole budget kept")
	}
	off := newHotMailboxCache(0)
	off.put(a, state, 1)
	if off.get(a) != nil {
		t.Fatal("zero budget kept a copy")
	}
	other := &ReducedSourceState{}
	cache.drop(a, other)
	if cache.get(a) == nil {
		t.Fatal("stale drop removed a replacement")
	}
	cache.drop(a, state)
	if cache.get(a) != nil || cache.bytes != 30 {
		t.Fatal("drop kept the copy")
	}
}
