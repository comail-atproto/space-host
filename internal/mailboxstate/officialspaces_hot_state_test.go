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

func packedTestMailbox(t *testing.T, mutate func(*officialSpacesInventory)) (*ReducedSourceState, *cachedSourceState) {
	t.Helper()
	input := validOfficialInventory(t)
	if mutate != nil {
		mutate(&input)
	}
	state, err := reduceOfficialSpacesInventory(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := cacheSourceState(state)
	if err != nil {
		t.Fatal(err)
	}
	return state, cached
}

func TestHotMailboxServesPrivateCopyWithoutUnpacking(t *testing.T) {
	cache := withHotMailboxes(t, 64<<20)
	state, cached := packedTestMailbox(t, nil)
	if cache.get(cached) != nil {
		t.Fatal("a new reduction is kept before any entry unpacks it")
	}
	first, err := cached.expand()
	if err != nil || !reflect.DeepEqual(first, state) {
		t.Fatalf("unpacked state differs: %v", err)
	}
	kept := cache.get(cached)
	if kept == nil || kept == first || cached.unpacked <= 0 {
		t.Fatal("unpacked state not kept as a private copy")
	}
	// Break the packed bytes, which only matters if they are decoded again.
	cached.data = append([]byte(nil), cached.data...)
	cached.data[len(cached.data)-1] ^= 1
	cached.seal = sha256Of(cached.data)
	second, err := cached.expand()
	if err != nil || !reflect.DeepEqual(second, state) {
		t.Fatalf("kept copy not served: %v", err)
	}
	if second == kept || &second.messages[0] == &kept.messages[0] || &second.messages[0] == &first.messages[0] {
		t.Fatal("a hit shared memory with the kept copy or another request")
	}
	second.messages[0].Record.SourceKey = "changed by one request"
	if third, err := cached.expand(); err != nil || !reflect.DeepEqual(third, state) {
		t.Fatal("one request's change reached the kept copy")
	}
}

// A kept copy belongs to one packed mailbox, held by one snapshot cache
// entry. Another member's mailbox, or the same mailbox held by another entry,
// never reaches it.
func TestHotMailboxNeverServedThroughAnotherEntry(t *testing.T) {
	cache := withHotMailboxes(t, 64<<20)
	alice, aliceCached := packedTestMailbox(t, nil)
	if _, err := aliceCached.expand(); err != nil || cache.get(aliceCached) == nil {
		t.Fatal("alice's mailbox not kept")
	}
	bob, bobCached := packedTestMailbox(t, func(input *officialSpacesInventory) {
		input.target.SpaceURI += "-bob"
	})
	got, err := bobCached.expand()
	if err != nil || !reflect.DeepEqual(got, bob) || reflect.DeepEqual(got, alice) {
		t.Fatal("another member's request got alice's mailbox")
	}
	// The same bytes held by a second entry still unpack on their own.
	_, sameBytes := packedTestMailbox(t, nil)
	if sameBytes.data == nil || cache.get(sameBytes) != nil {
		t.Fatal("a copy kept for one entry is reachable from another")
	}
}

func TestHotMailboxGoesWithItsEntry(t *testing.T) {
	cache := withHotMailboxes(t, 64<<20)
	_, cached := packedTestMailbox(t, nil)
	if _, err := cached.expand(); err != nil || cache.get(cached) == nil {
		t.Fatal("mailbox not kept")
	}
	cached.DiscardDerivedCopies()
	if cache.get(cached) != nil || cache.bytes != 0 || cache.recent.Len() != 0 {
		t.Fatal("discarded entry kept its unpacked copy")
	}
	// A request that was already reading when the entry let go can't put
	// the copy back.
	if _, err := cached.expand(); err != nil {
		t.Fatal(err)
	}
	if cache.get(cached) != nil || cache.bytes != 0 {
		t.Fatal("discarded entry got a new unpacked copy")
	}
}

func TestHotMailboxChangedInMemoryIsDropped(t *testing.T) {
	cache := withHotMailboxes(t, 64<<20)
	state, cached := packedTestMailbox(t, nil)
	if _, err := cached.expand(); err != nil {
		t.Fatal(err)
	}
	kept := cache.get(cached)
	kept.messages[0].Record.SourceKey = "changed after sealing"
	got, err := cached.expand()
	if err != nil || !reflect.DeepEqual(got, state) {
		t.Fatal("changed kept copy served")
	}
	if replacement := cache.get(cached); replacement == nil || replacement == kept || replacement.ValidateSeal() != nil {
		t.Fatal("changed copy not replaced by the unpacked one")
	}
}

func TestHotMailboxBudget(t *testing.T) {
	cache := newHotMailboxCache(100)
	holder := func(size int) *cachedSourceState { return &cachedSourceState{unpacked: size} }
	a, b, c := holder(60), holder(40), holder(30)
	state := &ReducedSourceState{}
	cache.put(a, state)
	cache.put(b, state)
	cache.get(a)
	cache.put(c, state)
	if cache.get(b) != nil || cache.get(a) == nil || cache.get(c) == nil || cache.bytes != 90 {
		t.Fatalf("least recently used copy not evicted first: bytes=%d", cache.bytes)
	}
	big := holder(101)
	cache.put(big, state)
	if cache.get(big) != nil || cache.bytes != 90 {
		t.Fatal("copy over the whole budget kept")
	}
	off := newHotMailboxCache(0)
	off.put(holder(1), state)
	if off.bytes != 0 || off.recent.Len() != 0 {
		t.Fatal("zero budget kept a copy")
	}
	cache.drop(a, &ReducedSourceState{})
	if cache.get(a) == nil {
		t.Fatal("stale drop removed a replacement")
	}
	cache.drop(a, state)
	if cache.get(a) != nil || cache.bytes != 30 {
		t.Fatal("drop kept the copy")
	}
}

func sha256Of(data []byte) [32]byte { return sha256.Sum256(data) }
