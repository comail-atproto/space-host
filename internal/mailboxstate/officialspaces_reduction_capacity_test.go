//go:build capacity

package mailboxstate

import (
	"fmt"
	"testing"
)

func TestStoredMessageReductionWorkCounts(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, _ := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:counter-%d", storedMessageTestReaders.Add(1)))
	source, err := client.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	CapacityReductions(true)
	state, err := ReduceOfficialSpacesSource(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	if got := CapacityReductions(true); got["reductions"] != 1 {
		t.Fatalf("initial reduction counts: %v", got)
	}
	rkey := state.messages[0].RKey
	for range 40 {
		other, _ := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:counter-%d", storedMessageTestReaders.Add(1)))
		_, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), other, rkey)
		clear(raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		CapacityReductions(true)
		ctx := WithCapacityReductionRoute(t.Context(), "/v3/messages/read")
		_, raw, err := ReadOfficialSpacesStoredMessage(ctx, client, rkey)
		clear(raw)
		if err != nil {
			t.Fatal(err)
		}
		got := CapacityReductions(true)
		t.Logf("cached read after forty scopes: %v", got)
		if got["reductions"] != 0 || got["message_read_reductions"] != 0 || got["seals"] == 0 {
			t.Fatalf("cached read work counts: %v", got)
		}
	}
}
