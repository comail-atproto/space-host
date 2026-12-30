package authorityv3

import (
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// Cached summaries hold subjects and senders. They end with the member's
// access, through the same Forget that drops cached snapshots.
func TestForgetDropsMemberSummaries(t *testing.T) {
	shared := inventorySummaries
	inventorySummaries = newInventorySummaryCache(1 << 20)
	t.Cleanup(func() { inventorySummaries = shared })
	alice := "did:plc:aliceaaaaaaaaaaaaaaaaaaa"
	bob := "did:plc:bobbbbbbbbbbbbbbbbbbbbbb"
	key := func(origin, did string) inventorySummaryKey {
		target := Target{Origin: origin, SpaceURI: "at://" + did + "/space/email.atmos.mailbox/key", RepoDID: did}
		return inventorySummaryKey{scope: inventorySummaryScope{target: target, reader: did}, cid: "summary"}
	}
	aliceOld, aliceNew, bobKey := key("https://old.example.test", alice), key("https://new.example.test", alice), key("https://new.example.test", bob)
	for _, k := range []inventorySummaryKey{aliceOld, aliceNew, bobKey} {
		inventorySummaries.add(k, cachedInventorySummary{})
	}
	officialspaces.Forget(officialspaces.ForgetScope{DID: alice, Origin: "https://old.example.test"})
	if inventorySummaries.values.Contains(aliceOld) || !inventorySummaries.values.Contains(aliceNew) || !inventorySummaries.values.Contains(bobKey) {
		t.Fatal("PDS move did not drop only the old PDS's summaries")
	}
	officialspaces.Forget(officialspaces.ForgetScope{DID: alice})
	if inventorySummaries.values.Contains(aliceNew) || !inventorySummaries.values.Contains(bobKey) {
		t.Fatal("removed access did not drop only that member's summaries")
	}
}
