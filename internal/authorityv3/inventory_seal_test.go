package authorityv3

import (
	"testing"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// This runs in CI. TestPDSRequestBudget checks the same with the capacity
// build tag, which CI does not use.
//
// Each seal check hashes the whole mailbox or every record of its snapshot,
// so a warm list must not repeat them per field. Before the fields were read
// together, a warm list made 11 mailbox checks and 6 snapshot checks.
func TestWarmInventorySealChecksLocalPDS(t *testing.T) {
	handler, timing := inventoryPDSHandler(t, startInventoryPDS(t))
	inventoryPDSRequest(t, handler, timing)
	mailbox, source := mailboxstate.SealChecks(), officialspaces.SourceSealChecks()
	if got := inventoryPDSRequest(t, handler, timing); got.Repos != 0 || got.Blobs != 0 {
		t.Fatalf("warm list read the mailbox again: %+v", got)
	}
	mailbox, source = mailboxstate.SealChecks()-mailbox, officialspaces.SourceSealChecks()-source
	t.Logf("warm list: %d mailbox seal checks, %d snapshot seal checks", mailbox, source)
	if mailbox > 3 {
		t.Fatalf("warm list hashed the whole mailbox %d times", mailbox)
	}
	if source > 3 {
		t.Fatalf("warm list hashed every snapshot record %d times", source)
	}
}
