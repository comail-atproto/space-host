package authorityv3

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

// The sent-mail check runs for every member who has the app open. When the
// signed head still names the indexed snapshot it answers from the index,
// with one head check and no mailbox read; any new commit reads it again.
func TestSubmissionInventoryReusesIndexWhileHeadIsUnchanged(t *testing.T) {
	origin := startInventoryPDSWithSubmissions(t, 150)
	rawHandler, timing := inventoryPDSHandlerWithDelegation(t, origin, func(exchange func(string) error) error { return exchange("synthetic") })
	h := rawHandler.(*Handler)
	engine := h.engine.(*OfficialEngine)
	fullReads := 0
	engine.client = &submissionPDSCountingClient{Client: engine.client.(*officialspaces.Client), reads: &fullReads}
	scope := inventorySummaryScope{engine.target, engine.inventoryReaderDID}
	t.Cleanup(func() { submissionIndexes.Remove(scope) })
	h.submissionInboxHash = sha256.Sum256([]byte("inbox"))
	h.submissionRelayHash = sha256.Sum256([]byte("relay"))
	page := func(snapshotID, after string) SubmissionPage {
		t.Helper()
		query := submissionInventoryRequest{Version: ProtocolVersion, Target: h.target, Limit: 100, SnapshotID: snapshotID, After: after}
		response := performRequest(t, h, "/v3/submissions/inventory", query, "inbox")
		var output submissionInventoryResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil {
			t.Fatalf("status %d: %s", response.Code, response.Body)
		}
		return output.Result
	}
	first := page("", "")
	if first.Total != 150 || len(first.Entries) != 100 || first.NextAfter == "" || fullReads != 1 {
		t.Fatalf("cold check: total=%d entries=%d next=%q reads=%d", first.Total, len(first.Entries), first.NextAfter, fullReads)
	}
	for range 3 {
		timing.Heads, timing.Repos, fullReads = 0, 0, 0
		again := page("", "")
		rest := page(again.SnapshotID, again.NextAfter)
		if again.SnapshotID != first.SnapshotID || len(again.Entries) != 100 || len(rest.Entries) != 50 || rest.NextAfter != "" {
			t.Fatalf("warm pages differ: %d then %d entries", len(again.Entries), len(rest.Entries))
		}
		if fullReads != 0 || timing.Repos != 0 || timing.Heads != 2 {
			t.Fatalf("warm check: reads=%d exports=%d heads=%d", fullReads, timing.Repos, timing.Heads)
		}
	}
	// A changed head must not be answered from the old index.
	switched, err := http.Post(origin+"/fixture?mode=append", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	switched.Body.Close()
	fullReads = 0
	query := submissionInventoryRequest{Version: ProtocolVersion, Target: h.target, Limit: 100}
	response := performRequest(t, h, "/v3/submissions/inventory", query, "inbox")
	if fullReads != 1 {
		t.Fatalf("changed head answered from the old index: status %d, reads %d", response.Code, fullReads)
	}
	// Forgetting the member drops the index too.
	keepSubmissionIndex(scope, &submissionIndex{snapshotID: first.SnapshotID})
	officialspaces.Forget(officialspaces.ForgetScope{DID: engine.target.RepoDID})
	if submissionIndexes.Contains(scope) {
		t.Fatal("forgotten member's sent-mail index kept")
	}
}

func TestSubmissionIndexesStayWithinTheirBudget(t *testing.T) {
	for _, key := range submissionIndexes.Keys() {
		submissionIndexes.Remove(key)
	}
	// Earlier tests may have replaced an index in place.
	indexedSubmissions.Store(0)
	t.Cleanup(func() {
		for _, key := range submissionIndexes.Keys() {
			submissionIndexes.Remove(key)
		}
	})
	index := func(count int) *submissionIndex {
		return &submissionIndex{submissions: make([]submissionstate.Submission, count)}
	}
	scope := func(i int) inventorySummaryScope { return inventorySummaryScope{reader: fmt.Sprint("did:plc:", i)} }
	for i := range 5 {
		keepSubmissionIndex(scope(i), index(maxIndexedSubmissions/4))
	}
	if submissionIndexes.Len() != 4 || submissionIndexes.Contains(scope(0)) || indexedSubmissions.Load() != maxIndexedSubmissions {
		t.Fatalf("kept %d indexes holding %d submissions", submissionIndexes.Len(), indexedSubmissions.Load())
	}
	keepSubmissionIndex(scope(4), index(1))
	if indexedSubmissions.Load() != 3*(maxIndexedSubmissions/4)+1 {
		t.Fatalf("replacing an index counted %d submissions", indexedSubmissions.Load())
	}
	keepSubmissionIndex(scope(9), index(maxIndexedSubmissions+1))
	if submissionIndexes.Contains(scope(9)) {
		t.Fatal("an index over the whole budget was kept")
	}
}

// Two checks for one member can both read a changed mailbox and keep its
// index at the same time. The count must not grow from that.
func TestSubmissionIndexCountSurvivesReadsOfOneMemberAtOnce(t *testing.T) {
	for _, key := range submissionIndexes.Keys() {
		submissionIndexes.Remove(key)
	}
	indexedSubmissions.Store(0)
	scope := inventorySummaryScope{reader: "did:plc:one"}
	t.Cleanup(func() { submissionIndexes.Remove(scope) })
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for range 5000 {
				keepSubmissionIndex(scope, &submissionIndex{submissions: make([]submissionstate.Submission, 1)})
			}
		})
	}
	readers.Wait()
	if submissionIndexes.Len() != 1 || indexedSubmissions.Load() != 1 {
		t.Fatalf("kept %d indexes, counted %d submissions", submissionIndexes.Len(), indexedSubmissions.Load())
	}
}
