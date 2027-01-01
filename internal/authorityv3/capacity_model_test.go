//go:build capacity

package authorityv3

import (
	"encoding/json"
	"flag"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type capacityFixtureCache struct {
	CacheLimitBytes, CacheBytes, CacheAccounts, Regenerations int
}

func capacityFixtureCacheStats(t testing.TB, origin string) capacityFixtureCache {
	t.Helper()
	response, err := http.Get(origin + "/fixture/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var stats capacityFixtureCache
	if err := json.NewDecoder(response.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
	return stats
}

func TestCapacityFixtureEviction(t *testing.T) {
	// An oversized mailbox must still work without retaining its generated data.
	t.Setenv("COMAIL_CAPACITY_PDS_CACHE_BYTES", "1")
	c := capacityOptions
	c.Accounts, c.Mailbox, c.IMAPReads = 2, 2, 1
	c.Latency, c.Slow, c.Tail = 0, 0, 0
	origin := capacityPDS(t, c)
	h := capacityHandler(t, origin, 0)
	client := h.engine.(*OfficialEngine).client.(*officialspaces.Client)
	commit, err := client.GetLatestCommit(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	records, _ := inventoryPDSMailbox(t, h.target.RepoDID, c.Mailbox)
	want := records[0]
	first, err := client.InspectRecord(t.Context(), want["collection"].(string), want["rkey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	var page inventoryResponse
	result := performRequest(t, h, "/v3/inventory", summaryInventoryQuery(h.target), "relay-secret")
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &page) != nil {
		t.Fatal("inventory failed")
	}
	state := page.Result.Entries[0].State
	mutation := capacityFlagMutation(state, "capacity-eviction")
	result = performRequest(t, h, "/v3/state/append", stateRequest{ProtocolVersion, h.target, mutation}, "relay-secret")
	if result.Code != 200 {
		t.Fatalf("state append returned %d", result.Code)
	}
	folder, err := mailboxstate.StandardFolderID(h.target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: Synthetic eviction\r\n\r\nSynthetic body")
	stored := performRequest(t, h, "/v3/messages/store", storeRequest{Version: ProtocolVersion, Target: h.target, RecipientDID: h.target.RepoDID, Placement: Placement{SourceKey: "eviction", MailboxIDs: []string{folder}, Keywords: []string{}}, Message: protocolMessage{Raw: raw}}, "relay-secret")
	if stored.Code != 200 {
		t.Fatalf("store returned %d", stored.Code)
	}
	updated, err := client.GetLatestCommit(t.Context())
	if err != nil || reflect.DeepEqual(commit, updated) {
		t.Fatalf("writes did not advance commit: %v", err)
	}
	// Inspect regenerated seed records after both kinds of writes.
	h = capacityHandler(t, origin, 0)
	client = h.engine.(*OfficialEngine).client.(*officialspaces.Client)
	again, err := client.InspectRecord(t.Context(), want["collection"].(string), want["rkey"].(string))
	if err != nil || !reflect.DeepEqual(first, again) {
		t.Fatalf("regenerated record differs: %v", err)
	}
	result = performRequest(t, h, "/v3/inventory", summaryInventoryQuery(h.target), "relay-secret")
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &page) != nil || page.Result.Total != 3 {
		t.Fatalf("regenerated inventory returned %d, total %d", result.Code, page.Result.Total)
	}
	beforeBlobs := capacityFixtureCacheStats(t, origin).Regenerations
	flagged := false
	for _, entry := range page.Result.Entries {
		flagged = flagged || reflect.DeepEqual(entry.State.Keywords, mutation.Keywords)
		read := performRequest(t, h, "/v3/messages/read", messageReadRequest{ProtocolVersion, h.target, entry.Message.LogicalMessageID, entry.Message.Fingerprint}, "relay-secret")
		if read.Code != 200 {
			t.Fatalf("regenerated blob read returned %d", read.Code)
		}
	}
	if !flagged {
		t.Fatal("regeneration lost state write")
	}
	final, err := client.GetLatestCommit(t.Context())
	if err != nil || !reflect.DeepEqual(updated, final) {
		t.Fatalf("regeneration changed commit: %v", err)
	}
	stats := capacityFixtureCacheStats(t, origin)
	if stats.CacheLimitBytes != 1 || stats.CacheBytes != 0 || stats.CacheAccounts != 0 || stats.Regenerations < 2 {
		t.Fatalf("fixture cache did not evict generated mailboxes: %+v", stats)
	}
	if stats.Regenerations != beforeBlobs {
		t.Fatalf("blob reads rebuilt %d mailboxes", stats.Regenerations-beforeBlobs)
	}
}

func TestCapacityFixtureRecordRead(t *testing.T) {
	c := capacityOptions
	c.Accounts, c.Mailbox = 2, 2
	c.Latency, c.Slow, c.Tail = 0, 0, 0
	h := capacityHandler(t, capacityPDS(t, c), 0)
	records, _ := inventoryPDSMailbox(t, h.target.RepoDID, c.Mailbox)
	want := records[0]
	client := h.engine.(*OfficialEngine).client.(*officialspaces.Client)
	got, err := client.InspectRecord(t.Context(), want["collection"].(string), want["rkey"].(string))
	if err != nil || len(got.Value) == 0 {
		t.Fatalf("record read: %v", err)
	}
}

func TestCapacityFixtureCacheBound(t *testing.T) {
	const budget = 256 << 10
	t.Setenv("COMAIL_CAPACITY_PDS_CACHE_BYTES", "262144")
	c := capacityOptions
	c.Accounts, c.Mailbox, c.IMAPReads = 8, 2, 1
	c.LargeFraction = .25
	c.Latency, c.Slow, c.Tail = 0, 0, 0
	origin := capacityPDS(t, c)
	for range 2 {
		for i := 0; i < c.Accounts; i++ {
			h := capacityHandler(t, origin, i)
			records, _ := inventoryPDSMailbox(t, h.target.RepoDID, c.mailboxSize(i))
			want := records[0]
			client := h.engine.(*OfficialEngine).client.(*officialspaces.Client)
			if _, err := client.InspectRecord(t.Context(), want["collection"].(string), want["rkey"].(string)); err != nil {
				t.Fatal(err)
			}
		}
	}
	stats := capacityFixtureCacheStats(t, origin)
	if stats.CacheBytes <= 0 || stats.CacheBytes > budget || stats.CacheAccounts >= c.Accounts || stats.Regenerations <= c.Accounts {
		t.Fatalf("fixture cache is not bounded or did not regenerate evicted data: %+v", stats)
	}
}

func TestCapacityContinuationFootprint(t *testing.T) {
	for _, messages := range []int{200, 2000} {
		c := capacityOptions
		c.Accounts, c.Mailbox, c.IMAPReads = 2, messages, 1
		c.Latency, c.Slow, c.Tail = 0, 0, 0
		h := capacityHandler(t, capacityPDS(t, c), 0)
		result := performRequest(t, h, "/v3/inventory", inventoryRequest{Version: ProtocolVersion, Target: h.target, Limit: 500}, "relay-secret")
		if result.Code != 200 {
			t.Fatalf("inventory returned %d", result.Code)
		}
		engine := h.engine.(*OfficialEngine)
		inventoryContinuations.mu.Lock()
		kept := engine.inventoryRead
		size := 0
		if kept != nil {
			size = inventoryContinuationBytes(kept.snapshot)
		}
		inventoryContinuations.mu.Unlock()
		engine.keepInventory(Snapshot{})
		if size == 0 {
			t.Fatal("no retained snapshot")
		}
		t.Logf("messages=%d continuation_bytes=%d", messages, size)
	}
}

func TestCapacityWorkerRSSBoundsReplacements(t *testing.T) {
	workers := []spacesdk.CapacityWorkerUsage{{PeakRSS: 200}, {PeakRSS: 100}, {PeakRSS: 300}}
	for _, tc := range []struct {
		limit int
		want  int64
	}{{1, 300}, {2, 500}, {3, 600}, {4, 600}} {
		if got := capacityWorkerRSS(workers, tc.limit); got != tc.want {
			t.Errorf("pool=%d: RSS=%d, want %d", tc.limit, got, tc.want)
		}
	}
	if got := capacityWorkerRSS(nil, 2); got != 0 {
		t.Errorf("empty pool: RSS=%d, want 0", got)
	}
}

func TestCapacityModel(t *testing.T) {
	c := capacityConfig{Scale: .1, Accounts: 10000, Tabs: 1000, Cold: 100, Inbound: 10000 * 20 * 3 / 86400.0, Workers: 4, Duration: time.Minute, Mailbox: 200, RSSLimit: 3_000_000_000, Online: -1, InboundDay: -1}
	got, err := c.scaled()
	if err != nil {
		t.Fatal(err)
	}
	if got.Accounts != 1000 || got.Tabs != 100 || got.Cold != 10 || got.Inbound < .69 || got.Inbound > .70 || got.Mailbox != 200 || got.Workers != 4 {
		t.Fatalf("wrong scale: %+v", got)
	}
	c.Scale = 0
	if _, err := c.scaled(); err == nil {
		t.Fatal("zero scale accepted")
	}
}

func TestCapacityPercentiles(t *testing.T) {
	values := []float64{5, 1, 4, 2, 3}
	if capacityPercentile(values, .95) != 5 || capacityPercentile(values, .5) != 3 {
		t.Fatal("use nearest-rank percentiles")
	}
}

func TestCapacityModelRates(t *testing.T) {
	c := capacityOptions
	c.Scale, c.Online, c.InboundDay = .01, .2, 2
	c.Opens, c.LargeFraction = 2, .25
	c.StateWrites = .5
	c.SummaryBytes = 256 << 20
	c.GoMemLimit = 4 << 30
	c.Refreshes = 2
	got, err := c.scaled()
	if err != nil {
		t.Fatal(err)
	}
	if got.Accounts != 100 || got.Tabs != 20 || got.Inbound != 100*2*3/86400.0 || got.SummaryBytes != 2684354 || got.GoMemLimit != 42949672 {
		t.Fatalf("wrong member rates: %+v", got)
	}
	large := 0
	for i := 0; i < 100; i++ {
		if got.mailboxSize(i) == 2000 {
			large++
		}
	}
	if large != 25 || got.openInterval() != 30*time.Second {
		t.Fatalf("wrong size mix or open rate: large=%d", large)
	}
	c.Online = 1.1
	if _, err := c.scaled(); err == nil {
		t.Fatal("invalid online fraction accepted")
	}
}

func TestCapacityFractionalInventoryRefreshes(t *testing.T) {
	option := flag.Lookup("inventory-refreshes")
	previous := option.Value.String()
	t.Cleanup(func() { _ = option.Value.Set(previous) })
	if err := option.Value.Set("0.09"); err != nil {
		t.Fatal(err)
	}
	c := capacityOptions
	c.Scale = .5
	got, err := c.scaled()
	if err != nil {
		t.Fatal(err)
	}
	if got.Refreshes != .09 {
		t.Fatalf("refreshes = %v, want 0.09 per tab per minute", got.Refreshes)
	}
}

func TestCapacityStateWrite(t *testing.T) {
	c := capacityOptions
	c.Accounts, c.Mailbox = 2, 2
	c.Latency, c.Slow, c.Tail = 0, 0, 0
	h := capacityHandler(t, capacityPDS(t, c), 0)
	var page inventoryResponse
	result := performRequest(t, h, "/v3/inventory", summaryInventoryQuery(h.target), "relay-secret")
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &page) != nil {
		t.Fatal("inventory failed")
	}
	state := page.Result.Entries[0].State
	for _, operation := range []string{"seen", "flag", "unflag"} {
		mutation := capacityFlagMutation(state, "capacity-"+operation)
		result = performRequest(t, h, "/v3/state/append", stateRequest{ProtocolVersion, h.target, mutation}, "relay-secret")
		var response stateResponse
		if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &response) != nil {
			t.Fatalf("%s returned %d", operation, result.Code)
		}
		state = response.State
	}
}

func TestCapacityAdditionalRoutes(t *testing.T) {
	c := capacityOptions
	c.IMAPReads = 1
	c.Accounts, c.Mailbox = 2, 2
	c.Latency, c.Slow, c.Tail = 0, 0, 0
	h := capacityHandler(t, capacityPDS(t, c), 0)
	folder, err := mailboxstate.StandardFolderID(h.target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	for route, input := range map[string]any{
		"/v3/submissions/capabilities": capabilityRequest{ProtocolVersion, h.target},
		"/v3/submissions/inventory":    submissionInventoryRequest{Version: ProtocolVersion, Target: h.target, Limit: 100},
		"/v3/imap/mailbox":             imapMailboxRequest{Version: ProtocolVersion, Target: h.target, FolderID: folder, Limit: 100},
		"/v3/imap/subscriptions/read":  imapSubscriptionsRequest{ProtocolVersion, h.target},
	} {
		if result := performRequest(t, h, route, input, "relay-secret"); result.Code != 200 {
			t.Fatalf("%s returned %d", route, result.Code)
		}
	}
}

func TestCapacitySignedMailbox(t *testing.T) {
	c := capacityOptions
	c.Accounts = 2
	c.Mailbox = 2
	c.Latency = 0
	c.Slow = 0
	c.Tail = 0
	origin := capacityPDS(t, c)
	handler := capacityHandler(t, origin, 0)
	before := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(handler.target), "relay-secret")
	var first inventoryResponse
	if before.Code != 200 || json.Unmarshal(before.Body.Bytes(), &first) != nil || first.Result.Total != 2 {
		t.Fatalf("invalid signed mailbox: status=%d", before.Code)
	}
	for _, entry := range first.Result.Entries {
		if entry.EmailSummary == nil {
			t.Fatal("missing summary")
		}
		read := performRequest(t, handler, "/v3/messages/read", messageReadRequest{ProtocolVersion, handler.target, entry.Message.LogicalMessageID, entry.Message.Fingerprint}, "relay-secret")
		if read.Code != 200 {
			t.Fatalf("message read failed: %d", read.Code)
		}
	}
}

func TestCapacityInboundUsesStoreHandler(t *testing.T) {
	c := capacityOptions
	c.Accounts = 2
	c.Mailbox = 2
	c.Latency = 0
	c.Slow = 0
	c.Tail = 0
	origin := capacityPDS(t, c)
	handler := capacityHandler(t, origin, 0)
	folder, err := mailboxstate.StandardFolderID(handler.target.RepoDID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: Synthetic inbound\r\n\r\nSynthetic inbound body")
	request := storeRequest{Version: ProtocolVersion, Target: handler.target, RecipientDID: handler.target.RepoDID, Placement: Placement{SourceKey: "inbound-0", MailboxIDs: []string{folder}, Keywords: []string{}}, Message: protocolMessage{Raw: raw}}
	stored := performRequest(t, handler, "/v3/messages/store", request, "relay-secret")
	if stored.Code != 200 {
		t.Fatalf("inbound store status=%d", stored.Code)
	}
	after := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(handler.target), "relay-secret")
	var result inventoryResponse
	if after.Code != 200 || json.Unmarshal(after.Body.Bytes(), &result) != nil || result.Result.Total != 3 {
		t.Fatalf("stored message missing from signed repo: status=%d total=%d", after.Code, result.Result.Total)
	}
}

func TestCapacityRecoveryWaitsForOldRequests(t *testing.T) {
	var samples []capacitySample
	for i := 0; i < 5; i++ {
		samples = append(samples, capacitySample{Route: "/v3/messages/read", Start: 8, End: 8.5, Seconds: .5, Status: 200})
	}
	if got := capacityRecovery(samples, 0, 20); got == nil || *got != 10 {
		t.Fatal("fast completions did not recover")
	}
	samples = append(samples, capacitySample{Route: "/v3/inventory", Start: 1, End: 30, Seconds: 29, Status: 200})
	if got := capacityRecovery(samples, 0, 20); got != nil {
		t.Fatal("recovery hid an old request still waiting")
	}
}

func TestCapacityRecoveryBelowPreKillP95(t *testing.T) {
	samples := []capacitySample{
		{Route: "/v3/messages/read", Phase: "measured", Start: 1, End: 1.4, Seconds: .4, Status: 200},
		{Route: "/v3/inventory", Phase: "cold", Start: 1, End: 9, Seconds: 8, Status: 200},
		{Route: "/v3/messages/read", Phase: "measured", Start: 2, End: 2.2, Seconds: .2, Status: 500},
	}
	baseline := capacityPreKillP95(samples, 10)
	if baseline == nil || *baseline != .4 {
		t.Fatalf("pre-kill p95 = %v, want .4 from successful interactive reads", baseline)
	}
	for range 5 {
		samples = append(samples, capacitySample{Route: "/v3/messages/read", Phase: "measured", Start: 18, End: 18.5, Seconds: .5, Status: 200})
	}
	if got := capacityRecoveryBelow(samples, 10, 30, *baseline); got != nil {
		t.Fatal("recovered below 2s but still above pre-kill p95")
	}
	for i := range samples[3:] {
		samples[i+3].Seconds = .3
	}
	if got := capacityRecoveryBelow(samples, 10, 30, *baseline); got == nil || *got != 10 {
		t.Fatal("fast post-kill reads did not recover in the first complete window")
	}
	samples = append(samples, capacitySample{Route: "/v3/inventory", Phase: "measured", Start: 12, End: 40, Seconds: 28, Status: 200})
	if got := capacityRecoveryBelow(samples, 10, 30, *baseline); got != nil {
		t.Fatal("recovery hid an unfinished read")
	}
	if got := capacityPreKillP95(nil, 10); got != nil {
		t.Fatal("missing baseline must be null")
	}
}
