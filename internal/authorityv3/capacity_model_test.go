//go:build capacity

package authorityv3

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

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
	c := capacityConfig{Scale: .1, Accounts: 10000, Tabs: 1000, Cold: 100, Inbound: 10000 * 20 * 3 / 86400.0, Workers: 4, Duration: time.Minute, Mailbox: 200, RSSLimit: 3_000_000_000}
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
