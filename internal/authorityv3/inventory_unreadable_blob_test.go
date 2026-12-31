package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestInventorySummaryLogsWhichBlobCheckFailed(t *testing.T) {
	for i, tt := range []struct {
		reason, contentType, mediaType string
		size                           int
	}{
		{"blob_media_type", `text/plain; name="did:plc:privatemember"`, "text/plain", -1},
		{"blob_empty", "message/rfc822", "message/rfc822", 0},
		{"blob_cid_mismatch", "", "none", 20},
	} {
		t.Run(tt.reason, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			target, base := summaryInventoryBase()
			f := newSummaryInventoryFixture(t, target, fmt.Sprintf("did:plc:summaryblobcheck%d", i), base)
			f.put("good", "Subject: Good\r\n\r\nBody")
			f.snapshot.inventory.readBlobs = func(context.Context, []string, func(int, string, []byte) error) error {
				return officialspaces.BlobCheckFailure(tt.reason, tt.contentType, tt.size)
			}
			handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: f.engine})
			w := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(target), "relay-secret")
			if w.Code != 502 || w.Body.String() != "{\"error\":\"InventoryFailed\"}\n" {
				t.Fatalf("status=%d body=%s", w.Code, w.Body)
			}
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("log=%s: %v", logs.String(), err)
			}
			if bytes.Contains(logs.Bytes(), []byte("privatemember")) {
				t.Errorf("media type parameter logged: %s", logs.String())
			}
			for key, want := range map[string]any{"msg": "authority request failed", "stage": "summary", "category": "integrity", "reason": tt.reason,
				"blob_media_type": tt.mediaType, "blob_bytes": float64(tt.size)} {
				if event[key] != want {
					t.Errorf("%s=%v; want %v", key, event[key], want)
				}
			}
		})
	}
}

func TestMissingMessageContentKeepsTheList(t *testing.T) {
	records, blobs := inventoryPDSMailbox(t, inventoryPDSDID, 5)
	var lost string
	for cid := range blobs {
		lost = cid
	}
	delete(blobs, lost)
	handler, _ := inventoryPDSHandler(t, startInventoryPDSMailbox(t, records, blobs))
	response := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(handler.(*Handler).target), "relay-secret")
	var output struct {
		Result struct {
			Entries []struct {
				EmailSummary map[string]any `json:"emailSummary"`
			} `json:"entries"`
		} `json:"result"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil || len(output.Result.Entries) != 5 {
		t.Fatalf("status=%d entries=%d", response.Code, len(output.Result.Entries))
	}
	blank := 0
	for _, entry := range output.Result.Entries {
		if entry.EmailSummary["subject"] != "" {
			continue
		}
		blank++
		// Released readers refuse the whole page unless every field is there.
		for _, field := range []string{"threadId", "from", "to", "cc", "bcc", "subject", "preview", "hasAttachment", "headers"} {
			if entry.EmailSummary[field] == nil {
				t.Errorf("the row has no %s", field)
			}
		}
	}
	if blank != 1 {
		t.Errorf("%d rows without content, want 1", blank)
	}
}
