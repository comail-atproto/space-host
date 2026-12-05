package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNativeDeliveryTimeRequiresClientOptIn(t *testing.T) {
	for _, timestamp := range []string{"2026-11-10T12:34:56.123Z", ""} {
		t.Run(timestamp, func(t *testing.T) {
			target, snapshot := validLimitSnapshot()
			snapshot.Messages[0].DeliveredAt = timestamp
			engine := &OfficialEngine{target: target, readSnapshot: func(context.Context) (Snapshot, error) {
				t.Fatal("full recovery read")
				return Snapshot{}, nil
			}}
			engine.readInventory = func(context.Context) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(snapshot), nil }
			engine.readStoreSnapshot = func(context.Context, string) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(snapshot), nil }
			handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
			for _, optIn := range []bool{false, true} {
				for _, endpoint := range []string{"/v3/messages/read", "/v3/inventory"} {
					var input any = messageReadRequest{Version: ProtocolVersion, Target: target, LogicalMessageID: snapshot.States[0].LogicalMessageID, Fingerprint: snapshot.Messages[0].Fingerprint}
					if endpoint == "/v3/inventory" {
						input = inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 100}
					}
					body, err := json.Marshal(input)
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
					req.Header.Set("Authorization", "Bearer relay-secret")
					req.Header.Set("Content-Type", "application/json")
					if optIn {
						req.Header.Set("X-Comail-Mail-Delivery-Time", "1")
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, req)
					var output struct {
						Result struct {
							DeliveredAt string `json:"deliveredAt"`
							Entries     []struct {
								DeliveredAt string `json:"deliveredAt"`
							} `json:"entries"`
						} `json:"result"`
					}
					if err := json.Unmarshal(response.Body.Bytes(), &output); err != nil || response.Code != http.StatusOK {
						t.Fatalf("%s: status=%d err=%v", endpoint, response.Code, err)
					}
					got := output.Result.DeliveredAt
					if endpoint == "/v3/inventory" {
						if len(output.Result.Entries) != 1 {
							t.Fatalf("entries=%d", len(output.Result.Entries))
						}
						got = output.Result.Entries[0].DeliveredAt
					}
					want := ""
					if optIn {
						want = timestamp
					}
					if got != want {
						t.Fatalf("%s optIn=%v: deliveredAt=%q, want %q", endpoint, optIn, got, want)
					}
					if !optIn && bytes.Contains(response.Body.Bytes(), []byte(`"deliveredAt"`)) {
						t.Fatalf("%s: older clients received an unknown field", endpoint)
					}
				}
			}
		})
	}
}
