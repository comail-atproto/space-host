package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

type reliableReadEngine struct {
	*fakeEngine
	err      error
	deadline time.Time
}

func (e *reliableReadEngine) Inventory(ctx context.Context, _ inventoryRequest) (InventoryPage, error) {
	e.deadline, _ = ctx.Deadline()
	return InventoryPage{}, e.err
}
func (e *reliableReadEngine) ReadMessage(ctx context.Context, _, _ string) (MessageSelection, error) {
	e.deadline, _ = ctx.Deadline()
	return MessageSelection{}, e.err
}

func TestNativeReadsBoundWorkAndReportConsent(t *testing.T) {
	target := testTarget()
	caps := fullCapabilities(target)
	caps.NativeInventory, caps.NativeMessageRead = true, true
	for _, endpoint := range []string{"inventory", "messages/read"} {
		for _, tc := range []struct {
			name   string
			err    error
			status int
			code   string
		}{
			{"consent", errors.Join(errors.New("private provider details"), officialspaces.ErrReauthorizationRequired), http.StatusConflict, "ReauthorizationRequired"},
			{"failure", errors.New("private provider details"), http.StatusBadGateway, map[string]string{"inventory": "InventoryFailed", "messages/read": "ReadFailed"}[endpoint]},
		} {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				engine := &reliableReadEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: tc.err}
				handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
				var input any = inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 100}
				if endpoint == "messages/read" {
					input = messageReadRequest{Version: ProtocolVersion, Target: target, LogicalMessageID: "sha256-" + strings.Repeat("1", 64), Fingerprint: "sha256-" + strings.Repeat("2", 64)}
				}
				started := time.Now()
				bodyBytes, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				request := httptest.NewRequest(http.MethodPost, "/v3/"+endpoint, bytes.NewReader(bodyBytes))
				request.Header.Set("Authorization", "Bearer relay-secret")
				request.Header.Set("Content-Type", "application/json")
				response := &snapshotDeadlineResponse{ResponseRecorder: httptest.NewRecorder()}
				handler.ServeHTTP(response, request)
				var body struct {
					Error string `json:"error"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if response.Code != tc.status || body.Error != tc.code || strings.Contains(response.Body.String(), "private") {
					t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
				}
				if response.deadline.Sub(engine.deadline) != 15*time.Second {
					t.Fatalf("response deadline=%s work deadline=%s", response.deadline, engine.deadline)
				}
				if budget := engine.deadline.Sub(started); budget < 119*time.Second || budget > 121*time.Second {
					t.Fatalf("work budget=%s", budget)
				}
			})
		}
	}
}
