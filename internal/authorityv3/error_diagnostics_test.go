package authorityv3

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestAuthorityServerErrorsHaveSafeDiagnostics(t *testing.T) {
	target := testTarget()
	caps := fullCapabilities(target)
	caps.NativeInventory = true
	caps.NativeMessageRead = true
	privateError := errors.New("private-provider-body-and-credential")
	tests := []struct {
		name, route, token, code string
		engine                   Engine
		input                    any
		status                   int
	}{
		{"inventory failure", "/v3/inventory", "relay-secret", "InventoryFailed", &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: privateError}, inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, http.StatusBadGateway},
		{"rate limited read", "/v3/inventory", "relay-secret", "InventoryFailed", &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: &officialspaces.ProviderError{Status: http.StatusTooManyRequests}}, inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, http.StatusTooManyRequests},
		{"message failure", "/v3/messages/read", "relay-secret", "ReadFailed", &selectedHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: &officialspaces.ProviderError{Status: http.StatusServiceUnavailable, Code: privateError.Error()}}, messageReadRequest{Version: ProtocolVersion, Target: target, LogicalMessageID: "sha256-" + strings.Repeat("1", 64), Fingerprint: "sha256-" + strings.Repeat("2", 64)}, http.StatusBadGateway},
		{"provider failure", "/v3/capabilities", "relay-secret", "ProviderUnavailable", &fakeEngine{}, capabilityRequest{Version: ProtocolVersion, Target: target}, http.StatusBadGateway},
		{"unsupported inventory", "/v3/inventory", "relay-secret", "NativeInventoryUnsupported", &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}}, inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, http.StatusNotImplemented},
		{"consent renewal", "/v3/inventory", "relay-secret", "ReauthorizationRequired", &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: officialspaces.ErrReauthorizationRequired}, inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, http.StatusConflict},
		{"rejected authentication", "/v3/inventory", "wrong-private-token", "Unauthorized", &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: privateError}, inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, http.StatusUnauthorized},
		{"invalid request", "/v3/inventory", "relay-secret", "InvalidRequest", &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: privateError}, inventoryRequest{}, http.StatusBadRequest},
		{"private path", "/v3/private-target-and-message", "relay-secret", "NotFound", &fakeEngine{}, capabilityRequest{}, http.StatusNotFound},
		{"success", "/v3/capabilities", "relay-secret", "", &fakeEngine{capabilities: caps}, capabilityRequest{Version: ProtocolVersion, Target: target}, http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: test.engine})
			response := performRequest(t, handler, test.route, test.input, test.token)
			if response.Code != test.status {
				t.Fatalf("status=%d; want %d", response.Code, test.status)
			}
			if test.name == "rate limited read" && response.Header().Get("Retry-After") != "1" {
				t.Errorf("missing first-response fallback: Retry-After=%q", response.Header().Get("Retry-After"))
			}
			if test.code != "" {
				var body map[string]string
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(body, map[string]string{"error": test.code}) {
					t.Fatalf("response=%v", body)
				}
			}
			if test.status < 500 && test.status != http.StatusTooManyRequests {
				if logs.Len() != 0 {
					t.Fatalf("non-server-error logged: %s", logs.String())
				}
				return
			}
			var event map[string]any
			decoder := json.NewDecoder(&logs)
			if err := decoder.Decode(&event); err != nil {
				t.Fatalf("missing authority diagnostic: %v", err)
			}
			if event["msg"] != "authority request failed" || event["status"] != float64(test.status) || event["code"] != test.code || event["level"] != "WARN" {
				t.Fatalf("event=%v", event)
			}
			category, upstreamStatus := "unknown", float64(0)
			if test.name == "message failure" {
				category, upstreamStatus = "upstream_http", float64(http.StatusServiceUnavailable)
			}
			if test.name == "rate limited read" {
				category, upstreamStatus = "upstream_http", float64(http.StatusTooManyRequests)
			}
			if event["category"] != category || event["upstream_status"] != upstreamStatus {
				t.Fatalf("failure classification=%v", event)
			}
			for key := range event {
				switch key {
				case "time", "level", "msg", "status", "code", "binding_id", "category", "upstream_status", "stage", "reason", "cause_type", "request_id":
				default:
					t.Errorf("unexpected diagnostic field %q", key)
				}
			}
			if err := decoder.Decode(&event); err != io.EOF {
				t.Fatalf("extra diagnostic: %v", err)
			}
			for _, private := range []string{privateError.Error(), "relay-secret", test.token, target.RepoDID, target.SpaceURI, target.Origin, "private-target-and-message"} {
				if strings.Contains(logs.String(), private) {
					t.Errorf("private data logged: %q", private)
				}
			}
		})
	}
}
