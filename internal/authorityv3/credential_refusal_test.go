package authorityv3

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

type refusedDelegation struct{ name, challenge string }

func (e refusedDelegation) Error() string         { return "private-provider-text" }
func (e refusedDelegation) FailureReason() string { return "http_status" }
func (e refusedDelegation) HTTPStatus() int       { return http.StatusUnauthorized }
func (e refusedDelegation) XRPCErrorName() string { return e.name }
func (e refusedDelegation) AuthChallenge() string { return e.challenge }

// Both refusals travel the real exchanger, provider client and handler; the
// delegation refusal has the shape oauthclient.MintDelegation returns.
func TestCredentialRefusalLogsOnlyKnownNamesLocalPDS(t *testing.T) {
	origin := startInventoryPDS(t)
	for _, test := range []struct {
		name, stage, upstreamError, challenge string
		status                                int
		delegate                              func(func(string) error) error
	}{
		{"exchange known name", "credential_exchange", "InvalidDelegationToken", "", 400, func(exchange func(string) error) error {
			return exchange(`refuse:{"error":"InvalidDelegationToken","message":"did:plc:privatemember"}`)
		}},
		{"exchange unknown name", "credential_exchange", "other", "", 400, func(exchange func(string) error) error {
			return exchange(`refuse:{"error":"did:plc:privatemember"}`)
		}},
		{"exchange oversized body", "credential_exchange", "", "", 400, func(exchange func(string) error) error {
			return exchange(`refuse:{"error":"InvalidDelegationToken","message":"` + strings.Repeat("p", 5000) + `"}`)
		}},
		{"delegation known name", "credential_delegation", "RepoDeactivated", "none", 401, func(func(string) error) error {
			return refusedDelegation{"RepoDeactivated", "none"}
		}},
		{"delegation unknown name and challenge", "credential_delegation", "other", "other", 401, func(func(string) error) error {
			return refusedDelegation{"did:plc:privatemember", `realm="did:plc:privatemember"`}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler, _ := inventoryPDSHandlerWithDelegation(t, origin, test.delegate)
			response := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(handler.(*Handler).target), "relay-secret")
			if response.Code != http.StatusBadGateway || response.Body.String() != "{\"error\":\"InventoryFailed\"}\n" {
				t.Fatalf("status=%d body=%s", response.Code, response.Body)
			}
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("log=%s: %v", logs.String(), err)
			}
			for key, want := range map[string]any{"msg": "authority request failed", "stage": test.stage, "category": "read_failed", "reason": "http_status", "upstream_status": float64(test.status)} {
				if event[key] != want {
					t.Errorf("%s=%v; want %v", key, event[key], want)
				}
			}
			if got, _ := event["upstream_error"].(string); got != test.upstreamError {
				t.Errorf("upstream_error=%q; want %q", got, test.upstreamError)
			}
			if got, _ := event["upstream_challenge"].(string); got != test.challenge {
				t.Errorf("upstream_challenge=%q; want %q", got, test.challenge)
			}
			if strings.Contains(logs.String(), "privatemember") || strings.Contains(logs.String(), "ppp") {
				t.Errorf("refusal body logged: %s", logs.String())
			}
		})
	}
}
