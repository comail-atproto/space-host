package authorityv3

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

type refusedDelegation struct{ name, challenge string }

type rateLimitedDelegation struct{ retryAfter, window int }

func (e rateLimitedDelegation) Error() string               { return "private-provider-text" }
func (e rateLimitedDelegation) FailureReason() string       { return "http_status" }
func (e rateLimitedDelegation) HTTPStatus() int             { return http.StatusTooManyRequests }
func (e rateLimitedDelegation) XRPCErrorName() string       { return "RateLimitExceeded" }
func (e rateLimitedDelegation) RetryAfterSeconds() int      { return e.retryAfter }
func (e rateLimitedDelegation) RateLimitWindowSeconds() int { return e.window }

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
		{"delegation rate limit", "credential_delegation", "RateLimitExceeded", "", 429, func(func(string) error) error {
			return rateLimitedDelegation{120, 3600}
		}},
		{"delegation rate limit without seconds", "credential_delegation", "RateLimitExceeded", "", 429, func(func(string) error) error {
			return rateLimitedDelegation{-1, -1}
		}},
		{"delegation rate limit retry zero alone", "credential_delegation", "RateLimitExceeded", "", 429, func(func(string) error) error {
			return rateLimitedDelegation{0, -1}
		}},
		{"delegation rate limit window alone", "credential_delegation", "RateLimitExceeded", "", 429, func(func(string) error) error {
			return rateLimitedDelegation{-1, 60}
		}},
		{"delegation rate limit above a day", "credential_delegation", "RateLimitExceeded", "", 429, func(func(string) error) error {
			return rateLimitedDelegation{86401, math.MaxInt}
		}},
		{"delegation known name", "credential_delegation", "InvalidToken", "none", 401, func(func(string) error) error {
			return refusedDelegation{"InvalidToken", "none"}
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
			// A PDS rate limit is not a broker fault; the caller gets 429 and the PDS's wait.
			wantStatus, wantHeader := http.StatusBadGateway, ""
			if test.status == http.StatusTooManyRequests {
				wantStatus = http.StatusTooManyRequests
				limited, _ := test.delegate(nil).(rateLimitedDelegation)
				seconds := limited.retryAfter
				if seconds < 0 {
					seconds = 1
				}
				wantHeader = strconv.Itoa(min(seconds, 86400))
			}
			if response.Code != wantStatus || response.Body.String() != "{\"error\":\"InventoryFailed\"}\n" || response.Header().Get("Retry-After") != wantHeader {
				t.Fatalf("status=%d retry-after=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body)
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
			wantRetry, wantWindow := any(nil), any(nil)
			if test.status == http.StatusTooManyRequests {
				limited, _ := test.delegate(nil).(rateLimitedDelegation)
				if limited.retryAfter >= 0 {
					wantRetry = float64(min(limited.retryAfter, 86400))
				}
				if limited.window >= 0 {
					wantWindow = float64(min(limited.window, 86400))
				}
			}
			if event["retry_after_s"] != wantRetry || event["ratelimit_window_s"] != wantWindow {
				t.Errorf("retry_after_s=%v ratelimit_window_s=%v; want %v and %v", event["retry_after_s"], event["ratelimit_window_s"], wantRetry, wantWindow)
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

// A deleted Space cannot recover on retry, so Inbox gets the sign-in answer
// it already handles, not a server error.
func TestDeletedSpaceAsksSignInLocalPDS(t *testing.T) {
	origin := startInventoryPDS(t)
	handler, _ := inventoryPDSHandlerWithDelegation(t, origin, func(exchange func(string) error) error {
		return exchange(`refuse:{"error":"SpaceDeleted"}`)
	})
	response := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(handler.(*Handler).target), "relay-secret")
	if response.Code != http.StatusConflict || response.Body.String() != "{\"error\":\"ReauthorizationRequired\"}\n" {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
}

type unreachableDelegation struct{}

func (unreachableDelegation) Error() string {
	return "dial tcp private-pds.example: connection refused"
}
func (unreachableDelegation) FailureReason() string { return "network" }
func (unreachableDelegation) Unwrap() error {
	return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
}

// An unreachable member PDS logs a fixed transport kind, so an operator can
// tell a refused connection from a timeout without the host name.
func TestUnreachableDelegationLogsTransportKindLocalPDS(t *testing.T) {
	origin := startInventoryPDS(t)
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	handler, _ := inventoryPDSHandlerWithDelegation(t, origin, func(func(string) error) error { return unreachableDelegation{} })
	response := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(handler.(*Handler).target), "relay-secret")
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatalf("log=%s: %v", logs.String(), err)
	}
	if response.Code != http.StatusBadGateway || event["reason"] != "network" || event["transport"] != "connection_refused" || strings.Contains(logs.String(), "private-pds") {
		t.Fatalf("status=%d log=%s", response.Code, logs.String())
	}
}
