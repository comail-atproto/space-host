package oauthclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The raw values are filtered by spacecredential.AcquisitionFailure before any log.
func TestMintDelegationKeepsTheRefusalNameAndChallenge(t *testing.T) {
	for _, test := range []struct {
		name, header, body, wantName, wantChallenge string
		status                                      int
		noNonce                                     bool
	}{
		{"second challenge carries the error", `Newauth realm="apps", DPoP error="invalid_dpop_proof"`, `{}`, "", "invalid_dpop_proof", http.StatusUnauthorized, false},
		{"token68 is not a parameter", `Newauth error==, DPoP error="invalid_dpop_proof"`, `{}`, "", "invalid_dpop_proof", http.StatusUnauthorized, false},
		{"unterminated quoted value", `DPoP error="invalid_dpop_proof`, `{}`, "", "present", http.StatusUnauthorized, false},
		{"401 with unquoted error", `DPoP error=invalid_dpop_proof, algs="ES256"`, `{}`, "", "invalid_dpop_proof", http.StatusUnauthorized, false},
		{"401 with upper-case parameter", `DPoP algs="ES256", ERROR="invalid_dpop_proof"`, `{}`, "", "invalid_dpop_proof", http.StatusUnauthorized, false},
		{"error inside a quoted realm", `DPoP realm="example, error=invalid_dpop_proof"`, `{}`, "", "present", http.StatusUnauthorized, false},
		{"error inside error_description", `DPoP error_description="see error=invalid_dpop_proof"`, `{}`, "", "present", http.StatusUnauthorized, false},
		{"escaped quote inside a value", `DPoP realm="a\", error=invalid_dpop_proof", error="invalid_request"`, `{}`, "", "invalid_request", http.StatusUnauthorized, false},
		{"401 without nonce keeps the challenge", `DPoP error="invalid_dpop_proof"`, `{"error":"BadJwt"}`, "BadJwt", "invalid_dpop_proof", http.StatusUnauthorized, true},
		{"401 without challenge", "", `{"error":"RepoDeactivated","message":"did:plc:privatemember"}`, "RepoDeactivated", "none", http.StatusUnauthorized, false},
		{"401 with DPoP error", `DPoP error="invalid_dpop_proof"`, `{"error":"BadJwtSignature"}`, "BadJwtSignature", "invalid_dpop_proof", http.StatusUnauthorized, false},
		{"401 challenge without error", `DPoP algs="ES256"`, `{}`, "", "present", http.StatusUnauthorized, false},
		{"400 has no challenge", "", `{"error":"InvalidRequest"}`, "InvalidRequest", "", http.StatusBadRequest, false},
		{"cut at 4 KiB", "", `{"error":"InvalidRequest","message":"` + strings.Repeat("p", 5000) + `"}`, "", "", http.StatusBadRequest, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if !test.noNonce {
					w.Header().Set("DPoP-Nonce", "synthetic-nonce")
				}
				if test.header != "" {
					w.Header().Set("WWW-Authenticate", test.header)
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			doer, _ := newTestSessionDoer(t, server.URL)
			_, err := doer.MintDelegation(context.Background())
			var failure interface{ FailureReason() string }
			var refusal interface {
				HTTPStatus() int
				XRPCErrorName() string
				AuthChallenge() string
			}
			if !errors.As(err, &failure) || failure.FailureReason() != map[bool]string{false: "http_status", true: "dpop"}[test.noNonce] || !errors.As(err, &refusal) || refusal.HTTPStatus() != test.status ||
				refusal.XRPCErrorName() != test.wantName || refusal.AuthChallenge() != test.wantChallenge {
				t.Fatalf("err = %v, want name %q and challenge %q", err, test.wantName, test.wantChallenge)
			}
			if strings.Contains(err.Error(), "privatemember") || strings.Contains(err.Error(), "ppp") {
				t.Fatal("refusal body escaped")
			}
		})
	}
}

func TestMintDelegationNamesAForbiddenRefusal(t *testing.T) {
	for _, test := range []struct {
		body, wantName string
		reauthorize    bool
	}{
		{`{"error":"RepoDeactivated","message":"did:plc:privatemember"}`, "RepoDeactivated", false},
		{`{"error":"ScopeMissingError"}`, "ScopeMissingError", true},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("DPoP-Nonce", "synthetic-nonce")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(test.body))
		}))
		doer, _ := newTestSessionDoer(t, server.URL)
		_, err := doer.MintDelegation(context.Background())
		server.Close()
		var refusal interface {
			HTTPStatus() int
			XRPCErrorName() string
		}
		if !errors.As(err, &refusal) || refusal.HTTPStatus() != http.StatusForbidden || refusal.XRPCErrorName() != test.wantName ||
			errors.Is(err, ErrReauthorizationRequired) != test.reauthorize {
			t.Fatalf("body %s: err = %v", test.body, err)
		}
		if strings.Contains(err.Error(), "privatemember") {
			t.Fatal("refusal body escaped")
		}
	}
}

func TestMintDelegationKeepsRateLimitSeconds(t *testing.T) {
	for _, test := range []struct {
		retryAfter, policy    string
		wantRetry, wantWindow int
		noNonce               bool
	}{
		{"30", `20;w=300`, 30, 300, false},
		{"Wed, 21 Oct 2026 07:28:00 GMT", `20;w=soon`, 0, -1, false},
		{"", "", -1, -1, false},
		{"45", `20;w=600`, 45, 600, true},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if !test.noNonce {
				w.Header().Set("DPoP-Nonce", "synthetic-nonce")
			}
			if test.retryAfter != "" {
				w.Header().Set("Retry-After", test.retryAfter)
			}
			if test.policy != "" {
				w.Header().Set("RateLimit-Policy", test.policy)
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"RateLimitExceeded"}`))
		}))
		doer, _ := newTestSessionDoer(t, server.URL)
		_, err := doer.MintDelegation(context.Background())
		server.Close()
		var limited interface {
			RetryAfterSeconds() int
			RateLimitWindowSeconds() int
		}
		var failure interface{ FailureReason() string }
		wantReason := map[bool]string{false: "http_status", true: "dpop"}[test.noNonce]
		if !errors.As(err, &failure) || failure.FailureReason() != wantReason ||
			!errors.As(err, &limited) || limited.RetryAfterSeconds() != test.wantRetry || limited.RateLimitWindowSeconds() != test.wantWindow {
			t.Fatalf("headers %q %q: err = %v", test.retryAfter, test.policy, err)
		}
	}
}

func TestRateLimitSecondsClampsDatesAndOverflow(t *testing.T) {
	for _, value := range []string{"9999999999999999999999999999999", "9223372036", time.Now().Add(48 * time.Hour).UTC().Format(http.TimeFormat), "Fri, 31 Dec 9999 23:59:59 GMT"} {
		retry, _ := RateLimitSeconds(http.Header{"Retry-After": {value}})
		if retry != 86400 {
			t.Errorf("Retry-After %q: got %d; want 86400", value, retry)
		}
	}
}
