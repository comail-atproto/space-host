package oauthclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func TestMintDelegationUsesPinnedExactSpaceAndBoundedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/xrpc/com.atproto.space.getDelegationToken" {
			t.Errorf("request target = %s %s", request.Method, request.URL.Path)
		}
		wantSpace := "at:space/" + testMemberDID + "/email.atmos.mailbox/primary"
		if request.URL.Query().Get("space") != wantSpace || len(request.URL.Query()) != 1 {
			t.Errorf("space query = %q", request.URL.RawQuery)
		}
		if request.Header.Get("Authorization") != "DPoP opaque-access" || request.Header.Get("DPoP") == "" {
			t.Error("delegation request omitted OAuth DPoP authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("DPoP-Nonce", "next-delegation-nonce")
		_, _ = w.Write([]byte(`{"token":"eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl"}`))
	}))
	defer server.Close()
	doer, _ := newTestSessionDoer(t, server.URL)

	delegation, err := doer.MintDelegation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	used := 0
	if err := delegation.Use(func(token string) error {
		used++
		if token != "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl" {
			t.Fatal("delegation token did not match bounded response")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if used != 1 {
		t.Fatalf("delegation uses = %d", used)
	}
	if err := delegation.Use(func(string) error { return nil }); !errors.Is(err, ErrDelegationConsumed) {
		t.Fatalf("second use error = %v, want ErrDelegationConsumed", err)
	}
}

func TestDelegationCannotBeReusedAfterConcurrentFailedExchange(t *testing.T) {
	delegation := &Delegation{token: "synthetic-single-use-delegation"}
	failed := errors.New("exchange failed")
	var calls atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- delegation.Use(func(token string) error {
			calls.Add(1)
			if token != "synthetic-single-use-delegation" {
				t.Error("exchange received the wrong delegation")
			}
			close(started)
			<-release
			return failed
		})
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("exchange did not receive delegation: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("exchange did not start")
	}
	concurrentResult := make(chan error, 1)
	go func() {
		concurrentResult <- delegation.Use(func(string) error { calls.Add(1); return nil })
	}()
	var concurrent error
	select {
	case concurrent = <-concurrentResult:
	case <-time.After(5 * time.Second):
		close(release)
		<-result
		<-concurrentResult
		t.Fatal("second use waited for the first exchange")
	}
	close(release)
	if err := <-result; !errors.Is(err, failed) {
		t.Fatalf("exchange error = %v", err)
	}
	if !errors.Is(concurrent, ErrDelegationConsumed) {
		t.Fatalf("concurrent use error = %v", concurrent)
	}
	if err := delegation.Use(func(string) error { calls.Add(1); return nil }); !errors.Is(err, ErrDelegationConsumed) {
		t.Fatalf("retry after failed exchange = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("exchange called %d times", calls.Load())
	}
	if strings.Contains(fmt.Sprintf("%s %#v", delegation, delegation), "synthetic-single-use-delegation") {
		t.Fatal("delegation leaked in formatted output")
	}
}

func TestMintDelegationRejectsUnsafeResponsesWithoutLeakingBody(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "non success", status: http.StatusUnauthorized, body: `{"error":"InvalidToken","message":"SECRET-UPSTREAM-TEXT"}`},
		{name: "unavailable", status: http.StatusServiceUnavailable, body: `{"error":"Unavailable","message":"SECRET-UPSTREAM-TEXT"}`},
		{name: "missing token", status: http.StatusOK, body: `{}`},
		{name: "unknown field", status: http.StatusOK, body: `{"token":"a.b.c","extra":true}`},
		{name: "trailing object", status: http.StatusOK, body: `{"token":"a.b.c"}{}`},
		{name: "not jwt", status: http.StatusOK, body: `{"token":"opaque token"}`},
		{name: "oversized", status: http.StatusOK, body: fmt.Sprintf(`{"token":"%s.a.b"}`, strings.Repeat("a", maxDelegationResponseBytes))},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("DPoP-Nonce", "next-delegation-nonce")
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			doer, _ := newTestSessionDoer(t, server.URL)
			if _, err := doer.MintDelegation(context.Background()); err == nil {
				t.Fatal("expected response rejection")
			} else if strings.Contains(err.Error(), "SECRET-UPSTREAM-TEXT") || strings.Contains(err.Error(), test.body) {
				t.Fatalf("error leaked upstream body: %v", err)
			} else if test.status >= 500 {
				var details interface{ HTTPStatus() int }
				if !errors.As(err, &details) || details.HTTPStatus() != test.status {
					t.Fatal("delegation HTTP status was lost")
				}
			}
		})
	}
}

func TestMintDelegationReportsOnlyAMissingScopeAsReauthorization(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		reauth bool
		signal string
	}{
		{name: "missing space scope", status: http.StatusForbidden, body: `{"error":"ScopeMissingError","message":"Missing required scope \"SECRET-UPSTREAM-TEXT\""}`, reauth: true, signal: "scope_missing"},
		{name: "missing space scope on a group host", status: http.StatusForbidden, body: `{"error":"ScopeMissing","message":"SECRET-UPSTREAM-TEXT"}`, reauth: true, signal: "scope_missing"},
		{name: "other forbidden error", status: http.StatusForbidden, body: `{"error":"AccountNotFound","message":"SECRET-UPSTREAM-TEXT"}`, signal: "unrecognized"},
		{name: "forbidden without JSON", status: http.StatusForbidden, body: `SECRET-UPSTREAM-TEXT`, signal: "unrecognized"},
		{name: "unauthorized", status: http.StatusUnauthorized, body: `{"error":"ScopeMissingError"}`},
		{name: "unavailable", status: http.StatusServiceUnavailable, body: `{"error":"ScopeMissingError"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("DPoP-Nonce", "next-delegation-nonce")
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			doer, _ := newTestSessionDoer(t, server.URL)
			_, err := doer.MintDelegation(context.Background())
			var details interface{ HTTPStatus() int }
			if errors.Is(err, ErrReauthorizationRequired) != test.reauth || !errors.As(err, &details) || details.HTTPStatus() != test.status {
				t.Fatalf("err = %v; want reauthorization %v with HTTP %d", err, test.reauth, test.status)
			}
			if strings.Contains(err.Error()+logs.String(), "SECRET-UPSTREAM-TEXT") {
				t.Fatal("upstream text leaked")
			}
			if test.signal == "" {
				if logs.Len() != 0 {
					t.Fatalf("unexpected log: %s", logs.String())
				}
				return
			}
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if event["msg"] != "member PDS refused delegation" || event["signal"] != test.signal || event["status"] != float64(http.StatusForbidden) {
				t.Fatalf("event = %v", event)
			}
		})
	}
}

func TestMintDelegationNamesWhyTheRequestFailed(t *testing.T) {
	for _, test := range []struct {
		name, reason string
		status       int
		handle       http.HandlerFunc
	}{
		{"reply without nonce", "dpop", http.StatusBadGateway, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}},
		{"refresh rejected", "token_refresh", http.StatusBadRequest, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("DPoP-Nonce", "synthetic-nonce")
			if r.URL.Path == "/oauth/token" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"SECRET-UPSTREAM-TEXT"}`))
				return
			}
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
		}},
		{"refresh reply without nonce", "token_refresh", http.StatusBadRequest, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/oauth/token" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
				return
			}
			w.Header().Set("DPoP-Nonce", "synthetic-nonce")
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
		}},
		{"other status", "http_status", http.StatusServiceUnavailable, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("DPoP-Nonce", "synthetic-nonce")
			w.WriteHeader(http.StatusServiceUnavailable)
		}},
		{"bad reply", "schema", 0, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("DPoP-Nonce", "synthetic-nonce")
			_, _ = w.Write([]byte(`{"token":"SECRET-UPSTREAM-TEXT"}`))
		}},
		{"network", "network", 0, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(test.handle)
			doer, session := newTestSessionDoer(t, server.URL)
			config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", session.Data.Scopes)
			session.Config = &config
			session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
			if test.handle == nil {
				server.Close()
			} else {
				defer server.Close()
			}
			_, err := doer.MintDelegation(context.Background())
			var failure interface{ FailureReason() string }
			if !errors.As(err, &failure) || failure.FailureReason() != test.reason {
				t.Fatalf("err = %v, want reason %s", err, test.reason)
			}
			status := 0
			var details interface{ HTTPStatus() int }
			if errors.As(err, &details) {
				status = details.HTTPStatus()
			}
			if status != test.status {
				t.Fatalf("status = %d, want %d: %v", status, test.status, err)
			}
			if strings.Contains(err.Error(), "SECRET-UPSTREAM-TEXT") {
				t.Fatal("upstream text leaked")
			}
		})
	}
}

func TestSpaceSetupKeepsStepAndErrorNameWhenTheReplyOmitsTheNonce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		nonces  []string
		missing bool
	}{
		{"absent", nil, true},
		{"duplicate", []string{"synthetic-a", "synthetic-b"}, false},
		{"invalid", []string{"bad nonce"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/xrpc/com.atproto.space.createSpace" {
					w.Header().Set("DPoP-Nonce", "synthetic-nonce")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"SpaceAlreadyExists"}`))
					return
				}
				// A PDS that rejects input before authentication sends no nonce.
				for _, nonce := range tc.nonces {
					w.Header().Add("DPoP-Nonce", nonce)
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"InvalidRequest","message":"SECRET-UPSTREAM-TEXT"}`))
			}))
			defer server.Close()
			doer, _ := newTestSessionDoer(t, server.URL)
			client, err := spaceprovision.New(spaceprovision.Config{Origin: server.URL, DID: testMemberDID, SpaceKey: "primary", AllowHTTP: true}, doer)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Ensure(context.Background())
			var failure *spaceprovision.StatusError
			if !errors.As(err, &failure) || failure.Step != "get" || failure.Status != http.StatusBadRequest || failure.Code != "InvalidRequest" || failure.NonceMissing != tc.missing {
				t.Fatalf("err = %#v, want get step with HTTP 400, InvalidRequest and NonceMissing=%v", err, tc.missing)
			}
		})
	}
}

func TestSpaceSetupReportsARefreshFailureAsATokenRefresh(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		if r.URL.Path == "/oauth/token" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	doer, session := newTestSessionDoer(t, server.URL)
	config := oauth.NewLocalhostConfig("http://127.0.0.1:49153/oauth/callback", session.Data.Scopes)
	session.Config = &config
	session.Data.AuthServerTokenEndpoint = server.URL + "/oauth/token"
	client, err := spaceprovision.New(spaceprovision.Config{Origin: server.URL, DID: testMemberDID, SpaceKey: "primary", AllowHTTP: true}, doer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Ensure(context.Background())
	var provider *spaceprovision.StatusError
	var failure interface{ FailureReason() string }
	var details interface{ HTTPStatus() int }
	if errors.As(err, &provider) || !errors.As(err, &failure) || failure.FailureReason() != "token_refresh" ||
		!errors.As(err, &details) || details.HTTPStatus() != http.StatusTooManyRequests {
		t.Fatalf("err = %#v, want a token refresh failure with HTTP 429 and no Spaces step", err)
	}
}
