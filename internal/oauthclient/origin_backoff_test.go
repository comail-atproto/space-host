package oauthclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPinnedClientsRequireSeveralSourcesForOriginCooldown(t *testing.T) {
	for _, retry := range []string{"120", time.Now().Add(2 * time.Minute).UTC().Format(http.TimeFormat), "", "invalid"} {
		t.Run(retry, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Retry-After", retry)
				w.Header().Set("RateLimit-Policy", "100;w=3600")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":"RateLimitExceeded","message":"private upstream text"}`)
			}))
			defer server.Close()
			for i := 0; i < 6; i++ {
				client, _, err := NewPinnedHTTPClient(server.URL, true)
				if err != nil {
					t.Fatal(err)
				}
				defer client.CloseIdleConnections()
				// A fresh client represents another member, including its write or refresh.
				response, err := client.Post(server.URL+"/oauth/token", "application/json", strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(response.Body)
				response.Body.Close()
				if response.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("status=%d", response.StatusCode)
				}
				if i >= 3 {
					seconds, err := strconv.Atoi(response.Header.Get("Retry-After"))
					if err != nil || seconds <= 0 || strings.Contains(string(body), "private") {
						t.Errorf("unsafe cooldown response: headers=%v body=%s", response.Header, body)
					}
				}
			}
			if got := calls.Load(); got != 3 {
				t.Fatalf("outbound requests during one origin cooldown=%d; want 3", got)
			}
			t.Logf("six member attempts made %d outbound request", calls.Load())
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
			defer other.Close()
			client, _, err := NewPinnedHTTPClient(other.URL, true)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			response, err := client.Get(other.URL)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatal("another origin was slowed")
			}
		})
	}
}

func TestAccountBackoffAndOriginProbeRecovery(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	b := originBackoff{entries: make(map[string]originCooldown)}
	limited := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"2578"}, "Ratelimit-Policy": {"100;w=3600"}}}
	const origin = "https://pds.example"
	b.observeAccount(origin, "alice", limited, now, 500*time.Millisecond, false)
	if delay, _ := b.admit(origin, "alice", now); delay != 2578*time.Second+500*time.Millisecond {
		t.Fatalf("member delay=%s", delay)
	}
	if delay, _ := b.admit(origin, "bob", now); delay > 0 {
		t.Fatal("hourly limit delayed another member")
	}
	b.observeAccount(origin, "alice", &http.Response{StatusCode: 200}, now.Add(time.Second), 0, false)
	if delay, _ := b.admit(origin, "alice", now.Add(time.Second)); delay <= 0 {
		t.Fatal("in-flight success cleared member limit")
	}
	b.observeAccount(origin, "bob", limited, now.Add(time.Second), 0, false)
	b.observeAccount(origin, "carol", limited, now.Add(2*time.Second), time.Second, false)
	if delay, _ := b.admit(origin, "dave", now.Add(2*time.Second)); delay != time.Minute {
		t.Fatalf("shared pause=%s", delay)
	}
	later := now.Add(62 * time.Second)
	if delay, probe := b.admit(origin, "dave", later); delay > 0 || !probe {
		t.Fatal("missing recovery probe")
	}
	if delay, _ := b.admit(origin, "eve", later); delay <= 0 {
		t.Fatal("allowed a second probe")
	}
	b.observeAccount(origin, "dave", &http.Response{StatusCode: 200}, later, 0, true)
	if delay, probe := b.admit(origin, "eve", later); delay > 0 || probe {
		t.Fatal("origin did not recover")
	}
	if delay, _ := b.admit(origin, "alice", later); delay <= 0 {
		t.Fatal("origin recovery cleared account deadline")
	}
}

func TestShortWindowRequiresNoAccountScope(t *testing.T) {
	now := time.Now()
	for _, scope := range []string{"", ";scope=account", ";scope=\"account\""} {
		b := originBackoff{entries: make(map[string]originCooldown)}
		response := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"3600"}, "Ratelimit-Policy": {"100;w=300" + scope}}}
		b.observeAccount("https://pds.example", "alice", response, now, 500*time.Millisecond, false)
		delay, _ := b.admit("https://pds.example", "bob", now)
		if scope == "" && delay != time.Minute || scope != "" && delay > 0 {
			t.Fatalf("scope=%q delay=%s", scope, delay)
		}
	}
}

func TestScatteredOrRepeatedMemberLimitsDoNotPauseOrigin(t *testing.T) {
	now := time.Now()
	b := originBackoff{entries: make(map[string]originCooldown)}
	limited := &http.Response{StatusCode: 429, Header: http.Header{"Ratelimit-Policy": {"100;w=3600"}}}
	for i, member := range []string{"alice", "alice", "bob", "carol"} {
		b.observeAccount("https://pds.example", member, limited, now.Add(time.Duration(i)*11*time.Second), 0, false)
	}
	if delay, _ := b.admit("https://pds.example", "dave", now.Add(34*time.Second)); delay > 0 {
		t.Fatal("scattered limits paused origin")
	}
}

func TestRetryAfterDelay(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"120", 120 * time.Second, true},
		{"0", 0, true},
		{now.Add(3 * time.Minute).Format(http.TimeFormat), 3 * time.Minute, true},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
		{"", 0, false}, {"-1", 0, false}, {"1.5", 0, false},
	} {
		got, ok := retryAfterDelay(test.value, now)
		if got != test.want || ok != test.ok {
			t.Fatalf("%q: %s,%t; want %s,%t", test.value, got, ok, test.want, test.ok)
		}
	}
	if got, ok := retryAfterDelay("9999999999999999999999999999999", now); !ok || got < 24*time.Hour {
		t.Fatal("huge delay overflowed")
	}
	b := originBackoff{entries: make(map[string]originCooldown)}
	b.observeAccount("https://pds.example", "alice", &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"9223372036"}}}, now, time.Second-time.Nanosecond, false)
	if delay, _ := b.admit("https://pds.example", "alice", now); delay < 24*time.Hour {
		t.Fatal("jitter overflowed a long retry delay")
	}
}

func TestRateLimitSecondsAcceptsHTTPDate(t *testing.T) {
	header := http.Header{"Retry-After": {time.Now().Add(2 * time.Minute).UTC().Format(http.TimeFormat)}}
	seconds, _ := RateLimitSeconds(header)
	if seconds < 119 || seconds > 120 {
		t.Fatalf("HTTP-date delay=%d", seconds)
	}
}

func TestHourlyLimitDoesNotDelayAnotherSource(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "2578")
			w.Header().Set("RateLimit-Policy", "100;w=3600")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer server.Close()
	first, _, _ := NewPinnedHTTPClient(server.URL, true)
	second, _, _ := NewPinnedHTTPClient(server.URL, true)
	defer first.CloseIdleConnections()
	defer second.CloseIdleConnections()
	for _, test := range []struct {
		client *http.Client
		want   int
	}{{first, 429}, {first, 429}, {second, 200}} {
		response, err := test.client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != test.want {
			t.Fatalf("status=%d; want %d", response.StatusCode, test.want)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("outbound calls=%d; want 2", calls.Load())
	}
}

func TestOriginProbeFailureAndLateSuccessKeepCooldown(t *testing.T) {
	now := time.Now()
	b := originBackoff{entries: make(map[string]originCooldown)}
	limited := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"120"}, "Ratelimit-Policy": {"100;w=300"}}}
	b.observeAccount("https://pds.example", "alice", limited, now, 0, false)
	now = now.Add(time.Minute)
	if delay, probe := b.admit("https://pds.example", "bob", now); delay > 0 || !probe {
		t.Fatal("missing probe")
	}
	b.observeAccount("https://pds.example", "carol", limited, now, 0, false)
	b.observeAccount("https://pds.example", "bob", &http.Response{StatusCode: 200}, now, 0, true)
	if delay, _ := b.admit("https://pds.example", "dave", now); delay != time.Minute {
		t.Fatal("late success cleared new pause")
	}
	now = now.Add(time.Minute)
	_, probe := b.admit("https://pds.example", "dave", now)
	if !probe {
		t.Fatal("missing second probe")
	}
	b.observeAccount("https://pds.example", "dave", nil, now, 0, true)
	if delay, _ := b.admit("https://pds.example", "eve", now); delay <= 0 {
		t.Fatal("failed probe released all callers")
	}
}

func TestAccountCooldownCoversItsOtherClients(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "3600")
		w.Header().Set("RateLimit-Policy", "100;w=3600")
		w.WriteHeader(429)
	}))
	defer server.Close()
	for _, account := range []string{"alice", "alice", "bob"} {
		client, _, err := NewPinnedHTTPClient(server.URL, true)
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		request, _ := http.NewRequestWithContext(WithRateLimitAccount(t.Context(), account), http.MethodGet, server.URL, nil)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	}
	if calls.Load() != 2 {
		t.Fatalf("outbound calls=%d; want 2", calls.Load())
	}
}

func TestAccountFallbackAndStaleEntryCleanup(t *testing.T) {
	now := time.Now()
	b := originBackoff{entries: make(map[string]originCooldown)}
	for i := range 9 {
		b.observeAccount("https://pds.example", "alice", &http.Response{StatusCode: 429, Header: make(http.Header)}, now, 0, false)
		if delay, _ := b.admit("https://pds.example", "alice", now); delay != min(time.Second<<i, time.Minute) {
			t.Fatalf("fallback=%s", delay)
		}
	}
	b.observeAccount("https://other.example", "bob", &http.Response{StatusCode: 429, Header: make(http.Header)}, now.Add(12*time.Minute), 0, false)
	if _, ok := b.entries[cooldownKey("https://pds.example", "alice")]; ok {
		t.Fatal("stale member retained")
	}
	if _, ok := b.origins["https://pds.example"]; ok {
		t.Fatal("stale origin retained")
	}
}

func TestRedirectDoesNotRecoverOrigin(t *testing.T) {
	now := time.Now()
	b := originBackoff{entries: make(map[string]originCooldown)}
	limited := &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"60"}, "Ratelimit-Policy": {"100;w=300"}}}
	b.observeAccount("https://pds.example", "alice", limited, now, 0, false)
	now = now.Add(time.Minute)
	_, probe := b.admit("https://pds.example", "bob", now)
	if !probe {
		t.Fatal("missing probe")
	}
	b.observeAccount("https://pds.example", "bob", &http.Response{StatusCode: 302}, now, 0, true)
	if delay, _ := b.admit("https://pds.example", "carol", now); delay <= 0 {
		t.Fatal("redirect released origin")
	}
}
