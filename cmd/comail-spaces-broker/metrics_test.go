package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/prometheus/client_golang/prometheus"
)

func TestAuthorityMetricsMeasureLongBackgroundReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := prometheus.NewRegistry()
		backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(100 * time.Second)
			w.WriteHeader(http.StatusOK)
		})
		handler := newObservedRootHandler(reg, http.NotFoundHandler(), backend, nil, nil, nil, nil)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/authority/v3/snapshot", nil))
		metrics, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, metric := range metrics {
			if metric.GetName() != "comail_space_host_http_request_duration_seconds" {
				continue
			}
			histogram := metric.Metric[0].GetHistogram()
			for _, bucket := range histogram.Bucket {
				if bucket.GetUpperBound() == 120 && bucket.GetCumulativeCount() == 1 && histogram.GetSampleSum() == 100 {
					return
				}
			}
		}
		t.Fatal("long snapshot duration has no finite 120-second bucket")
	})
}

func TestObservedAuthorityPreservesWriteDeadline(t *testing.T) {
	deadlineErrors := make(chan error, 1)
	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deadlineErrors <- http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
		// Snapshot reads can outlast the ordinary server deadline.
		time.Sleep(100 * time.Millisecond)
		_, _ = io.WriteString(w, "snapshot complete")
	})
	server := httptest.NewUnstartedServer(newObservedRootHandler(prometheus.NewRegistry(), http.NotFoundHandler(), backend, nil, nil, nil, nil))
	server.Config.WriteTimeout = 50 * time.Millisecond
	server.Start()
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	response, err := client.Get(server.URL + "/authority/v3/snapshot")
	if deadlineErr := <-deadlineErrors; deadlineErr != nil {
		t.Errorf("authority could not extend its write deadline: %v", deadlineErr)
	}
	if err != nil {
		t.Fatalf("snapshot response failed: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "snapshot complete" {
		t.Fatalf("snapshot response: status=%d body=%q error=%v", response.StatusCode, body, err)
	}
}

func TestPrivateMetricsObserveSurfacesWithoutIdentities(t *testing.T) {
	reg := prometheus.NewRegistry()
	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	handler := newObservedRootHandler(reg, backend, backend, nil, backend, nil, nil)
	for _, path := range []string{"/authority/v3/messages/private-account?token=private-token", "/calendar/api/v1/private-calendar", "/oauth/client/private-profile/metadata.json"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusBadGateway {
			t.Fatalf("response changed: %d", response.Code)
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("metrics returned %d", response.Code)
	}
	body := response.Body.String()
	for _, surface := range []string{"authority", "calendar", "onboarding"} {
		want := `comail_space_host_http_requests_total{code="502",method="get",surface="` + surface + `"} 1`
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
	for _, private := range []string{"private-account", "private-token", "private-calendar", "private-profile"} {
		if strings.Contains(body, private) {
			t.Fatalf("private request data leaked: %s", private)
		}
	}
	if !strings.Contains(body, "go_goroutines") {
		t.Fatal("runtime collector missing")
	}
	for _, name := range []string{"comail_space_host_outbound_requests_total", "comail_space_host_pds_busiest_origin_requests_5m", "comail_space_host_pds_origins_5m", "comail_space_host_outbound_overflow_requests_5m"} {
		if !strings.Contains(body, name) {
			t.Errorf("outbound collector missing %s", name)
		}
	}
	// A scrape and an anonymous liveness probe do not count as product traffic.
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Body.String() == "" || strings.Contains(response.Body.String(), `surface="metrics"`) {
		t.Fatal("scrape was counted as product traffic")
	}
}

func TestSDKWorkerMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	handler := newObservedRootHandler(reg, http.NotFoundHandler(), nil, nil, nil, nil, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	busy, limit := spacesdk.WorkerCounts()
	metrics, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{"comail_space_host_sdk_workers_busy": float64(busy), "comail_space_host_sdk_workers_limit": float64(limit)}
	for _, metric := range metrics {
		value, ok := want[metric.GetName()]
		if !ok {
			continue
		}
		if len(metric.Metric) != 1 || len(metric.Metric[0].Label) != 0 || metric.Metric[0].Gauge == nil || metric.Metric[0].Gauge.GetValue() != value {
			t.Errorf("unexpected gauge %s: %v", metric.GetName(), metric.Metric)
		}
		delete(want, metric.GetName())
	}
	if len(want) != 0 {
		t.Errorf("missing gauges: %v", want)
	}
}

func TestAdmittedAccountMetrics(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "vault"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	plc := httptest.NewServer(http.NotFoundHandler())
	defer plc.Close()
	resolver, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	broker, _, _, err := configureDurableAuthorityWithOptions(t.Context(), configured, strings.Repeat("r", 32), strings.Repeat("a", 32), vault, resolver, durableAuthorityOptions{network: testIPResolver{}})
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	newObservedRootHandler(reg, broker, nil, nil, nil, nil, nil)
	// A scrape must not decrypt the vault, so it still works once it is closed.
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}
	metrics, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{"comail_space_host_admitted_accounts": 1, "comail_space_host_deferred_accounts": 0, "comail_space_host_admitted_accounts_limit": onboardingbroker.MaxExplicitAccounts}
	for _, metric := range metrics {
		value, ok := want[metric.GetName()]
		if !ok {
			continue
		}
		if len(metric.Metric) != 1 || len(metric.Metric[0].Label) != 0 || metric.Metric[0].Gauge == nil || metric.Metric[0].Gauge.GetValue() != value {
			t.Errorf("unexpected gauge %s: %v", metric.GetName(), metric.Metric)
		}
		delete(want, metric.GetName())
	}
	if len(want) != 0 {
		t.Errorf("missing gauges: %v", want)
	}
}

func TestMessageReadStepMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stop := messageread.Start(r.Context(), messageread.CommitFirst)
		stop()
		w.WriteHeader(http.StatusOK)
	})
	handler := newObservedRootHandler(reg, http.NotFoundHandler(), backend, nil, nil, nil, nil)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/authority/v3/messages/read", nil))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(response.Body.String(), `comail_space_host_message_read_step_duration_seconds_count{step="commit_first"} 1`) {
		t.Fatal("message read timing missing from registry")
	}
}

func TestSDKQueueMetricsUseFixedClasses(t *testing.T) {
	reg := prometheus.NewRegistry()
	newObservedRootHandler(reg, http.NotFoundHandler(), nil, nil, nil, nil, nil)
	metrics, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, family := range metrics {
		name := family.GetName()
		if name != "comail_space_host_sdk_queue_wait_seconds" && name != "comail_space_host_sdk_shed_total" {
			continue
		}
		seen[name] = true
		classes := map[string]bool{}
		for _, metric := range family.Metric {
			if len(metric.Label) != 1 || metric.Label[0].GetName() != "class" {
				t.Fatalf("unexpected labels: %v", metric.Label)
			}
			classes[metric.Label[0].GetValue()] = true
		}
		if len(classes) != 3 || !classes["interactive"] || !classes["background"] || !classes["delivery"] {
			t.Fatalf("classes=%v", classes)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("metrics missing: %v", seen)
	}
}
