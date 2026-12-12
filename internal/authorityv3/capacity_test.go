//go:build capacity

package authorityv3

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type capacityConfig struct {
	Scale    float64       `json:"scale"`
	Accounts int           `json:"accounts"`
	Mailbox  int           `json:"mailbox_messages"`
	Tabs     int           `json:"tabs"`
	Cold     int           `json:"cold_opens_per_10_minutes"`
	Inbound  float64       `json:"inbound_per_second"`
	Duration time.Duration `json:"duration_ns"`
	Workers  int           `json:"workers"`
	Latency  time.Duration `json:"pds_latency_ns"`
	Slow     time.Duration `json:"pds_slow_latency_ns"`
	Tail     float64       `json:"pds_tail_fraction"`
	Restart  bool          `json:"restart"`
	Gap      time.Duration `json:"restart_gap_ns"`
	Seed     int           `json:"seed"`
	RSSLimit int64         `json:"rss_limit_bytes"`
}

var capacityOptions capacityConfig
var capacityOutput, capacitySteps string

func init() {
	c := &capacityOptions
	flag.Float64Var(&c.Scale, "scale", .01, "multiply accounts, tabs, cold opens and inbound rate")
	flag.IntVar(&c.Accounts, "accounts", 10000, "admitted accounts before scaling")
	flag.IntVar(&c.Mailbox, "mailbox", 200, "messages per mailbox; not scaled")
	flag.IntVar(&c.Tabs, "tabs", 1000, "open tabs before scaling")
	flag.IntVar(&c.Cold, "cold-opens", 100, "first opens per ten minutes before scaling")
	flag.Float64Var(&c.Inbound, "inbound", 10000*20*3/86400.0, "messages per second before scaling")
	flag.DurationVar(&c.Duration, "duration", 10*time.Minute, "measured duration per tab step, excluding warmup and drain")
	flag.IntVar(&c.Workers, "workers", 4, "real Node SDK worker processes (1..32)")
	flag.DurationVar(&c.Latency, "pds-latency", 150*time.Millisecond, "ordinary PDS request latency")
	flag.DurationVar(&c.Slow, "pds-slow", 1500*time.Millisecond, "slow PDS request latency")
	flag.Float64Var(&c.Tail, "pds-tail", .05, "slow request fraction")
	flag.BoolVar(&c.Restart, "restart", false, "restart broker halfway through each step")
	flag.DurationVar(&c.Gap, "restart-gap", 500*time.Millisecond, "listener downtime after broker stops")
	flag.IntVar(&c.Seed, "seed", 1, "deterministic PDS tail and workload phase seed")
	flag.Int64Var(&c.RSSLimit, "rss-limit", 3_000_000_000, "stop a run when sampled broker plus worker RSS exceeds this")
	flag.StringVar(&capacitySteps, "tab-steps", "", "comma-separated actual tab counts after scaling; each gets a fresh broker and PDS")
	flag.StringVar(&capacityOutput, "output", "capacity.json", "JSON result path")
}
func (c capacityConfig) scaled() (capacityConfig, error) {
	if c.Scale <= 0 || math.IsNaN(c.Scale) || math.IsInf(c.Scale, 0) || c.Accounts < 1 || c.Tabs < 1 || c.Cold < 0 || c.Inbound < 0 || math.IsNaN(c.Inbound) || math.IsInf(c.Inbound, 0) || c.Mailbox < 2 || c.Workers < 1 || c.Workers > 32 || c.Duration <= 0 || c.Latency < 0 || c.Slow < 0 || c.Gap < 0 || math.IsNaN(c.Tail) || math.IsInf(c.Tail, 0) || c.Tail < 0 || c.Tail > 1 || c.RSSLimit <= 0 {
		return c, errors.New("invalid capacity workload")
	}
	c.Accounts = max(1, int(math.Ceil(float64(c.Accounts)*c.Scale)))
	c.Tabs = max(1, int(math.Ceil(float64(c.Tabs)*c.Scale)))
	c.Cold = int(math.Ceil(float64(c.Cold) * c.Scale))
	c.Inbound *= c.Scale
	if c.Tabs+c.Cold > c.Accounts {
		return c, errors.New("tabs plus cold accounts exceed admitted accounts")
	}
	return c, nil
}
func capacityPercentile(values []float64, fraction float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	return sorted[max(0, int(math.Ceil(float64(len(sorted))*fraction))-1)]
}

func capacityWorkerRSS(workers []spacesdk.CapacityWorkerUsage, limit int) int64 {
	peaks := make([]int64, 0, len(workers))
	for _, worker := range workers {
		peaks = append(peaks, worker.PeakRSS)
	}
	sort.Slice(peaks, func(i, j int) bool { return peaks[i] > peaks[j] })
	var total int64
	// At most limit processes coexist, including workers being retired.
	for _, peak := range peaks[:min(limit, len(peaks))] {
		total += peak
	}
	return total
}

type capacitySample struct {
	Route   string  `json:"route"`
	Phase   string  `json:"phase"`
	Start   float64 `json:"start_seconds"`
	End     float64 `json:"end_seconds"`
	Seconds float64 `json:"seconds"`
	Status  int     `json:"status"`
	Failure string  `json:"failure,omitempty"`
}
type capacityRoute struct {
	Requests int            `json:"requests"`
	P50      float64        `json:"p50_seconds"`
	P95      float64        `json:"p95_seconds"`
	P99      float64        `json:"p99_seconds"`
	Errors   map[string]int `json:"errors_by_status"`
}

func capacityRoutes(samples []capacitySample, phase string) map[string]capacityRoute {
	grouped := make(map[string][]float64)
	errorsByRoute := make(map[string]map[string]int)
	for _, s := range samples {
		if phase != "" && s.Phase != phase {
			continue
		}
		grouped[s.Route] = append(grouped[s.Route], s.Seconds)
		if errorsByRoute[s.Route] == nil {
			errorsByRoute[s.Route] = map[string]int{}
		}
		if s.Status != 200 {
			key := strconv.Itoa(s.Status)
			if s.Failure != "" {
				key = s.Failure
			}
			errorsByRoute[s.Route][key]++
		}
	}
	result := make(map[string]capacityRoute)
	for r, v := range grouped {
		result[r] = capacityRoute{len(v), capacityPercentile(v, .5), capacityPercentile(v, .95), capacityPercentile(v, .99), errorsByRoute[r]}
	}
	return result
}

type capacityRun struct {
	Config                capacityConfig           `json:"effective_workload"`
	WallSeconds           float64                  `json:"wall_seconds_including_warmup"`
	Routes                map[string]capacityRoute `json:"measured_routes"`
	WarmupRoutes          map[string]capacityRoute `json:"warmup_routes"`
	Samples               []capacitySample         `json:"samples"`
	Brokers               []capacityBrokerSummary  `json:"broker_lifetimes"`
	CPUPerRequest         float64                  `json:"lifetime_cpu_seconds_per_request_including_warmup"`
	PeakBrokerRSS         int64                    `json:"rusage_peak_broker_rss_bytes"`
	PeakWorkerRSS         int64                    `json:"sum_worker_peak_rss_upper_bound_bytes"`
	PeakCombinedRSS       int64                    `json:"broker_workers_peak_rss_upper_bound_bytes"`
	MemoryStopped         bool                     `json:"stopped_at_rss_limit"`
	RestartAt             *float64                 `json:"restart_at_seconds,omitempty"`
	RestartFailures       int                      `json:"failed_requests_after_restart"`
	RecoverySeconds       *float64                 `json:"p95_recovery_seconds,omitempty"`
	RecoveryWindowSeconds int                      `json:"recovery_window_seconds"`
	Delivered             int                      `json:"inbound_delivered"`
	DeliveryErrors        int                      `json:"inbound_errors"`
	MaxInboundLag         float64                  `json:"max_inbound_schedule_lag_seconds"`
	ColdStarted           int                      `json:"cold_opens_started"`
	PassReadLatency       bool                     `json:"pass_read_latency"`
	ExtrapolatedTabs      float64                  `json:"linear_equivalent_tabs_not_capacity"`
}
type capacityProcess struct {
	cmd  *exec.Cmd
	scan *bufio.Scanner
}

func capacityStartBroker(t testing.TB, c capacityConfig, pds, address string) *capacityProcess {
	t.Helper()
	data, _ := json.Marshal(c)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCapacityBroker$", "-test.timeout=30m")
	cmd.Env = append(os.Environ(), "COMAIL_CAPACITY_CHILD=1", "COMAIL_CAPACITY_CONFIG="+string(data), "COMAIL_CAPACITY_PDS="+pds, "COMAIL_CAPACITY_ADDRESS="+address, "COMAIL_SPACES_WORKERS="+strconv.Itoa(c.Workers))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &capacityProcess{cmd: cmd, scan: bufio.NewScanner(stdout)}
	if !p.scan.Scan() || p.scan.Text() != `{"ready":true}` {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("capacity broker did not start")
	}
	return p
}
func (p *capacityProcess) stop(t testing.TB) capacityBrokerSummary {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	var result capacityBrokerSummary
	found := false
	for p.scan.Scan() {
		if strings.Contains(p.scan.Text(), `"sdk_by_route":`) {
			if err := json.Unmarshal(p.scan.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			found = true
		}
	}
	if err := p.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("missing broker rusage report")
	}
	return result
}

type capacityClient struct {
	base    string
	client  *http.Client
	targets []Target
	started time.Time
	mu      sync.Mutex
	samples []capacitySample
}

func (c *capacityClient) request(ctx context.Context, account int, route, phase string, input, output any) bool {
	data, err := json.Marshal(input)
	if err != nil {
		panic(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+route, bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", "Bearer relay-secret")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Capacity-Account", strconv.Itoa(account))
	req.Header.Set("X-Capacity-Phase", phase)
	started := time.Now()
	response, err := c.client.Do(req)
	status := 0
	failure := ""
	if err != nil {
		failure = "transport"
		if errors.Is(err, syscall.ECONNREFUSED) {
			failure = "connection_refused"
		}
		if errors.Is(err, context.DeadlineExceeded) {
			failure = "timeout"
		}
	} else {
		status = response.StatusCode
		if output != nil && status == 200 {
			if err := json.NewDecoder(response.Body).Decode(output); err != nil {
				status = 0
				failure = "invalid_json"
			}
		} else {
			_, _ = io.Copy(io.Discard, response.Body)
		}
		_ = response.Body.Close()
	}
	end := time.Now()
	sample := capacitySample{route, phase, started.Sub(c.started).Seconds(), end.Sub(c.started).Seconds(), end.Sub(started).Seconds(), status, failure}
	c.mu.Lock()
	c.samples = append(c.samples, sample)
	c.mu.Unlock()
	return status == 200
}
func (c *capacityClient) inventory(ctx context.Context, index int, phase string) *InventoryMessage {
	q := summaryInventoryQuery(c.targets[index])
	q.Limit = 500
	var selected *InventoryMessage
	for {
		var response inventoryResponse
		if !c.request(ctx, index, "/v3/inventory", phase, q, &response) {
			return selected
		}
		for _, entry := range response.Result.Entries {
			if entry.EmailSummary == nil {
				return nil
			}
			m := entry.Message
			selected = &m
		}
		if response.Result.NextAfter == "" {
			return selected
		}
		q.After = response.Result.NextAfter
		q.SnapshotID = response.Result.SnapshotID
	}
}
func capacityPause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func TestCapacity(t *testing.T) {
	if os.Getenv("COMAIL_CAPACITY_CHILD") != "" {
		return
	}
	c, err := capacityOptions.scaled()
	if err != nil {
		t.Fatal(err)
	}
	steps := []int{c.Tabs}
	if capacitySteps != "" {
		steps = nil
		for _, part := range strings.Split(capacitySteps, ",") {
			n, err := strconv.Atoi(part)
			if err != nil || n < 1 || n+c.Cold > c.Accounts {
				t.Fatal("invalid tab steps")
			}
			steps = append(steps, n)
		}
	}
	report := struct {
		Schema     int            `json:"schema_version"`
		StartedAt  string         `json:"started_at_utc"`
		Revision   string         `json:"base_revision"`
		Host       string         `json:"host_platform"`
		CPUs       int            `json:"logical_cpus"`
		Requested  capacityConfig `json:"requested_workload"`
		Notes      []string       `json:"measurement_notes"`
		Runs       []capacityRun  `json:"runs"`
		MaxTabs    int            `json:"max_tested_passing_tabs"`
		MaxP95Tabs int            `json:"max_tested_p95_under_2s_tabs"`
	}{Schema: 1, StartedAt: time.Now().UTC().Format(time.RFC3339), Host: runtime.GOOS + "/" + runtime.GOARCH, CPUs: runtime.NumCPU(), Requested: capacityOptions, Notes: []string{
		"Real authorityv3 HTTP handlers, real official engine and unmodified SDK Node workers with --jitless; synthetic member writes and delegated reader exchange replace OAuth/vault admission.",
		"Scale multiplies account, tab, cold-open counts (rounded up) and inbound rate. Mailbox size, latency, workers and time remain unchanged. tabs/scale is a workload equivalence, not a capacity prediction.",
		"Each step has fresh processes. Warmup opens each active mailbox with at most min(workers,4) concurrent opens before the timed workload; warmup latency is separate. CPU uses broker RUSAGE_SELF plus reaped SDK RUSAGE_CHILDREN over the entire lifetime, including warmup and shutdown; CPU/request uses all lifetime HTTP requests.",
		"RSS uses rusage at broker and worker exit. For each broker lifetime, add broker maxrss to the largest N worker maxrss values, where N is the configured pool size. This is a conservative upper bound, not a simultaneous RSS sample. The generator and PDS are excluded. Memory limit is checked after each lifetime, not enforced during a run.",
		"Tabs wait on in-memory change notifications without polling the broker. Message reads start at a seeded phase; each tab waits 60 seconds after its previous read. Slow actions postpone later actions, as in a single browser tab. Inbound uses the real /v3/messages/store handler, provider upload/applyWrites and signed readback, then wakes online tabs. This models broker traffic, not Inbox, nginx, browser or push-relay capacity.",
		"Cold opens start evenly across a 600-second window, including one at time zero. Short runs oversample the first cold open; inspect cold_opens_started. Inbound is scheduled independently of request completion; schedule lag and failures are reported.",
		"Restart drains current requests, closes the TCP listener and worker processes, waits restart-gap, then starts a new broker on the same address. Requests during the gap get connection refused, as nginx's ordinary upstream would; there is no socket activation, retry or queue simulation. Existing HTTP requests can drain, so this is graceful stop, not SIGKILL.",
		"Recovery is the first complete 10-second rolling completion window after restart with at least 5 read samples, p95 below 2 seconds, no errors and no read already waiting over 2 seconds, including reads started before that window. No qualifying window is null, not zero. Restart reconnects all tabs; no extra probe load is added.",
		"Read pass requires measured non-bootstrap read samples, p95 <2s, p99 <5s, no request errors and RSS within limit. CPU under 80% of four cores and 5 GB host deployment are not inferred from laptop results.",
	}}
	revision, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	report.Revision = strings.TrimSpace(string(revision))
	for _, tabs := range steps {
		c.Tabs = tabs
		var run capacityRun
		t.Run(strconv.Itoa(tabs)+"-tabs", func(t *testing.T) { run = capacityExecute(t, c) })
		report.Runs = append(report.Runs, run)
		var latencies []float64
		for _, sample := range run.Samples {
			if sample.Phase != "warmup" && sample.Route != "/v3/capabilities" && sample.Route != "/v3/messages/store" {
				latencies = append(latencies, sample.Seconds)
			}
		}
		if len(latencies) > 0 && capacityPercentile(latencies, .95) < 2 && !run.MemoryStopped && tabs > report.MaxP95Tabs {
			report.MaxP95Tabs = tabs
		}
		if run.PassReadLatency && tabs > report.MaxTabs {
			report.MaxTabs = tabs
		}
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(capacityOutput), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(capacityOutput, append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("tabs=%d peak_RSS_MB=%.1f cpu_s/request=%.4f pass=%v\n", tabs, float64(run.PeakCombinedRSS)/1e6, run.CPUPerRequest, run.PassReadLatency)
		fmt.Println("route                   requests    p50_ms    p95_ms    p99_ms sdk_calls queue_ms/call busy_s errors")
		names := make([]string, 0, len(run.Routes))
		for name := range run.Routes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			r := run.Routes[name]
			calls := 0
			queue, busy := 0.0, 0.0
			for _, broker := range run.Brokers {
				for key, m := range broker.Routes {
					if key == "measured "+name || key == "cold "+name || key == "inbound "+name {
						calls += m.Calls
						queue += m.QueueSeconds
						busy += m.BusySeconds
					}
				}
			}
			avgQueue := 0.0
			if calls > 0 {
				avgQueue = queue * 1000 / float64(calls)
			}
			fmt.Printf("%-24s %7d %9.1f %9.1f %9.1f %9d %13.3f %6.1f %v\n", name, r.Requests, r.P50*1000, r.P95*1000, r.P99*1000, calls, avgQueue, busy, r.Errors)
		}
		if run.MemoryStopped {
			break
		}
	}
}

func capacityExecute(t testing.TB, c capacityConfig) capacityRun {
	t.Helper()
	wall := time.Now()
	run := capacityRun{Config: c, RecoveryWindowSeconds: 10, ExtrapolatedTabs: float64(c.Tabs) / c.Scale}
	pdsOrigin := capacityPDS(t, c)
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	_ = reservation.Close()
	broker := capacityStartBroker(t, c, pdsOrigin, address)
	defer func() {
		if broker != nil {
			_ = broker.cmd.Process.Signal(syscall.SIGTERM)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport := &http.Transport{MaxIdleConns: max(100, c.Tabs*2), MaxIdleConnsPerHost: max(100, c.Tabs*2)}
	defer transport.CloseIdleConnections()
	client := &capacityClient{base: "http://" + address, client: &http.Client{Transport: transport, Timeout: 2 * time.Minute}, targets: make([]Target, c.Accounts), started: wall}
	for i := range client.targets {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, client.base+"/fixture/target", nil)
		req.Header.Set("X-Capacity-Account", strconv.Itoa(i))
		response, err := client.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewDecoder(response.Body).Decode(&client.targets[i])
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	selected := make([]*InventoryMessage, c.Tabs)
	warmSlots := make(chan struct{}, min(c.Workers, 4))
	var warm sync.WaitGroup
	for i := 0; i < c.Tabs; i++ {
		warm.Add(1)
		go func(index int) {
			defer warm.Done()
			warmSlots <- struct{}{}
			defer func() { <-warmSlots }()
			client.request(ctx, index, "/v3/capabilities", "warmup", capabilityRequest{Version: ProtocolVersion, Target: client.targets[index]}, nil)
			selected[index] = client.inventory(ctx, index, "warmup")
		}(i)
	}
	warm.Wait()
	t.Logf("warmed %d tabs in %s; measuring for %s", c.Tabs, time.Since(wall).Round(time.Second), c.Duration)
	// SDK attribution is split by phase in the broker; no counter reset can race a call.
	measuredStart := time.Now()
	deadline, stop := context.WithTimeout(ctx, c.Duration)
	defer stop()
	events := make([]chan struct{}, c.Accounts)
	for i := range events {
		events[i] = make(chan struct{}, 1)
	}
	var tasks sync.WaitGroup
	var deliveryMu sync.Mutex
	for i := 0; i < c.Tabs; i++ {
		tasks.Add(1)
		go func(index int) {
			defer tasks.Done()
			phase := time.Duration((index*7919+c.Seed*104729)%60000) * time.Millisecond
			timer := time.NewTimer(phase)
			defer timer.Stop()
			message := selected[index]
			for {
				select {
				case <-deadline.Done():
					return
				case <-events[index]:
					message = client.inventory(ctx, index, "measured")
				case <-timer.C:
					if message != nil {
						client.request(ctx, index, "/v3/messages/read", "measured", messageReadRequest{ProtocolVersion, client.targets[index], message.LogicalMessageID, message.Fingerprint}, nil)
					}
					timer.Reset(60 * time.Second)
				}
			}
		}(i)
	}
	// A notification wakes a tab once; a slow refresh coalesces later notifications.
	notify := func(index int) {
		select {
		case events[index] <- struct{}{}:
		default:
		}
	}
	tasks.Add(1)
	go func() {
		defer tasks.Done()
		if c.Inbound == 0 {
			return
		}
		interval := time.Duration(float64(time.Second) / c.Inbound)
		for n := 0; ; n++ {
			scheduled := measuredStart.Add(time.Duration(n+1) * interval)
			if !capacityPause(deadline, time.Until(scheduled)) {
				return
			}
			lag := time.Since(scheduled).Seconds()
			run.MaxInboundLag = max(run.MaxInboundLag, lag)
			tasks.Add(1)
			go func(n int) {
				defer tasks.Done()
				// Spread deliveries over admitted accounts; only online accounts wake tabs.
				index := (n*7919 + c.Seed) % c.Accounts
				target := client.targets[index]
				folder, err := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
				if err != nil {
					panic(err)
				}
				raw := []byte(fmt.Sprintf("From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: Synthetic inbound %d\r\n\r\nSynthetic inbound body", n))
				input := storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{SourceKey: fmt.Sprintf("inbound-%d", n), MailboxIDs: []string{folder}, Keywords: []string{}}, Message: protocolMessage{Raw: raw}}
				if !client.request(ctx, index, "/v3/messages/store", "inbound", input, nil) {
					deliveryMu.Lock()
					run.DeliveryErrors++
					deliveryMu.Unlock()
					return
				}

				deliveryMu.Lock()
				run.Delivered++
				deliveryMu.Unlock()
				notify(index)
			}(n)
		}
	}()
	tasks.Add(1)
	go func() {
		defer tasks.Done()
		if c.Cold == 0 {
			return
		}
		for i := 0; i < c.Cold; i++ {
			scheduled := measuredStart.Add(time.Duration(float64(i) * float64(10*time.Minute) / float64(c.Cold)))
			if !capacityPause(deadline, time.Until(scheduled)) {
				return
			}
			run.ColdStarted++
			// Cold opens are independent arrivals; SDK queueing stays visible.
			tasks.Add(1)
			go func(index int) {
				defer tasks.Done()
				client.request(ctx, index, "/v3/capabilities", "cold", capabilityRequest{Version: ProtocolVersion, Target: client.targets[index]}, nil)
				client.inventory(ctx, index, "cold")
			}(c.Tabs + i)
		}
	}()
	if c.Restart {
		if capacityPause(deadline, c.Duration/2) {
			at := time.Since(wall).Seconds()
			run.RestartAt = &at
			run.Brokers = append(run.Brokers, broker.stop(t))
			broker = nil
			// Ensure ongoing load makes ordinary upstream connection attempts during downtime.
			for i := 0; i < c.Tabs; i++ {
				notify(i)
			}
			if capacityPause(deadline, c.Gap) {
				broker = capacityStartBroker(t, c, pdsOrigin, address)
				for i := 0; i < c.Tabs; i++ {
					notify(i)
				}
			}
		}
	}
	<-deadline.Done()
	// Stop arrivals at the duration, then drain requests within their HTTP timeout.
	tasks.Wait()
	cancel()
	if broker != nil {
		run.Brokers = append(run.Brokers, broker.stop(t))
		broker = nil
	}
	run.WallSeconds = time.Since(wall).Seconds()
	run.Samples = client.samples
	var measured []capacitySample
	for _, sample := range run.Samples {
		if sample.Phase != "warmup" {
			measured = append(measured, sample)
		}
	}
	run.Routes = capacityRoutes(measured, "")
	run.WarmupRoutes = capacityRoutes(run.Samples, "warmup")
	totalCPU := 0.0
	for _, b := range run.Brokers {
		totalCPU += b.SelfCPU + b.ChildCPU
		workersRSS := capacityWorkerRSS(b.Workers, c.Workers)
		run.PeakBrokerRSS = max(run.PeakBrokerRSS, b.SelfPeakRSS)
		run.PeakWorkerRSS = max(run.PeakWorkerRSS, workersRSS)
		run.PeakCombinedRSS = max(run.PeakCombinedRSS, b.SelfPeakRSS+workersRSS)
	}
	run.MemoryStopped = run.PeakCombinedRSS > c.RSSLimit
	if len(run.Samples) > 0 {
		run.CPUPerRequest = totalCPU / float64(len(run.Samples))
	}
	var reads []float64
	failed := run.DeliveryErrors > 0
	for _, sample := range run.Samples {
		if sample.Phase == "warmup" && sample.Status != 200 {
			failed = true
		}
	}
	for _, s := range measured {
		if s.Status != 200 {
			failed = true
		}
		if s.Route != "/v3/capabilities" && s.Route != "/v3/messages/store" {
			reads = append(reads, s.Seconds)
		}
	}
	run.PassReadLatency = len(reads) > 0 && !failed && !run.MemoryStopped && capacityPercentile(reads, .95) < 2 && capacityPercentile(reads, .99) < 5
	if run.RestartAt != nil {
		at := *run.RestartAt
		for _, s := range measured {
			if s.End >= at && s.Status != 200 {
				run.RestartFailures++
			}
		}
		run.RecoverySeconds = capacityRecovery(measured, at, time.Since(wall).Seconds())
	}
	return run
}

func capacityPDS(t testing.TB, c capacityConfig) string {
	t.Helper()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		did := r.URL.Query().Get("did")
		valid := false
		for i := 0; i < c.Accounts; i++ {
			if capacityDID(i) == did {
				valid = true
				break
			}
		}
		if !valid {
			http.Error(w, "unknown synthetic account", 404)
			return
		}
		if r.URL.Path != "/mailbox" {
			http.NotFound(w, r)
			return
		}
		records, blobs := inventoryPDSMailbox(t, did, c.Mailbox)
		_ = json.NewEncoder(w).Encode(map[string]any{"records": records, "blobs": blobs})
	}))
	t.Cleanup(source.Close)
	pds := exec.Command("node", "../spacesdk/testdata/capacity-pds.mjs", source.URL, strconv.FormatInt(c.Latency.Milliseconds(), 10), strconv.FormatInt(c.Slow.Milliseconds(), 10), strconv.FormatFloat(c.Tail, 'f', -1, 64), strconv.Itoa(c.Seed))
	stdout, err := pds.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	pds.Stderr = os.Stderr
	if err := pds.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pds.Process.Kill(); _ = pds.Wait() })
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var info struct{ Origin string }
	if err := json.Unmarshal(line, &info); err != nil {
		t.Fatal(err)
	}
	return info.Origin
}

func capacityRecovery(samples []capacitySample, at, until float64) *float64 {
	for end := math.Ceil(at) + 10; end <= until; end++ {
		var values []float64
		bad := false
		for _, s := range samples {
			if s.Route == "/v3/capabilities" || s.Route == "/v3/messages/store" {
				continue
			}
			if s.Start <= end-2 && s.End > end {
				bad = true
			}
			if s.End >= end-10 && s.End <= end {
				values = append(values, s.Seconds)
				if s.Status != 200 {
					bad = true
				}
			}
		}
		if len(values) >= 5 && !bad && capacityPercentile(values, .95) < 2 {
			seconds := end - at
			return &seconds
		}
	}
	return nil
}
