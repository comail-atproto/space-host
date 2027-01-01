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

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type capacityConfig struct {
	Scale             float64       `json:"scale"`
	Accounts          int           `json:"accounts"`
	Mailbox           int           `json:"mailbox_messages"`
	Tabs              int           `json:"tabs"`
	Cold              int           `json:"cold_opens_per_10_minutes"`
	Inbound           float64       `json:"inbound_per_second"`
	Duration          time.Duration `json:"duration_ns"`
	Workers           int           `json:"workers"`
	Latency           time.Duration `json:"pds_latency_ns"`
	Slow              time.Duration `json:"pds_slow_latency_ns"`
	Tail              float64       `json:"pds_tail_fraction"`
	Restart           bool          `json:"restart"`
	RestartMode       string        `json:"restart_mode"`
	WarmCacheInterval time.Duration `json:"warm_cache_interval_ns"`
	Gap               time.Duration `json:"restart_gap_ns"`
	Seed              int           `json:"seed"`
	RSSLimit          int64         `json:"rss_limit_bytes"`
	Online            float64       `json:"online_fraction_override"`
	Opens             float64       `json:"opens_per_tab_per_minute"`
	InboundDay        float64       `json:"inbound_per_member_per_day_override"`
	LargeFraction     float64       `json:"large_mailbox_fraction"`
	IdleChecks        float64       `json:"submission_checks_per_member_per_hour"`
	CalendarReads     float64       `json:"calendar_snapshot_proxies_per_tab_per_hour"`
	ContactReads      float64       `json:"contacts_snapshot_proxies_per_tab_per_hour"`
	IMAPReads         float64       `json:"imap_checks_per_member_per_hour"`
	Probes            bool          `json:"probe_before_reads"`
	WarmConcurrency   int           `json:"warmup_concurrency"`
	WarmAll           bool          `json:"warm_background_accounts"`
	FastWarmup        bool          `json:"skip_pds_delay_during_warmup"`
	PDSHeapMB         int           `json:"synthetic_pds_heap_mb"`
	CacheBytes        int64         `json:"snapshot_cache_bytes_after_scaling"`
	StateWrites       float64       `json:"state_writes_per_open"`
	SummaryBytes      int64         `json:"summary_cache_bytes_after_scaling"`
	GoMemLimit        int64         `json:"go_memory_limit_bytes_after_scaling"`
	Refreshes         float64       `json:"inventory_refreshes_per_tab_per_minute"`
}

var capacityOptions capacityConfig
var capacityOutput, capacitySteps string

func init() {
	c := &capacityOptions
	flag.Float64Var(&c.Scale, "scale", .01, "multiply accounts, tabs, cold opens and inbound rate")
	flag.IntVar(&c.Accounts, "accounts", 10000, "admitted accounts before scaling")
	flag.IntVar(&c.Mailbox, "mailbox", 200, "messages per mailbox; not scaled")
	flag.IntVar(&c.Tabs, "tabs", 1000, "open tabs before scaling")
	flag.Float64Var(&c.Online, "online", -1, "online share; overrides tabs when nonnegative")
	flag.Float64Var(&c.Opens, "opens", 1, "message opens per tab per minute; zero disables")
	flag.Float64Var(&c.InboundDay, "inbound-day", -1, "inbound per member per day at 3x peak; overrides inbound")
	flag.Float64Var(&c.LargeFraction, "large-fraction", 0, "share of 2000-message mailboxes; others use mailbox")
	flag.Float64Var(&c.IdleChecks, "idle-checks", 0, "submission inventory checks per admitted member per hour")
	flag.Float64Var(&c.CalendarReads, "calendar-reads", 0, "signed snapshot proxies per tab per hour; not calendar API measurements")
	flag.Float64Var(&c.ContactReads, "contact-reads", 0, "signed snapshot proxies per tab per hour; not contacts API measurements")
	flag.Float64Var(&c.IMAPReads, "imap-checks", 0, "IMAP mailbox polls per admitted member per hour")
	flag.BoolVar(&c.Probes, "probes", false, "probe capabilities before each mail read, inventory page and delivery")
	flag.IntVar(&c.WarmConcurrency, "warmup-concurrency", 4, "maximum simultaneous warmup accounts")
	flag.BoolVar(&c.WarmAll, "warm-all", false, "warm submission snapshots for offline accounts before measuring")
	flag.BoolVar(&c.FastWarmup, "fast-warmup", false, "skip artificial PDS delay only during unmeasured warmup")
	flag.IntVar(&c.PDSHeapMB, "pds-heap-mb", 768, "Node heap limit for the synthetic PDS; raise it for large mailbox mixes")
	flag.Int64Var(&c.CacheBytes, "snapshot-cache", 1<<30, "snapshot cache bytes before scaling; zero inherits process defaults")
	flag.Float64Var(&c.StateWrites, "state-writes", 0, "share of opens followed by a flag write and inventory readback")
	flag.Int64Var(&c.SummaryBytes, "summary-cache", 0, "summary cache bytes before scaling; zero inherits process defaults")
	flag.Int64Var(&c.GoMemLimit, "gomemlimit", 0, "Go memory limit bytes before scaling; zero inherits process defaults")
	flag.Float64Var(&c.Refreshes, "inventory-refreshes", 0, "fallback inventory refreshes per tab per minute")
	flag.IntVar(&c.Cold, "cold-opens", 100, "first opens per ten minutes before scaling")
	flag.Float64Var(&c.Inbound, "inbound", 10000*20*3/86400.0, "messages per second before scaling")
	flag.DurationVar(&c.Duration, "duration", 10*time.Minute, "measured duration per tab step, excluding warmup and drain")
	flag.IntVar(&c.Workers, "workers", 4, "real Node SDK worker processes (1..32)")
	flag.DurationVar(&c.Latency, "pds-latency", 150*time.Millisecond, "ordinary PDS request latency")
	flag.DurationVar(&c.Slow, "pds-slow", 1500*time.Millisecond, "slow PDS request latency")
	flag.Float64Var(&c.Tail, "pds-tail", .05, "slow request fraction")
	flag.BoolVar(&c.Restart, "restart", false, "restart broker halfway through each step")
	flag.StringVar(&c.RestartMode, "restart-mode", "graceful", "graceful, kill-cold or kill-warm; kill modes require Linux and -restart")
	flag.DurationVar(&c.WarmCacheInterval, "warm-cache-interval", 5*time.Minute, "periodic warm hint save interval in kill modes")
	flag.DurationVar(&c.Gap, "restart-gap", 500*time.Millisecond, "listener downtime after broker stops")
	flag.IntVar(&c.Seed, "seed", 1, "deterministic PDS tail and workload phase seed")
	flag.Int64Var(&c.RSSLimit, "rss-limit", 3_000_000_000, "stop a run when sampled broker plus worker RSS exceeds this")
	flag.StringVar(&capacitySteps, "tab-steps", "", "comma-separated actual tab counts after scaling; each gets a fresh broker and PDS")
	flag.StringVar(&capacityOutput, "output", "capacity.json", "JSON result path")
}
func (c capacityConfig) scaled() (capacityConfig, error) {
	if c.RestartMode == "" {
		c.RestartMode = "graceful"
	}
	if c.RestartMode != "graceful" && c.RestartMode != "kill-cold" && c.RestartMode != "kill-warm" {
		return c, errors.New("invalid restart mode")
	}
	if c.RestartMode != "graceful" && (!c.Restart || c.WarmCacheInterval <= 0) {
		return c, errors.New("kill modes require -restart and a positive warm-cache-interval")
	}
	for _, value := range []float64{c.Online, c.Opens, c.InboundDay, c.LargeFraction, c.IdleChecks, c.CalendarReads, c.ContactReads, c.IMAPReads, c.StateWrites, c.Refreshes} {
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return c, errors.New("invalid capacity rate")
		}
	}
	if c.Online < -1 || c.Online > 1 || c.InboundDay < -1 || c.Opens < 0 || c.LargeFraction < 0 || c.LargeFraction > 1 || c.IdleChecks < 0 || c.CalendarReads < 0 || c.ContactReads < 0 || c.IMAPReads < 0 || c.StateWrites < 0 || c.StateWrites > 1 || c.CacheBytes < 0 || c.SummaryBytes < 0 || c.GoMemLimit < 0 || c.Refreshes < 0 {
		return c, errors.New("invalid capacity rate")
	}
	if c.Online >= 0 {
		c.Tabs = int(math.Ceil(float64(c.Accounts) * c.Online))
	}
	if c.InboundDay >= 0 {
		c.Inbound = float64(c.Accounts) * c.InboundDay * 3 / 86400
	}
	if c.Scale <= 0 || math.IsNaN(c.Scale) || math.IsInf(c.Scale, 0) || c.Accounts < 1 || c.Tabs < 0 || c.Cold < 0 || c.Inbound < 0 || math.IsNaN(c.Inbound) || math.IsInf(c.Inbound, 0) || c.Mailbox < 2 || c.Workers < 1 || c.Workers > 32 || c.Duration <= 0 || c.Latency < 0 || c.Slow < 0 || c.Gap < 0 || math.IsNaN(c.Tail) || math.IsInf(c.Tail, 0) || c.Tail < 0 || c.Tail > 1 || c.RSSLimit <= 0 {
		return c, errors.New("invalid capacity workload")
	}
	c.Accounts = max(1, int(math.Ceil(float64(c.Accounts)*c.Scale)))
	c.Tabs = max(0, int(math.Ceil(float64(c.Tabs)*c.Scale)))
	c.Cold = int(math.Ceil(float64(c.Cold) * c.Scale))
	c.Inbound *= c.Scale
	if c.CacheBytes > 0 {
		c.CacheBytes = max(1, int64(float64(c.CacheBytes)*c.Scale))
	}
	if c.SummaryBytes > 0 {
		c.SummaryBytes = max(summaryEntryBaseBytes, int64(float64(c.SummaryBytes)*c.Scale))
	}
	if c.GoMemLimit > 0 {
		c.GoMemLimit = max(1<<20, int64(float64(c.GoMemLimit)*c.Scale))
	}
	if c.Tabs+c.Cold > c.Accounts {
		return c, errors.New("tabs plus cold accounts exceed admitted accounts")
	}
	return c, nil
}

func (c capacityConfig) mailboxSize(index int) int {
	// Permute each hundred accounts so active and cold members share the mix.
	if float64((index*37+11)%100) < c.LargeFraction*100 {
		return 2000
	}
	return c.Mailbox
}

func (c capacityConfig) openInterval() time.Duration {
	if c.Opens == 0 {
		return 0
	}
	return time.Duration(float64(time.Minute) / c.Opens)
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
	Crash                 *capacityCrashResult     `json:"crash,omitempty"`
	RestartFailures       int                      `json:"failed_requests_after_restart"`
	RecoverySeconds       *float64                 `json:"p95_recovery_seconds,omitempty"`
	RecoveryWindowSeconds int                      `json:"recovery_window_seconds"`
	Delivered             int                      `json:"inbound_delivered"`
	DeliveryErrors        int                      `json:"inbound_errors"`
	MaxInboundLag         float64                  `json:"max_inbound_schedule_lag_seconds"`
	ColdStarted           int                      `json:"cold_opens_started"`
	PassReadLatency       bool                     `json:"pass_read_latency"`
	ExtrapolatedTabs      float64                  `json:"linear_equivalent_tabs_not_capacity"`
	MeasuredCPU           float64                  `json:"measured_cpu_seconds_including_drain"`
	MeasuredWall          float64                  `json:"measured_wall_seconds_including_drain"`
	WarmupCPU             float64                  `json:"warmup_cpu_seconds"`
	PDS                   map[string]any           `json:"pds_final_resources"`
	InteractiveP95        float64                  `json:"interactive_p95_seconds"`
	InteractiveP99        float64                  `json:"interactive_p99_seconds"`
	GeneratorPeakRSS      int64                    `json:"generator_peak_rss_bytes"`
	WarmupWorkers         int                      `json:"reaped_warmup_workers"`
	WarmupChildCPU        float64                  `json:"warmup_worker_cpu_seconds"`
}
type capacityProcess struct {
	cmd  *exec.Cmd
	scan *bufio.Scanner
}

func capacityStartBroker(t testing.TB, c capacityConfig, pds, address string, store *capacityFDStore, inherit bool) *capacityProcess {
	t.Helper()
	data, _ := json.Marshal(c)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCapacityBroker$", "-test.timeout=30m")
	for _, name := range []string{"blockprofile", "mutexprofile", "cpuprofile"} {
		if value := flag.Lookup("test." + name).Value.String(); value != "" {
			cmd.Args = append(cmd.Args, "-test."+name+"="+value+".broker")
		}
	}
	cmd.Env = append(os.Environ(), "COMAIL_CAPACITY_CHILD=1", "COMAIL_CAPACITY_CONFIG="+string(data), "COMAIL_CAPACITY_PDS="+pds, "COMAIL_CAPACITY_ADDRESS="+address, "COMAIL_SPACES_WORKERS="+strconv.Itoa(c.Workers))
	if c.CacheBytes > 0 {
		cmd.Env = append(cmd.Env, "COMAIL_SPACES_SNAPSHOT_CACHE_BYTES="+strconv.FormatInt(c.CacheBytes, 10), "COMAIL_SPACES_SNAPSHOT_CACHE_ENTRIES="+strconv.Itoa(max(1, int(12000*c.Scale))))
	}
	if c.GoMemLimit > 0 {
		cmd.Env = append(cmd.Env, "GOMEMLIMIT="+strconv.FormatInt(c.GoMemLimit, 10))
	}
	if store != nil {
		// Only kill modes need their own group, for the group-wide SIGKILL.
		// Otherwise Ctrl-C must still reach the broker and its workers.
		capacityProcessGroup(cmd)
		store.configure(t, cmd, inherit)
	}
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
	probes  bool
}

func (c *capacityClient) request(ctx context.Context, account int, route, phase string, input, output any) bool {
	if c.probes && !strings.HasSuffix(phase, "-proxy") && (route == "/v3/messages/read" || route == "/v3/inventory" || route == "/v3/messages/store" || route == "/v3/imap/mailbox" || route == "/v3/state/append") {
		c.request(ctx, account, "/v3/capabilities", phase, capabilityRequest{ProtocolVersion, c.targets[account]}, nil)
	}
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
	if c.RestartMode != "graceful" && runtime.GOOS != "linux" {
		t.Skip("SIGKILL warm cache capacity runs require Linux")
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
	}{Schema: 2, StartedAt: time.Now().UTC().Format(time.RFC3339), Host: runtime.GOOS + "/" + runtime.GOARCH, CPUs: runtime.NumCPU(), Requested: capacityOptions, Notes: []string{
		"Real authorityv3 HTTP handlers, real official engine and unmodified SDK Node workers with --jitless; synthetic member writes and delegated reader exchange replace OAuth/vault admission.",
		"Scale multiplies accounts, tabs, cold opens, inbound rate and configured cache byte budgets. Mailbox size, latency, workers and time stay fixed. tabs/scale is a workload equivalence, not a capacity prediction.",
		"Each step has fresh processes and bounded warmup concurrency. Fast warmup skips only artificial PDS delay; warm-all primes offline snapshots. Lifetime CPU includes warmup and shutdown; measured CPU subtracts warmup after reaping its workers and includes later startup and drain.",
		"RSS uses rusage at broker and worker exit. For each broker lifetime, add broker maxrss to the largest N worker maxrss values, where N is the configured pool size. This is a conservative upper bound, not a simultaneous RSS sample. PDS and generator peaks are reported separately. Memory limit is checked after each lifetime, not enforced during a run.",
		"Message opens use a seeded phase and configured think time after completion. Optional fallback polls run independently, at most one per tab. Notifications wake tabs without polling. Inbound uses the real store handler, upload, signed writes and readback. Calendar/contact phases are metadata inventory proxies, not those APIs. Inbox, nginx, browser and push-relay capacity are excluded.",
		"Cold opens start evenly across a 600-second window, including one at time zero. Short runs oversample the first cold open; inspect cold_opens_started. Inbound is scheduled independently of request completion; schedule lag and failures are reported.",
		"Default restart drains requests. kill-cold and kill-warm send SIGKILL to the broker process group without a shutdown save. Both periodically export through the production hint exporters and memfd transport; only kill-warm inherits the manager's last FD. The test scheduler uses the configured interval with 90-100% jitter and digest deduplication; it does not exercise the command's scheduler or a real systemd manager. No socket activation or retry queue is simulated.",
		"Crash metrics cover failures completing after the kill (including interrupted requests), recovery below successful interactive pre-kill p95, and the replacement broker's full lifetime RSS and SDK calls. PDS getRepo/listRepoOps counts are requests received since the pre-kill stats snapshot, not successful transfers. Copy age is measured since FDSTORE receipt, not export start. Killed-lifetime CPU and worker accounting are incomplete; post-restart graceful accounting is complete.",
		"Recovery is the first complete 10-second rolling completion window after restart with at least 5 read samples, p95 below 2 seconds, no errors and no read already waiting over 2 seconds, including reads started before that window. No qualifying window is null, not zero. Restart reconnects all tabs; no extra probe load is added.",
		"The legacy read gate includes cold and background reads. Separate interactive percentiles exclude cold opens and submission sweeps. No CPU headroom, shared-host memory or deployment guarantee is inferred from laptop results.",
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
	var store *capacityFDStore
	if c.RestartMode != "graceful" {
		store = capacityNewFDStore(t)
	}
	broker := capacityStartBroker(t, c, pdsOrigin, address, store, false)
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
	client.probes = c.Probes
	warmSlots := make(chan struct{}, min(c.Workers, max(1, c.WarmConcurrency)))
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
	if c.WarmAll {
		for i := 0; i < c.Accounts; i++ {
			warm.Add(1)
			go func(index int) {
				defer warm.Done()
				warmSlots <- struct{}{}
				defer func() { <-warmSlots }()
				client.request(ctx, index, "/v3/submissions/inventory", "warmup", submissionInventoryRequest{Version: ProtocolVersion, Target: client.targets[index], Limit: 100}, nil)
			}(i)
		}
		warm.Wait()
	}
	var baseline capacityBrokerSummary
	response, err := client.client.Get(client.base + "/fixture/measure")
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(response.Body).Decode(&baseline)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	run.WarmupCPU = baseline.SelfCPU + baseline.ChildCPU
	run.WarmupWorkers = len(baseline.Workers)
	run.WarmupChildCPU = baseline.ChildCPU
	response, err = client.client.Get(pdsOrigin + "/fixture/start")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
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
			interval := c.openInterval()
			if interval == 0 {
				interval = 365 * 24 * time.Hour
			}
			phase := time.Duration((int64(index)*7919+int64(c.Seed)*104729)%int64(max(1, interval/time.Millisecond))) * time.Millisecond
			if c.Opens == 0 {
				phase = interval
			}
			timer := time.NewTimer(phase)
			defer timer.Stop()
			message := selected[index]
			opens := 0
			for {
				select {
				case <-deadline.Done():
					return
				case <-events[index]:
					message = client.inventory(ctx, index, "measured")
				case <-timer.C:
					if message != nil {
						input := messageReadRequest{ProtocolVersion, client.targets[index], message.LogicalMessageID, message.Fingerprint}
						if float64((index*37+opens*17)%100) < c.StateWrites*100 {
							var selection messageReadResponse
							if client.request(ctx, index, "/v3/messages/read", "measured", input, &selection) {
								client.inventory(ctx, index, "measured")
								mutation := capacityFlagMutation(selection.Result.State, fmt.Sprintf("capacity-open-%d-%d", index, opens))
								if client.request(ctx, index, "/v3/state/append", "measured", stateRequest{ProtocolVersion, client.targets[index], mutation}, nil) {
									client.request(ctx, index, "/v3/inventory", "measured", inventoryRequest{Version: ProtocolVersion, Target: client.targets[index], LogicalMessageID: message.LogicalMessageID, Limit: 1}, nil)
								}
							}
						} else {
							client.request(ctx, index, "/v3/messages/read", "measured", input, nil)
						}
						opens++
					}
					timer.Reset(interval)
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
	// Auxiliary calendar/contact work uses an explicitly labelled signed-mailbox
	// snapshot proxy. It does not claim to exercise either application API.
	pollSlots := make([]chan struct{}, c.Tabs)
	for i := range pollSlots {
		pollSlots[i] = make(chan struct{}, 1)
	}
	for _, stream := range []struct {
		phase    string
		rate     float64
		accounts int
	}{
		{"submission", c.IdleChecks, c.Accounts},
		{"calendar-proxy", c.CalendarReads, c.Tabs},
		{"contacts-proxy", c.ContactReads, c.Tabs},
		{"imap", c.IMAPReads, c.Accounts},
		{"poll", c.Refreshes * 60, c.Tabs},
	} {
		if stream.rate == 0 || stream.accounts == 0 {
			continue
		}
		tasks.Add(1)
		go func() {
			defer tasks.Done()
			interval := time.Duration(float64(time.Hour) / (stream.rate * float64(stream.accounts)))
			for n := 0; ; n++ {
				if !capacityPause(deadline, time.Until(measuredStart.Add(time.Duration(n+1)*interval))) {
					return
				}
				tasks.Add(1)
				go func(n int) {
					defer tasks.Done()
					index := (n*7919 + c.Seed) % stream.accounts
					target := client.targets[index]
					switch stream.phase {
					case "poll":
						select {
						case pollSlots[index] <- struct{}{}:
							defer func() { <-pollSlots[index] }()
							client.inventory(ctx, index, "poll")
						default:
						}
					case "submission":
						client.request(ctx, index, "/v3/submissions/inventory", stream.phase, submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 100}, nil)
					case "imap":
						folder, err := mailboxstate.StandardFolderID(target.RepoDID, "inbox")
						if err != nil {
							panic(err)
						}
						client.request(ctx, index, "/v3/imap/mailbox", stream.phase, imapMailboxRequest{Version: ProtocolVersion, Target: target, FolderID: folder, Limit: 100}, nil)
					default:
						client.request(ctx, index, "/v3/inventory", stream.phase, inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, nil)
					}
				}(n)
			}
		}()
	}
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
			if store != nil {
				before := capacityPDSStats(t, client.client, pdsOrigin)
				at = time.Since(wall).Seconds()
				run.RestartAt = &at
				run.Brokers = append(run.Brokers, broker.kill(t))
				store.sync(t)
				present, age := store.copyAt(wall.Add(time.Duration(at * float64(time.Second))))
				run.Crash = &capacityCrashResult{CopyExisted: present, CopyAgeSeconds: age, pdsBefore: before}
			} else {
				run.Brokers = append(run.Brokers, broker.stop(t))
			}
			broker = nil
			// Ensure ongoing load makes ordinary upstream connection attempts during downtime.
			for i := 0; i < c.Tabs; i++ {
				notify(i)
			}
			if capacityPause(deadline, c.Gap) {
				broker = capacityStartBroker(t, c, pdsOrigin, address, store, c.RestartMode == "kill-warm")
				for i := 0; i < c.Tabs; i++ {
					notify(i)
				}
			}
		}
	}
	<-deadline.Done()
	// Stop arrivals at the duration, then drain requests within their HTTP timeout.
	tasks.Wait()
	run.MeasuredWall = time.Since(measuredStart).Seconds()
	cancel()
	if broker != nil {
		run.Brokers = append(run.Brokers, broker.stop(t))
		broker = nil
	}
	run.WallSeconds = time.Since(wall).Seconds()
	_, run.GeneratorPeakRSS = capacityCPU(syscall.RUSAGE_SELF)
	pdsResponse, err := client.client.Get(pdsOrigin + "/fixture/stats")
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(pdsResponse.Body).Decode(&run.PDS)
	_ = pdsResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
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
	run.MeasuredCPU = totalCPU - run.WarmupCPU
	var reads []float64
	var interactive []float64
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
			if s.Phase != "cold" && s.Phase != "submission" {
				interactive = append(interactive, s.Seconds)
			}
		}
	}
	run.InteractiveP95 = capacityPercentile(interactive, .95)
	run.InteractiveP99 = capacityPercentile(interactive, .99)
	run.PassReadLatency = len(reads) > 0 && !failed && !run.MemoryStopped && capacityPercentile(reads, .95) < 2 && capacityPercentile(reads, .99) < 5
	if run.RestartAt != nil {
		at := *run.RestartAt
		for _, s := range measured {
			if s.End >= at && s.Status != 200 {
				run.RestartFailures++
			}
		}
		run.RecoverySeconds = capacityRecovery(measured, at, run.WallSeconds)
		if run.Crash != nil {
			run.Crash.finish(run, measured)
		}
	}
	return run
}

func capacityFlagMutation(state MessageState, operation string) StateMutation {
	mutation := mutationForState(state, operation)
	mutation.Keywords = []string{"$seen"}
	if len(state.Keywords) == 1 {
		mutation.Keywords = []string{"$flagged", "$seen"}
	}
	return mutation
}

func capacityPDS(t testing.TB, c capacityConfig) string {
	t.Helper()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		did := r.URL.Query().Get("did")
		index := -1
		for i := 0; i < c.Accounts; i++ {
			if capacityDID(i) == did {
				index = i
				break
			}
		}
		if index < 0 {
			http.Error(w, "unknown synthetic account", 404)
			return
		}
		if r.URL.Path != "/mailbox" {
			http.NotFound(w, r)
			return
		}
		records, blobs := inventoryPDSMailbox(t, did, c.mailboxSize(index))
		if c.IMAPReads > 0 {
			folder, _ := mailboxstate.StandardFolderID(did, "inbox")
			identity, err := imapuid.NewFolderRecord(did, folder, 1)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, map[string]any{"collection": imapuid.Collection, "rkey": identity.RKey, "value": identity.Value})
			sequence := uint64(2)
			for _, record := range records[:len(records)-1] {
				state, ok := record["value"].(mailboxstate.RevisionRecord)
				if !ok {
					continue
				}
				identity, err := imapuid.NewMessageRecord(did, sequence, imapuid.MessageBinding{FolderID: folder, LogicalMessageID: state.LogicalMessageID, Version: state.Version, MembershipEpoch: record["rkey"].(string)}, uint32(sequence-1))
				if err != nil {
					t.Fatal(err)
				}
				records = append(records, map[string]any{"collection": imapuid.Collection, "rkey": identity.RKey, "value": identity.Value})
				sequence++
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": records, "blobs": blobs})
	}))
	t.Cleanup(source.Close)
	pds := exec.Command("node", "--max-old-space-size="+strconv.Itoa(c.PDSHeapMB), "../spacesdk/testdata/capacity-pds.mjs", source.URL, strconv.FormatInt(c.Latency.Milliseconds(), 10), strconv.FormatInt(c.Slow.Milliseconds(), 10), strconv.FormatFloat(c.Tail, 'f', -1, 64), strconv.Itoa(c.Seed), strconv.FormatBool(c.FastWarmup))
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
	return capacityRecoveryBelow(samples, at, until, 2)
}

func capacityRecoveryBelow(samples []capacitySample, at, until, threshold float64) *float64 {
	for end := math.Ceil(at) + 10; end <= until; end++ {
		var values []float64
		bad := false
		for _, s := range samples {
			if s.Route == "/v3/capabilities" || s.Route == "/v3/messages/store" {
				continue
			}
			if s.Start <= end-threshold && s.End > end {
				bad = true
			}
			if s.End >= end-10 && s.End <= end {
				values = append(values, s.Seconds)
				if s.Status != 200 {
					bad = true
				}
			}
		}
		if len(values) >= 5 && !bad && capacityPercentile(values, .95) < threshold {
			seconds := end - at
			return &seconds
		}
	}
	return nil
}
