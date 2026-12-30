//go:build capacity

package authorityv3

import (
	"crypto/sha256"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/warmcache"
)

// Keep the command's envelope and budgets so the real importers validate the hints.
// The capacity broker has synthetic admission and does not run package main.
type capacityWarmHints struct {
	Snapshots json.RawMessage
	Summaries json.RawMessage
}

func capacityExportWarmHints() ([]byte, error) {
	out := warmcache.NewCompressed()
	if _, err := out.Write([]byte(`{"Snapshots":`)); err != nil {
		return nil, err
	}
	if err := officialspaces.WriteSnapshotHints(out, warmcache.SnapshotBytes()); err != nil {
		return nil, err
	}
	if _, err := out.Write([]byte(`,"Summaries":`)); err != nil {
		return nil, err
	}
	if err := WriteSummaryHints(out, warmcache.SummaryBytes()); err != nil {
		return nil, err
	}
	if _, err := out.Write([]byte("}")); err != nil {
		return nil, err
	}
	return out.Bytes()
}

func capacityDecodeWarmHints(data []byte) (capacityWarmHints, error) {
	var hints capacityWarmHints
	raw, err := warmcache.Decode(data)
	if err != nil {
		return hints, err
	}
	if err := json.Unmarshal(raw, &hints); err != nil {
		return hints, err
	}
	for _, section := range []json.RawMessage{hints.Snapshots, hints.Summaries} {
		if _, err := warmcache.Decode(section); err != nil {
			return hints, err
		}
	}
	return hints, nil
}

func capacityStartWarmCache(t testing.TB, c capacityConfig) (func(), int, int) {
	t.Helper()
	if c.RestartMode != "kill-warm" && c.RestartMode != "kill-cold" {
		return func() {}, 0, 0
	}
	if err := warmcache.Harden(); err != nil {
		t.Fatal(err)
	}
	// exec.Cmd cannot know its child's PID when building Env. This test-child
	// bootstrap supplies the PID that systemd sets before exec in a real service.
	if os.Getenv("COMAIL_CAPACITY_INHERITED") == "1" {
		if err := os.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid())); err != nil {
			t.Fatal(err)
		}
	}
	data, err := warmcache.Restore()
	if err != nil {
		t.Fatal(err)
	}
	snapshots, summaries := 0, 0
	if len(data) != 0 {
		hints, err := capacityDecodeWarmHints(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := officialspaces.ImportSnapshotHints(hints.Snapshots); err != nil {
			t.Fatal(err)
		}
		if err := ImportSummaryHints(hints.Summaries); err != nil {
			t.Fatal(err)
		}
		snapshots = officialspaces.CapacitySnapshotCache()["entries"]
		summaries = inventorySummaries.values.Len()
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var last [sha256.Size]byte
		var saved time.Time
		for {
			jitter := c.WarmCacheInterval / 10
			wait := c.WarmCacheInterval - jitter + time.Duration(rand.Int64N(int64(jitter)+1))
			if !saved.IsZero() {
				wait = min(wait, max(0, time.Until(saved.Add(30*time.Minute))))
			}
			timer := time.NewTimer(wait)
			select {
			case <-stop:
				timer.Stop()
				return
			case <-timer.C:
			}
			data, err := capacityExportWarmHints()
			if err != nil {
				t.Error("capacity warm hint export failed")
				continue
			}
			digest := sha256.Sum256(data)
			if !saved.IsZero() && digest == last && time.Since(saved) < 30*time.Minute {
				continue
			}
			if err := warmcache.Save(data); err != nil {
				saved = time.Time{}
				t.Error("capacity periodic FDSTORE failed")
				continue
			}
			last, saved = digest, time.Now()
		}
	}()
	// SIGKILL bypasses this join. No test shutdown export can replace the copy.
	return func() { close(stop); <-done }, snapshots, summaries
}

type capacityCrashResult struct {
	CopyExisted        bool     `json:"copy_existed_at_kill"`
	CopyPassed         bool     `json:"copy_passed_to_replacement"`
	CopyAgeSeconds     *float64 `json:"copy_age_at_kill_seconds"`
	PreKillP95         *float64 `json:"pre_kill_read_p95_seconds"`
	RecoverySeconds    *float64 `json:"recovery_below_pre_kill_p95_seconds"`
	FailedRequests     int      `json:"failed_requests_from_kill"`
	BrokerPeakRSS      int64    `json:"replacement_broker_peak_rss_bytes"`
	SDKCalls           int      `json:"replacement_sdk_calls"`
	FullExports        int      `json:"pds_get_repo_requests_since_kill_snapshot"`
	IncrementalUpdates int      `json:"pds_list_repo_ops_requests_since_kill_snapshot"`
	ReplacementStarted bool     `json:"replacement_started"`
	pdsBefore          map[string]any
}

func capacityInteractiveRead(s capacitySample) bool {
	return s.Phase != "warmup" && s.Phase != "cold" && s.Phase != "submission" && s.Route != "/v3/capabilities" && s.Route != "/v3/messages/store" && s.Route != "/v3/state/append"
}

func capacityPreKillP95(samples []capacitySample, at float64) *float64 {
	var values []float64
	for _, s := range samples {
		if capacityInteractiveRead(s) && s.End < at && s.Status == 200 {
			values = append(values, s.Seconds)
		}
	}
	if len(values) == 0 {
		return nil
	}
	p95 := capacityPercentile(values, .95)
	return &p95
}

func capacityPDSStats(t testing.TB, client *http.Client, origin string) map[string]any {
	t.Helper()
	response, err := client.Get(origin + "/fixture/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var stats map[string]any
	if err := json.NewDecoder(response.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
	return stats
}

func capacityPDSRoute(stats map[string]any, route string) int {
	routes, _ := stats["routes"].(map[string]any)
	count, _ := routes["/xrpc/com.atproto.space."+route].(float64)
	return int(count)
}

func (crash *capacityCrashResult) finish(run capacityRun, measured []capacitySample) {
	crash.FailedRequests = run.RestartFailures
	crash.PreKillP95 = capacityPreKillP95(measured, *run.RestartAt)
	if crash.PreKillP95 != nil {
		var reads []capacitySample
		for _, s := range measured {
			if capacityInteractiveRead(s) {
				reads = append(reads, s)
			}
		}
		crash.RecoverySeconds = capacityRecoveryBelow(reads, *run.RestartAt, run.WallSeconds, *crash.PreKillP95)
	}
	if len(run.Brokers) > 1 {
		crash.ReplacementStarted = true
		replacement := run.Brokers[1]
		// Report what the replacement restored, not what was offered to it.
		crash.CopyPassed = replacement.RestoredSnapshots+replacement.RestoredSummaries > 0
		crash.BrokerPeakRSS = replacement.SelfPeakRSS
		for _, m := range replacement.Routes {
			crash.SDKCalls += m.Calls
		}
	}
	crash.FullExports = capacityPDSRoute(run.PDS, "getRepo") - capacityPDSRoute(crash.pdsBefore, "getRepo")
	crash.IncrementalUpdates = capacityPDSRoute(run.PDS, "listRepoOps") - capacityPDSRoute(crash.pdsBefore, "listRepoOps")
}
