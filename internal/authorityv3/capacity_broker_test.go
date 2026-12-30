//go:build capacity

package authorityv3

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type capacityReader struct {
	exchange *spacecredential.Exchanger
	// Production keeps a member's read credential until shortly before it
	// expires (onboardingbroker.OfficialCredentialSource). Do the same here,
	// or every request pays a DID lookup and a credential exchange.
	readers spacecredential.ReaderCache
	did     string
	lease   chan struct{}
	origin  string
}

func (r *capacityReader) SnapshotReaderDID() string { return r.did }
func (r *capacityReader) WithDelegation(_ context.Context, f func(string) error) error {
	return f("synthetic")
}
func (r *capacityReader) SubmissionCollectionsGranted(_ context.Context, target officialspaces.Target) (bool, error) {
	return target.Origin == r.origin && target.RepoDID == r.did, nil
}
func (r *capacityReader) IMAPCollectionsGranted(ctx context.Context, target officialspaces.Target) (bool, error) {
	return r.SubmissionCollectionsGranted(ctx, target)
}
func (r *capacityReader) AcquireWriter(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if target.Origin != r.origin || target.RepoDID != r.did {
		return nil, errors.New("wrong synthetic writer target")
	}
	return capacityWriter{origin: r.origin, did: r.did}, nil
}

// The synthetic member replaces OAuth only. Provider writes and signed readback stay real.
type capacityWriter struct{ origin, did string }

func (capacityWriter) Close() {}
func (w capacityWriter) Do(ctx context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host != w.origin || (endpoint != "com.atproto.repo.uploadBlob" && endpoint != "com.atproto.space.applyWrites") {
		return nil, errors.New("wrong synthetic write endpoint")
	}
	request := r.Clone(ctx)
	request.Header.Set("X-Capacity-Member", w.did)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client.Do(request)
}
func (r *capacityReader) AcquireReader(ctx context.Context, _ officialspaces.Target) (officialspaces.ScopedDoer, error) {
	select {
	case r.lease <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-r.lease }()
	return r.readers.Acquire(ctx, r.did, func(ctx context.Context) (spacecredential.Reader, error) { return r.exchange.Acquire(ctx, r) })
}
func capacityDID(index int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	b := []byte("aaaaaaaaaaaaaaaaaaaaaaaa")
	for i := len(b) - 1; index > 0; i-- {
		b[i] = alphabet[index%32]
		index /= 32
	}
	return "did:plc:" + string(b)
}
func capacityHandler(t testing.TB, origin string, index int) *Handler {
	t.Helper()
	did := capacityDID(index)
	keys, err := spacecredential.NewDIDSigningKeyResolver(origin, true)
	if err != nil {
		t.Fatal(err)
	}
	space := "at://" + did + "/space/email.atmos.mailbox/primary"
	exchange, err := spacecredential.New(spacecredential.Config{SpaceURI: space, SpaceHostOrigin: origin, SigningKeys: keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen})
	if err != nil {
		t.Fatal(err)
	}
	reader := &capacityReader{exchange: exchange, did: did, lease: make(chan struct{}, 1), origin: origin}
	client, err := officialspaces.New(officialspaces.Config{Origin: origin, SpaceAuthorityDID: did, RepoDID: did, SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch, AllowHTTP: true, RepoSigningKeys: keys, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, reader, reader)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{ProviderID: client.TransportID(), Origin: origin, SpaceURI: space, RepoDID: did, Epoch: officialspaces.PinnedEpoch, AuthorityCertificateGeneration: AuthorityGeneration}
	engine, err := NewOfficialEngine(client, target)
	if err != nil {
		t.Fatal(err)
	}
	// As in inventory_pds_test.go, admit only the exact synthetic loopback target.
	token := sha256.Sum256([]byte("relay-secret"))
	return &Handler{target: target, engine: engine, logger: slog.Default(), tokenHash: token, submissionInboxHash: token, submissionRelayHash: token}
}

type capacityBrokerSummary struct {
	RestoredSnapshots int                                  `json:"restored_snapshot_entries"`
	RestoredSummaries int                                  `json:"restored_summary_entries"`
	Killed            bool                                 `json:"killed_accounting_incomplete"`
	SnapshotCache     map[string]int                       `json:"snapshot_cache"`
	SummaryCache      map[string]int64                     `json:"summary_cache"`
	Workers           []spacesdk.CapacityWorkerUsage       `json:"workers"`
	Routes            map[string]*spacesdk.CapacityMetrics `json:"sdk_by_route"`
	SelfCPU           float64                              `json:"process_cpu_seconds"`
	ChildCPU          float64                              `json:"children_cpu_seconds"`
	SelfPeakRSS       int64                                `json:"process_rusage_maxrss_bytes"`
	ChildPeakRSS      int64                                `json:"largest_child_rusage_maxrss_bytes"`
}

func capacityCPU(who int) (float64, int64) {
	var r syscall.Rusage
	if err := syscall.Getrusage(who, &r); err != nil {
		panic(err)
	}
	return float64(r.Utime.Sec+r.Stime.Sec) + float64(r.Utime.Usec+r.Stime.Usec)/1e6, capacityRSSBytes(r.Maxrss)
}

func TestCapacityBroker(t *testing.T) {
	if os.Getenv("COMAIL_CAPACITY_CHILD") == "" {
		t.Skip("capacity subprocess")
	}
	var c capacityConfig
	if err := json.Unmarshal([]byte(os.Getenv("COMAIL_CAPACITY_CONFIG")), &c); err != nil {
		t.Fatal(err)
	}
	if c.SummaryBytes > 0 {
		inventorySummaries = newInventorySummaryCache(int(c.SummaryBytes))
	}
	stopWarmCache, restoredSnapshots, restoredSummaries := capacityStartWarmCache(t, c)
	count := c.Accounts
	handlers := make([]*Handler, count)
	for i := range handlers {
		handlers[i] = capacityHandler(t, os.Getenv("COMAIL_CAPACITY_PDS"), i)
	}
	routes := make(map[string]*spacesdk.CapacityMetrics)
	var mu sync.Mutex
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fixture/measure" {
			// Warmup is drained. Reap workers so child CPU has a phase boundary.
			spacesdk.CloseCapacityWorkers()
			self, rss := capacityCPU(syscall.RUSAGE_SELF)
			children, _ := capacityCPU(syscall.RUSAGE_CHILDREN)
			_ = json.NewEncoder(w).Encode(capacityBrokerSummary{SelfCPU: self, ChildCPU: children, SelfPeakRSS: rss, Workers: spacesdk.CapacityWorkers()})
			return
		}
		index, err := strconv.Atoi(r.Header.Get("X-Capacity-Account"))
		if err != nil || index < 0 || index >= count {
			http.Error(w, "unconfigured target", 404)
			return
		}
		if r.URL.Path == "/fixture/target" {
			_ = json.NewEncoder(w).Encode(handlers[index].target)
			return
		}
		mu.Lock()
		key := r.Header.Get("X-Capacity-Phase") + " " + r.URL.Path
		m := routes[key]
		if m == nil {
			m = &spacesdk.CapacityMetrics{}
			routes[key] = m
		}
		mu.Unlock()
		handlers[index].ServeHTTP(w, r.WithContext(spacesdk.WithCapacityMetrics(r.Context(), m)))
	})}
	listener, err := net.Listen("tcp", os.Getenv("COMAIL_CAPACITY_ADDRESS"))
	if err != nil {
		t.Fatal(err)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM)
	defer signal.Stop(signals)
	fmt.Println(`{"ready":true}`)
	go func() { _ = server.Serve(listener) }()
	<-signals
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	stopWarmCache()
	spacesdk.CloseCapacityWorkers()
	self, selfRSS := capacityCPU(syscall.RUSAGE_SELF)
	children, childRSS := capacityCPU(syscall.RUSAGE_CHILDREN)
	summaries := map[string]int64{"bytes": inventorySummaries.bytes.Load(), "entries": int64(inventorySummaries.values.Len()), "max_bytes": inventorySummaries.maxBytes}
	if err := json.NewEncoder(os.Stdout).Encode(capacityBrokerSummary{RestoredSnapshots: restoredSnapshots, RestoredSummaries: restoredSummaries, SummaryCache: summaries, SnapshotCache: officialspaces.CapacitySnapshotCache(), Routes: routes, SelfCPU: self, ChildCPU: children, SelfPeakRSS: selfRSS, ChildPeakRSS: childRSS, Workers: spacesdk.CapacityWorkers()}); err != nil {
		t.Fatal(err)
	}
}
