// Package outboundmetrics counts network attempts without exporting identities.
package outboundmetrics

import (
	"crypto/sha256"
	"math"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/failurelog"
	"github.com/prometheus/client_golang/prometheus"
)

var routes = [...]string{"credential_exchange", "head_read", "repository_export", "blob_read", "write", "did_resolution", "other"}
var statuses = [...]string{"2xx", "429", "other_4xx", "5xx", "transport_error", "other"}

const originCap = 1024
const windowSeconds = 300

// One extra second retains the whole boundary second: the window can overcount
// by less than a second, but never drops part of the last five minutes.
type originWindow struct {
	pds  atomic.Bool
	bins [windowSeconds + 1]atomic.Uint64
}

func (w *originWindow) add(now time.Time) {
	second := uint64(uint32(now.Unix()))
	bin := &w.bins[second%uint64(len(w.bins))]
	for {
		old := bin.Load()
		next := second<<32 | 1
		if old>>32 == second {
			if uint32(old) == math.MaxUint32 {
				return
			}
			next = old + 1
		} else if old>>32 > second {
			// A delayed request must not overwrite a newer ring generation.
			return
		}
		if bin.CompareAndSwap(old, next) {
			return
		}
	}
}

func (w *originWindow) count(now time.Time) float64 {
	second := uint64(uint32(now.Unix()))
	var total float64
	for i := range w.bins {
		bin := w.bins[i].Load()
		at, count := bin>>32, uint32(bin)
		if at <= second && second-at <= windowSeconds {
			if count == math.MaxUint32 {
				return math.Inf(1)
			}
			total += float64(count)
		}
	}
	return total
}

type recorder struct {
	totals [len(routes)][len(statuses)]atomic.Uint64
	mu     sync.Mutex
	// Only hashes of canonical origins are retained. The cap applies for the
	// process lifetime; excess destinations share a conservative overflow bucket.
	origins                                       map[[sha256.Size]byte]*originWindow
	overflow                                      originWindow
	cap                                           int
	now                                           func() time.Time
	requests, busiest, distinct, overflowRequests *prometheus.Desc
}

func newRecorder(capacity int) *recorder {
	return &recorder{origins: make(map[[sha256.Size]byte]*originWindow), cap: capacity, now: time.Now,
		requests:         prometheus.NewDesc("comail_space_host_outbound_requests_total", "Outbound HTTP attempts by fixed route and status classes.", []string{"route", "status"}, nil),
		busiest:          prometheus.NewDesc("comail_space_host_pds_busiest_origin_requests_5m", "Most outbound attempts to one PDS origin in five minutes; overflow is a conservative upper bound.", nil, nil),
		distinct:         prometheus.NewDesc("comail_space_host_pds_origins_5m", "PDS origins contacted in five minutes; overflow destinations count as one.", nil, nil),
		overflowRequests: prometheus.NewDesc("comail_space_host_outbound_overflow_requests_5m", "Attempts to destinations beyond the origin tracking cap in five minutes.", nil, nil),
	}
}

var process = newRecorder(originCap)

// Collector returns the process-wide collector. Scrapes do the window sums.
func Collector() prometheus.Collector { return process }

// MarkPDSOrigin identifies a configured PDS, including when it also serves DID
// documents or OAuth. Call only with a validated canonical configuration origin.
func MarkPDSOrigin(origin string) { process.origin(origin).pds.Store(true) }

func (m *recorder) origin(origin string) *originWindow {
	key := sha256.Sum256([]byte(origin))
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry := m.origins[key]; entry != nil {
		return entry
	}
	if len(m.origins) >= m.cap {
		return &m.overflow
	}
	entry := new(originWindow)
	m.origins[key] = entry
	return entry
}

// Wrap instruments one canonical pinned destination. Binding happens at client
// construction; each request only updates atomics and calls the base transport.
func Wrap(origin string, base http.RoundTripper) *Transport { return process.wrap(origin, base) }
func (m *recorder) wrap(origin string, base http.RoundTripper) *Transport {
	return &Transport{Base: base, origin: m.origin(origin), recorder: m}
}

// Transport observes requests passed to Base without changing its policy.
type Transport struct {
	Base     http.RoundTripper
	origin   *originWindow
	recorder *recorder
}

func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	// Verified discovery can reach a PDS before it owns an OAuth manager or
	// credential exchanger, for example when reading a public delivery record.
	if strings.HasPrefix(r.URL.Path, "/xrpc/") {
		t.origin.pds.Store(true)
	}
	t.origin.add(t.recorder.now())
	started := time.Now()
	route := routeClass(r.URL.Path)
	var writes atomic.Uint64
	ctx := httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{WroteHeaders: func() {
		if writes.Add(1) > 1 {
			// net/http can replay a request after losing a reused connection.
			// The preceding send had no usable HTTP response.
			t.origin.add(t.recorder.now())
			t.recorder.totals[route][4].Add(1)
		}
	}})
	response, err := t.Base.RoundTrip(r.WithContext(ctx))
	status := 4
	if err == nil && response != nil {
		switch code := response.StatusCode; {
		case code >= 200 && code < 300:
			status = 0
		case code == 429:
			status = 1
		case code >= 400 && code < 500:
			status = 2
		case code >= 500 && code < 600:
			status = 3
		default:
			status = 5
		}
	}
	t.recorder.totals[route][status].Add(1)
	answered := 0
	if response != nil {
		answered = response.StatusCode
	}
	failurelog.Answered(r.Context(), r.URL.Host, started, answered, err)
	if err == nil {
		response.Body = failurelog.Body(r.Context(), r.URL.Host, response.Body)
	}
	return response, err
}

func (t *Transport) CloseIdleConnections() {
	if closer, ok := t.Base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func routeClass(path string) int {
	switch path {
	case "/xrpc/com.atproto.space.authorizeSpaceSync", "/xrpc/com.atproto.space.getDelegationToken":
		return 0
	case "/xrpc/com.atproto.space.getLatestCommit", "/xrpc/com.atproto.sync.getLatestCommit":
		return 1
	case "/xrpc/com.atproto.space.getRepo", "/xrpc/com.atproto.space.listRepoOps", "/xrpc/com.atproto.sync.getRepo":
		return 2
	case "/xrpc/com.atproto.space.getBlob", "/xrpc/com.atproto.sync.getBlob":
		return 3
	case "/xrpc/com.atproto.space.applyWrites", "/xrpc/com.atproto.repo.applyWrites", "/xrpc/com.atproto.repo.uploadBlob", "/xrpc/com.atproto.repo.createRecord", "/xrpc/com.atproto.repo.putRecord", "/xrpc/com.atproto.repo.deleteRecord":
		return 4
	case "/.well-known/did.json":
		return 5
	}
	if strings.HasPrefix(path, "/did:plc:") {
		return 5
	}
	return 6
}

func (m *recorder) window() (busiest, distinct, overflow float64) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, entry := range m.origins {
		if !entry.pds.Load() {
			continue
		}
		count := entry.count(now)
		if count > 0 {
			distinct++
			busiest = max(busiest, count)
		}
	}
	overflow = m.overflow.count(now)
	if overflow > 0 && m.overflow.pds.Load() {
		distinct++
		busiest = max(busiest, overflow)
	}
	return
}

func (m *recorder) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{m.requests, m.busiest, m.distinct, m.overflowRequests} {
		ch <- desc
	}
}

func (m *recorder) Collect(ch chan<- prometheus.Metric) {
	for route, name := range routes {
		for status, class := range statuses {
			ch <- prometheus.MustNewConstMetric(m.requests, prometheus.CounterValue, float64(m.totals[route][status].Load()), name, class)
		}
	}
	busiest, distinct, overflow := m.window()
	ch <- prometheus.MustNewConstMetric(m.busiest, prometheus.GaugeValue, busiest)
	ch <- prometheus.MustNewConstMetric(m.distinct, prometheus.GaugeValue, distinct)
	ch <- prometheus.MustNewConstMetric(m.overflowRequests, prometheus.GaugeValue, overflow)
}
