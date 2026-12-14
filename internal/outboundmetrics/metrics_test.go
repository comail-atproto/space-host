package outboundmetrics

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOutboundRoutesStatusesAndPrivacy(t *testing.T) {
	m := newRecorder(2)
	reg := prometheus.NewRegistry()
	reg.MustRegister(m)
	paths := []string{"/xrpc/com.atproto.space.authorizeSpaceSync", "/xrpc/com.atproto.space.getDelegationToken", "/xrpc/com.atproto.space.getLatestCommit", "/xrpc/com.atproto.space.getRepo", "/xrpc/com.atproto.space.listRepoOps", "/xrpc/com.atproto.space.getBlob", "/xrpc/com.atproto.repo.uploadBlob", "/xrpc/com.atproto.space.applyWrites", "/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "/.well-known/did.json", "/private-member"}
	want := []string{"credential_exchange", "credential_exchange", "head_read", "repository_export", "repository_export", "blob_read", "write", "write", "did_resolution", "did_resolution", "other"}
	for i, path := range paths {
		if got := routeClass(path); routes[got] != want[i] {
			t.Fatalf("route %s = %s", path, routes[got])
		}
		for _, status := range []int{200, 429, 401, 503, 302, 0} {
			r, _ := http.NewRequest("GET", "https://pds.example.test"+path+"?did=secret-member", nil)
			tr := m.wrap("https://pds.example.test", transportFunc(func(r *http.Request) (*http.Response, error) {
				if status == 0 {
					return nil, errors.New("secret transport failure")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
			}))
			resp, _ := tr.RoundTrip(r)
			if resp != nil {
				resp.Body.Close()
			}
		}
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var total float64
	for _, family := range families {
		for _, metric := range family.Metric {
			for _, label := range metric.Label {
				if label.GetName() != "route" && label.GetName() != "status" {
					t.Fatalf("private label: %s", label)
				}
				if strings.Contains(label.GetValue(), "example") || strings.Contains(label.GetValue(), "secret") {
					t.Fatal("identity leaked")
				}
			}
			if metric.Counter != nil {
				total += metric.Counter.GetValue()
			}
		}
	}
	if total != float64(len(paths)*6) {
		t.Fatalf("total=%g", total)
	}
	for route, name := range routes {
		wantCount := uint64(0)
		for _, value := range want {
			if value == name {
				wantCount++
			}
		}
		for status := range statuses {
			if got := m.totals[route][status].Load(); got != wantCount {
				t.Fatalf("%s/%s=%d want=%d", name, statuses[status], got, wantCount)
			}
		}
	}
}

func TestOutboundWindowCapAndExpiry(t *testing.T) {
	m := newRecorder(2)
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	a, b := m.origin("https://one.example.test"), m.origin("https://two.example.test")
	a.pds.Store(true)
	b.pds.Store(true)
	a.add(now)
	a.add(now)
	b.add(now)
	if peak, origins, overflow := m.window(); peak != 2 || origins != 2 || overflow != 0 {
		t.Fatalf("window=%g %g %g", peak, origins, overflow)
	}
	for i := range 20 {
		entry := m.origin(fmt.Sprintf("https://overflow-%d.example.test", i))
		entry.pds.Store(true)
		entry.add(now)
	}
	if len(m.origins) != 2 {
		t.Fatalf("unbounded origins: %d", len(m.origins))
	}
	if peak, origins, overflow := m.window(); peak != 20 || origins != 3 || overflow != 20 {
		t.Fatalf("overflow window=%g %g %g", peak, origins, overflow)
	}
	now = now.Add(300 * time.Second)
	if peak, _, _ := m.window(); peak != 20 {
		t.Fatal("boundary second undercounted")
	}
	now = now.Add(time.Second)
	if peak, origins, overflow := m.window(); peak != 0 || origins != 0 || overflow != 0 {
		t.Fatalf("expired window=%g %g %g", peak, origins, overflow)
	}
	a.add(now)
	if peak, origins, _ := m.window(); peak != 1 || origins != 1 {
		t.Fatal("ring did not rotate")
	}
}

func TestOutboundConcurrentCounts(t *testing.T) {
	m := newRecorder(4)
	m.origin("https://shared.example.test").pds.Store(true)
	r, _ := http.NewRequest("GET", "https://shared.example.test/xrpc/com.atproto.space.getLatestCommit", nil)
	tr := m.wrap("https://shared.example.test", transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
	}))
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 1000 {
				if _, err := tr.RoundTrip(r); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if peak, origins, _ := m.window(); peak != 16000 || origins != 1 {
		t.Fatalf("concurrent window=%g %g", peak, origins)
	}
	if got := m.totals[1][0].Load(); got != 16000 {
		t.Fatalf("concurrent total=%d", got)
	}
}

func TestOutboundCountsTransportReplays(t *testing.T) {
	m := newRecorder(2)
	m.origin("https://pds.example.test").pds.Store(true)
	writes := 0
	r, _ := http.NewRequest("GET", "https://pds.example.test/xrpc/com.atproto.space.getLatestCommit", nil)
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{WroteHeaders: func() { writes++ }}))
	tr := m.wrap("https://pds.example.test", transportFunc(func(r *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(r.Context())
		trace.WroteHeaders() // A lost connection after sending headers.
		trace.WroteHeaders() // net/http retries a replayable request.
		return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
	}))
	_, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	if peak, _, _ := m.window(); peak != 2 {
		t.Fatalf("wire attempts=%g want=2", peak)
	}
	if m.totals[1][0].Load() != 1 || m.totals[1][4].Load() != 1 || writes != 2 {
		t.Fatal("lost replay or caller trace")
	}
}

func TestOutboundWindowExcludesSeparateDirectories(t *testing.T) {
	m := newRecorder(2)
	now := time.Now()
	pds := m.origin("https://pds.example.test")
	pds.pds.Store(true)
	pds.add(now)
	for range 10 {
		m.origin("https://plc.example.test").add(now)
	}
	if peak, origins, _ := m.window(); peak != 1 || origins != 1 {
		t.Fatalf("directory counted as PDS: %g %g", peak, origins)
	}
}

func TestOutboundWindowIncludesDiscoveredPDS(t *testing.T) {
	m := newRecorder(2)
	r, _ := http.NewRequest("GET", "https://discovered.example.test/xrpc/com.atproto.repo.getRecord", nil)
	tr := m.wrap("https://discovered.example.test", transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
	}))
	_, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	if peak, origins, _ := m.window(); peak != 1 || origins != 1 {
		t.Fatalf("discovered PDS missing: %g %g", peak, origins)
	}
}
