package oauthclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/outboundmetrics"
	"github.com/prometheus/client_golang/prometheus"
)

type changingDNS struct {
	addresses []net.IPAddr
	err       error
}

func (r *changingDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return r.addresses, r.err
}

func TestPinnedClientUsesCurrentDNSForNewConnections(t *testing.T) {
	resolver := &changingDNS{addresses: []net.IPAddr{{IP: net.ParseIP("93.184.215.1")}}}
	client, _, err := NewPinnedHTTPClientWithResolver("https://provider.example", false, resolver)
	if err != nil {
		t.Fatal(err)
	}
	resolver.addresses = []net.IPAddr{{IP: net.ParseIP("93.184.215.2")}}
	// A cancelled dial reports its selected address without opening a socket.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = client.Transport.(*outboundmetrics.Transport).Base.(*http.Transport).DialContext(ctx, "tcp", "provider.example:443")
	var dialError *net.OpError
	if !errors.As(err, &dialError) || dialError.Addr == nil || dialError.Addr.String() != "93.184.215.2:443" {
		t.Fatalf("new connection used stale DNS: %v", err)
	}
}

func TestPinnedClientRejectsUnsafeDNSChanges(t *testing.T) {
	for _, tt := range []struct {
		name      string
		addresses []net.IPAddr
		err       error
		want      string
	}{
		{name: "private", addresses: []net.IPAddr{{IP: net.ParseIP("10.0.0.1")}}, want: "non-public"},
		{name: "mixed", addresses: []net.IPAddr{{IP: net.ParseIP("93.184.215.2")}, {IP: net.ParseIP("127.0.0.1")}}, want: "non-public"},
		{name: "empty", want: "no addresses"},
		{name: "lookup failure", err: errors.New("synthetic DNS failure"), want: "synthetic DNS failure"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resolver := &changingDNS{addresses: []net.IPAddr{{IP: net.ParseIP("93.184.215.1")}}}
			client, _, err := NewPinnedHTTPClientWithResolver("https://provider.example", false, resolver)
			if err != nil {
				t.Fatal(err)
			}
			resolver.addresses, resolver.err = tt.addresses, tt.err
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = client.Transport.(*outboundmetrics.Transport).Base.(*http.Transport).DialContext(ctx, "tcp", "provider.example:443")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("unsafe DNS change was not rejected: %v", err)
			}
		})
	}
}

func TestPinnedClientReleasesIdleAccountConnections(t *testing.T) {
	client, _, err := NewPinnedHTTPClientWithResolver("https://provider.example", false, fixedResolver{"93.184.215.1"})
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*outboundmetrics.Transport).Base.(*http.Transport)
	if transport.IdleConnTimeout <= 0 || transport.IdleConnTimeout > 30*time.Second || transport.MaxIdleConns != 2 {
		t.Fatalf("idle account connections are unbounded: timeout=%s limit=%d", transport.IdleConnTimeout, transport.MaxIdleConns)
	}
}

func TestPinnedClientReturnsUpstreamRateLimitWithoutPausing(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client, _, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, want := range []int{http.StatusTooManyRequests, http.StatusNoContent} {
		response, err := client.Get(server.URL + "/xrpc/com.atproto.space.authorizeSpaceSync")
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != want {
			t.Errorf("status=%d; want %d", response.StatusCode, want)
		}
		if want == http.StatusTooManyRequests && response.Header.Get("Retry-After") != "3600" {
			t.Error("upstream Retry-After changed")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("transport suppressed upstream request: calls=%d", calls.Load())
	}
}

func TestPinnedClientCountsActualOutboundAttempts(t *testing.T) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(outboundmetrics.Collector())
	count := func() float64 {
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, family := range families {
			if family.GetName() != "comail_space_host_outbound_requests_total" {
				continue
			}
			for _, metric := range family.Metric {
				if metric.Label[0].GetValue() == "head_read" && metric.Label[1].GetValue() == "429" {
					return metric.Counter.GetValue()
				}
			}
		}
		return 0
	}
	before := count()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }))
	defer server.Close()
	client, _, err := NewPinnedHTTPClient(server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	response, err := client.Get(server.URL + "/xrpc/com.atproto.space.getLatestCommit")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if got := count() - before; got != 1 {
		t.Fatalf("outbound attempts=%g want=1", got)
	}
}

func TestPinnedTransportTriesIPv4First(t *testing.T) {
	targets := []string{"[2606:4700::1]:443", "1.1.1.1:443", "[2606:4700::2]:443", "8.8.8.8:443"}
	for start, want := range [][]string{
		{"1.1.1.1:443", "8.8.8.8:443", "[2606:4700::1]:443", "[2606:4700::2]:443"},
		{"1.1.1.1:443", "8.8.8.8:443", "[2606:4700::2]:443", "[2606:4700::1]:443"},
		{"8.8.8.8:443", "1.1.1.1:443", "[2606:4700::2]:443", "[2606:4700::1]:443"},
		{"8.8.8.8:443", "1.1.1.1:443", "[2606:4700::1]:443", "[2606:4700::2]:443"},
	} {
		if got := dialOrder(targets, start); !slices.Equal(got, want) {
			t.Errorf("start %d: got %v, want %v", start, got, want)
		}
	}
	if only := []string{"[2606:4700::1]:443"}; !slices.Equal(dialOrder(only, 0), only) {
		t.Error("an IPv6-only provider must stay reachable")
	}
}
