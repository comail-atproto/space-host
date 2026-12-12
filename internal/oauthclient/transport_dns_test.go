package oauthclient

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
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
	_, err = client.Transport.(*originBackoffTransport).DialContext(ctx, "tcp", "provider.example:443")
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
			_, err = client.Transport.(*originBackoffTransport).DialContext(ctx, "tcp", "provider.example:443")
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
	transport := client.Transport.(*originBackoffTransport)
	if transport.IdleConnTimeout <= 0 || transport.IdleConnTimeout > 30*time.Second || transport.MaxIdleConns != 2 {
		t.Fatalf("idle account connections are unbounded: timeout=%s limit=%d", transport.IdleConnTimeout, transport.MaxIdleConns)
	}
}
