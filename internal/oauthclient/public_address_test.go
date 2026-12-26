package oauthclient

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestPinnedTransportRefusesNonPublicAddresses(t *testing.T) {
	for _, raw := range []string{
		"100.64.0.1", "100.127.255.254", // CGNAT, used by private networks
		"0.0.0.1", "192.0.0.8", "240.0.0.1", "255.255.255.255",
		"10.0.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.168.1.1",
		"fc00::1", "fd12:3456::1", "fe80::1", "::1", "::",
		"::ffff:100.64.0.1", "::ffff:10.0.0.1",
		"64:ff9b::6440:1", "64:ff9b::a00:1", "64:ff9b:1::1", // NAT64 to CGNAT and private
		"2002:6440:1::1", "2002:a00:1::1", // 6to4 around CGNAT and private
		"192.0.2.1", "198.51.100.1", "203.0.113.10", "192.88.99.1", // documentation and 6to4 relay
		"100::1", "100:0:0:1::1", "2001:2::1", "2001:db8::1", "3fff::1", "5f00::1", // IPv6 special-purpose
		"2001::1", "2001:10::1", // inside 2001::/23
		"::100.64.0.1", "::10.0.0.1", "::8.8.8.8", // deprecated IPv4-compatible form
		"64:ff9b::c000:201", "2002:cb00:710a::1", // NAT64 and 6to4 around documentation space
		"febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // last link-local address
		"fec0::", "fec0::1", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // deprecated site-local fec0::/10
		"ff00::",                            // multicast
		"::ffff:0:6440:1", "::ffff:0:a00:1", // IPv4-translated ::ffff:0:0:0/96 around CGNAT and private
	} {
		if publicAddress(net.ParseIP(raw)) {
			t.Errorf("%s was accepted", raw)
		}
	}
	for _, raw := range []string{"93.184.216.34", "198.18.42.2", "100.63.255.255", "100.128.0.1", "2606:4700::1111", "64:ff9b::5db8:d822", "2002:5db8:d822::1", "::ffff:0:5db8:d822"} {
		if !publicAddress(net.ParseIP(raw)) {
			t.Errorf("%s was refused", raw)
		}
	}
}

type fixedResolver struct{ ip string }

func (r fixedResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP(r.ip)}}, nil
}

func TestPinnedClientRefusesACGNATProvider(t *testing.T) {
	if _, _, err := NewPinnedHTTPClientWithResolver("https://pds.example", false, fixedResolver{"100.100.1.1"}); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("CGNAT provider err = %v", err)
	}
}
