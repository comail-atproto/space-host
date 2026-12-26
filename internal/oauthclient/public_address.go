package oauthclient

import (
	"net"
	"net/netip"
)

// nonPublicPrefixes lists the entries of the IANA IPv4 and IPv6
// special-purpose address registries that are not globally reachable and that
// netip does not classify. 100.64.0.0/10 is carrier-grade NAT, which the
// Comail private network uses. The benchmarking range 198.18.0.0/15 stays allowed:
// the isolated calendar proof serves its disposable PDS at 198.18.42.2
// (docs/calendar-qualification.md), and no Comail network uses the range.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), // deprecated IPv4-compatible addresses
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fec0::/10"), // deprecated site-local, still deployed
}

// publicAddress accepts only a global unicast address outside every private
// and special-use range, including IPv4 addresses embedded in IPv4-mapped,
// IPv4-translated, NAT64 (64:ff9b::/96) and 6to4 (2002::/16) forms.
func publicAddress(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.Is6() {
		bytes := addr.As16()
		switch {
		case netip.MustParsePrefix("64:ff9b::/96").Contains(addr):
			return publicAddress(net.IP(bytes[12:16]))
		case netip.MustParsePrefix("2002::/16").Contains(addr):
			return publicAddress(net.IP(bytes[2:6]))
		case netip.MustParsePrefix("::ffff:0:0:0/96").Contains(addr): // IPv4-translated
			return publicAddress(net.IP(bytes[12:16]))
		}
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
