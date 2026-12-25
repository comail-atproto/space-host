package oauthclient

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/outboundmetrics"
)

// IPResolver is the narrow DNS surface used while pinning a provider origin.
// Production callers leave it unset and use the process default resolver.
type IPResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

// NewPinnedHTTPClient returns a no-proxy, no-redirect client bound to the
// exact origin and TLS hostname. Every new connection resolves and validates
// current public addresses before dialing one of those addresses directly.
func NewPinnedHTTPClient(rawOrigin string, allowHTTP bool) (*http.Client, string, error) {
	return NewPinnedHTTPClientWithResolver(rawOrigin, allowHTTP, nil)
}

// NewPinnedHTTPClientWithResolver preserves all origin and address checks while
// allowing hermetic callers to supply the DNS lookup implementation.
func NewPinnedHTTPClientWithResolver(rawOrigin string, allowHTTP bool, resolver IPResolver) (*http.Client, string, error) {
	origin, err := url.Parse(rawOrigin)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, "", errors.New("oauthclient: provider must be a clean origin")
	}
	hadExplicitPort := origin.Port() != ""
	canonicalizeOrigin(origin)
	if origin.Scheme == "http" {
		if !allowHTTP || !hadExplicitPort || net.ParseIP(origin.Hostname()) == nil || !net.ParseIP(origin.Hostname()).IsLoopback() {
			return nil, "", errors.New("oauthclient: HTTP is allowed only for an explicit loopback test origin")
		}
	} else if origin.Scheme != "https" {
		return nil, "", errors.New("oauthclient: provider must use HTTPS")
	}
	origin.Path = ""
	origin.RawPath = ""
	cleanOrigin := strings.TrimSuffix(origin.String(), "/")
	port := originDialPort(origin)
	expectedAddress := net.JoinHostPort(origin.Hostname(), port)
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	resolveTargets := func(ctx context.Context) ([]string, error) {
		if origin.Scheme == "http" {
			return []string{expectedAddress}, nil
		}
		resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addresses, err := resolver.LookupIPAddr(resolveCtx, origin.Hostname())
		if err != nil {
			return nil, fmt.Errorf("oauthclient: resolve pinned provider: %w", err)
		}
		if len(addresses) == 0 {
			return nil, errors.New("oauthclient: pinned provider resolved to no addresses")
		}
		targets := make([]string, 0, len(addresses))
		for _, address := range addresses {
			ip := address.IP
			if !publicAddress(ip) {
				return nil, errors.New("oauthclient: HTTPS provider resolved to a non-public address")
			}
			targets = append(targets, net.JoinHostPort(ip.String(), port))
		}
		return targets, nil
	}
	if _, err := resolveTargets(context.Background()); err != nil {
		return nil, "", err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var nextTarget atomic.Uint64
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if !strings.EqualFold(address, expectedAddress) {
				return nil, fmt.Errorf("oauthclient: refused outbound address %q", address)
			}
			dialTargets, err := resolveTargets(ctx)
			if err != nil {
				return nil, err
			}
			start := int(nextTarget.Add(1)-1) % len(dialTargets)
			var lastErr error
			for _, target := range dialOrder(dialTargets, start) {
				connection, err := dialer.DialContext(ctx, network, target)
				if err == nil {
					return connection, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: origin.Hostname()},
		ForceAttemptHTTP2: true,
		// Each admitted account owns several clients. Release their sockets and
		// transport goroutines when the account is idle.
		IdleConnTimeout: 30 * time.Second,
		MaxIdleConns:    2,
	}
	client := &http.Client{
		Transport: outboundmetrics.Wrap(cleanOrigin, transport),
		Timeout:   20 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("oauthclient: refused authenticated HTTP redirect")
		},
	}
	return client, cleanOrigin, nil
}

// dialOrder rotates the start address and puts IPv4 before IPv6. Addresses are
// tried one at a time, so a silent IPv6 failure would hold a connection for the
// full dial timeout.
func dialOrder(targets []string, start int) []string {
	ordered := slices.Concat(targets[start:], targets[:start])
	slices.SortStableFunc(ordered, func(a, b string) int {
		return cmp.Compare(strings.Count(a, "["), strings.Count(b, "["))
	})
	return ordered
}

func canonicalizeOrigin(origin *url.URL) {
	origin.Scheme = strings.ToLower(origin.Scheme)
	hostname := strings.ToLower(origin.Hostname())
	port := origin.Port()
	if (origin.Scheme == "https" && port == "443") || (origin.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		origin.Host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		origin.Host = "[" + hostname + "]"
	} else {
		origin.Host = hostname
	}
}

func originDialPort(origin *url.URL) string {
	if port := origin.Port(); port != "" {
		return port
	}
	if origin.Scheme == "http" {
		return "80"
	}
	return "443"
}

func validateClientLocation(rawCallback, rawClientID string) (bool, error) {
	callback, err := url.Parse(rawCallback)
	if err != nil || callback.Host == "" || callback.User != nil || callback.Opaque != "" || callback.RawQuery != "" || callback.Fragment != "" || callback.Path == "" || callback.Path == "/" || callback.RawPath != "" {
		return false, errors.New("oauthclient: callback must be an exact loopback or HTTPS URL")
	}
	if callback.Scheme == "http" && callback.Hostname() == "127.0.0.1" && callback.Port() != "" && callback.Path == "/oauth/callback" {
		if rawClientID != "" {
			return false, errors.New("oauthclient: localhost client ID is derived and must be empty")
		}
		return false, nil
	}
	if callback.Scheme != "https" || callback.Port() != "" || net.ParseIP(callback.Hostname()) != nil || !strings.Contains(callback.Hostname(), ".") || strings.EqualFold(callback.Hostname(), "localhost") {
		return false, errors.New("oauthclient: public callback must use a public HTTPS hostname without an explicit port")
	}
	clientID, err := url.Parse(rawClientID)
	if err != nil || clientID.Scheme != "https" || clientID.Host == "" || clientID.User != nil || clientID.Opaque != "" || clientID.Fragment != "" || clientID.Path == "" || clientID.Path == "/" || clientID.RawPath != "" || clientID.ForceQuery {
		return false, errors.New("oauthclient: public client metadata ID must be an exact HTTPS URL")
	}
	if clientID.RawQuery != "" {
		if _, _, err := ParseMetadataTarget(clientID.RawQuery); err != nil {
			return false, err
		}
	}
	if !sameOrigin(callback, clientID.Scheme+"://"+clientID.Host) {
		return false, errors.New("oauthclient: public callback and client metadata must share an origin")
	}
	return true, nil
}

func sameOriginString(raw, expected string) bool {
	u, err := url.Parse(raw)
	return err == nil && sameOrigin(u, expected)
}

func sameOrigin(u *url.URL, expected string) bool {
	want, err := url.Parse(expected)
	if err != nil || u == nil || u.User != nil || u.Opaque != "" || u.Host == "" || u.Fragment != "" {
		return false
	}
	return strings.EqualFold(u.Scheme, want.Scheme) && strings.EqualFold(u.Hostname(), want.Hostname()) && effectivePort(u) == effectivePort(want)
}

func effectivePort(u *url.URL) string {
	if u.Port() != "" {
		return u.Port()
	}
	if u.Scheme == "https" {
		return "443"
	}
	if u.Scheme == "http" {
		return "80"
	}
	return ""
}
