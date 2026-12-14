package oauthclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/outboundmetrics"
)

// PrivateFixture is an opt-in transport for a fixed synthetic staging network.
type PrivateFixture struct {
	PDSOrigin      string `json:"pdsOrigin"`
	PLCOrigin      string `json:"plcOrigin"`
	MetadataOrigin string `json:"metadataOrigin"`
	SocketPath     string `json:"socketPath"`
	CAFile         string `json:"caFile"`
}

type fixtureTransport struct {
	origin string
	base   *outboundmetrics.Transport
}

func (t *fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !fixtureOriginMatches(r.URL, t.origin) || r.Host != "" && r.Host != r.URL.Host {
		return nil, errors.New("private fixture: refused outbound origin")
	}
	return t.base.RoundTrip(r)
}

func (t *fixtureTransport) CloseIdleConnections() { t.base.CloseIdleConnections() }

func fixtureOriginMatches(u *url.URL, origin string) bool {
	return u != nil && u.User == nil && u.Opaque == "" && u.Fragment == "" && u.Scheme+"://"+u.Host == origin
}

func (f *PrivateFixture) Client(origin string) (*http.Client, error) {
	u, err := url.Parse(origin)
	if err != nil || !fixtureOriginMatches(u, origin) || u.Scheme != "https" || u.Hostname() == "" ||
		u.Port() != "" || net.ParseIP(u.Hostname()) != nil || u.Host != strings.ToLower(u.Host) ||
		f.PDSOrigin == f.PLCOrigin || origin != f.PDSOrigin && origin != f.PLCOrigin {
		return nil, errors.New("private fixture: expected the exact fixture PDS or PLC HTTPS origin")
	}
	if !filepath.IsAbs(f.SocketPath) || !filepath.IsAbs(f.CAFile) ||
		filepath.Clean(f.SocketPath) != f.SocketPath || filepath.Clean(f.CAFile) != f.CAFile {
		return nil, errors.New("private fixture: socket and CA paths must be absolute")
	}
	pem, err := os.ReadFile(f.CAFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("private fixture: invalid CA file")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConns:        4,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", f.SocketPath)
		},
	}
	return &http.Client{
		Transport: &fixtureTransport{origin: origin, base: outboundmetrics.Wrap(origin, transport)},
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("private fixture: redirects are not allowed")
		},
	}, nil
}

func (f *PrivateFixture) ProviderClient(origin string) (*http.Client, string, error) {
	if origin != f.PDSOrigin {
		return nil, "", errors.New("private fixture: provider does not match the configured PDS")
	}
	client, err := f.Client(origin)
	return client, origin, err
}

func validateFixtureClientLocation(callback, clientID, metadataOrigin string) (bool, error) {
	metadata, err := url.Parse(clientID)
	if err != nil || !fixtureOriginMatches(metadata, metadataOrigin) {
		return false, errors.New("private fixture: client ID must use the configured metadata origin")
	}
	// Apply ordinary callback and metadata shape checks after making their
	// separate, fixed origins comparable.
	callbackURL, err := url.Parse(callback)
	if err != nil || callbackURL.Scheme != "https" {
		return false, errors.New("private fixture: callback must use HTTPS")
	}
	if metadata.Port() != "" {
		return false, errors.New("private fixture: metadata origin must not include a port")
	}
	metadata.Host = callbackURL.Host
	return validateClientLocation(callback, metadata.String())
}
