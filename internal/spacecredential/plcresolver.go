package spacecredential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const maxDIDDocumentBytes = 128 * 1024

// Unforced lookups reuse a document this long, so a PDS move or key rotation
// shows up within two minutes. Callers force a refresh after a proof fails.
const identityReuse = 2 * time.Minute

type cachedIdentity struct {
	identity identity.Identity
	at       time.Time
}

// DIDSigningKeyResolver resolves did:plc through one pinned PLC directory and
// simple-hostname did:web identities through their deterministic HTTPS
// well-known URL. Both transports reject proxies, redirects, and private
// addresses. Resolution never depends on a handle or request-selected PDS.
type DIDSigningKeyResolver struct {
	client           *http.Client
	origin           string
	webClientFactory func(string) (*http.Client, string, error)
	mu               sync.Mutex
	cache            map[syntax.DID]cachedIdentity
	now              func() time.Time
}

// PLCSigningKeyResolver remains an alias for source compatibility. It now
// safely resolves both AT Protocol DID methods supported by this host.
type PLCSigningKeyResolver = DIDSigningKeyResolver

func NewDIDSigningKeyResolver(plcOrigin string, allowHTTP bool) (*DIDSigningKeyResolver, error) {
	return newDIDSigningKeyResolver(plcOrigin, allowHTTP, nil)
}

// NewDIDSigningKeyResolverWithClock keeps the same pinned transport and cache
// validity rules while allowing callers to supply an expiry clock.
func NewDIDSigningKeyResolverWithClock(plcOrigin string, allowHTTP bool, now func() time.Time) (*DIDSigningKeyResolver, error) {
	r, err := NewDIDSigningKeyResolver(plcOrigin, allowHTTP)
	if err == nil && now != nil {
		r.now = now
	}
	return r, err
}

func NewPrivateFixtureSigningKeyResolver(fixture *oauthclient.PrivateFixture) (*DIDSigningKeyResolver, error) {
	client, err := fixture.Client(fixture.PLCOrigin)
	if err != nil {
		return nil, err
	}
	return &DIDSigningKeyResolver{
		client: client, origin: fixture.PLCOrigin, cache: make(map[syntax.DID]cachedIdentity), now: time.Now,
	}, nil
}

func NewPLCSigningKeyResolver(plcOrigin string, allowHTTP bool) (*DIDSigningKeyResolver, error) {
	return NewDIDSigningKeyResolver(plcOrigin, allowHTTP)
}

// NewDIDSigningKeyResolverWithResolver preserves the pinned PLC transport
// checks while allowing a hermetic constructor test to supply DNS results.
// did:web hosts also resolve through their own pinned client using resolver
// with HTTPS required (allowHTTP false).
func NewDIDSigningKeyResolverWithResolver(plcOrigin string, allowHTTP bool, resolver oauthclient.IPResolver) (*DIDSigningKeyResolver, error) {
	return newDIDSigningKeyResolver(plcOrigin, allowHTTP, resolver)
}

func newDIDSigningKeyResolver(plcOrigin string, allowHTTP bool, resolver oauthclient.IPResolver) (*DIDSigningKeyResolver, error) {
	client, origin, err := oauthclient.NewPinnedHTTPClientWithResolver(plcOrigin, allowHTTP, resolver)
	if err != nil {
		return nil, err
	}
	return &DIDSigningKeyResolver{
		client: client, origin: origin, webClientFactory: func(origin string) (*http.Client, string, error) {
			return oauthclient.NewPinnedHTTPClientWithResolver(origin, false, resolver)
		}, cache: make(map[syntax.DID]cachedIdentity), now: time.Now,
	}, nil
}

func (r *DIDSigningKeyResolver) ResolveCredentialKey(ctx context.Context, did syntax.DID, kid string, forceRefresh bool) (atcrypto.PublicKey, error) {
	if kid != "#atproto" {
		return nil, errors.New("spacecredential: unsupported credential signing key ID")
	}
	ident, err := r.resolveIdentity(ctx, did, forceRefresh)
	if err != nil {
		return nil, err
	}
	keyID := strings.TrimPrefix(kid, "#")
	key, err := ident.GetPublicKey(keyID)
	if err != nil {
		return nil, errors.New("spacecredential: credential signing key is not declared")
	}
	return key, nil
}

// ResolveRepoSource returns the PDS endpoint and #atproto key from one identity
// snapshot. Authority-sensitive callers must not resolve these separately: a
// concurrent forced refresh could otherwise pair a key with the wrong host.
// The key is the repo's general #atproto key. Response MACs resolve
// #atproto_kem separately from the same pinned repository authority.
func (r *DIDSigningKeyResolver) ResolveRepoSource(ctx context.Context, did syntax.DID, forceRefresh bool) (string, atcrypto.PublicKey, error) {
	ident, err := r.resolveIdentity(ctx, did, forceRefresh)
	if err != nil {
		return "", nil, err
	}
	endpoint := ident.PDSEndpoint()
	if endpoint == "" {
		return "", nil, errors.New("spacecredential: repo DID declares no PDS endpoint")
	}
	key, err := ident.GetPublicKey("atproto")
	if err != nil {
		return "", nil, errors.New("spacecredential: repo signing key is not declared")
	}
	return endpoint, key, nil
}

func (r *DIDSigningKeyResolver) ResolveSpaceHost(ctx context.Context, did syntax.DID, forceRefresh bool) (string, error) {
	ident, err := r.resolveIdentity(ctx, did, forceRefresh)
	if err != nil {
		return "", err
	}
	endpoint := ident.PDSEndpoint()
	if endpoint == "" {
		return "", errors.New("spacecredential: space authority declares no host endpoint")
	}
	return endpoint, nil
}

func (r *DIDSigningKeyResolver) resolveIdentity(ctx context.Context, did syntax.DID, forceRefresh bool) (identity.Identity, error) {
	parsed, err := syntax.ParseDID(did.String())
	if err != nil || parsed != did {
		return identity.Identity{}, errors.New("spacecredential: invalid exact authority DID")
	}
	if !forceRefresh {
		r.mu.Lock()
		cached, ok := r.cache[did]
		r.mu.Unlock()
		if ok && r.now().Sub(cached.at) < identityReuse {
			return cached.identity, nil
		}
	}
	client := r.client
	origin := r.origin
	path := "/" + did.String()
	switch did.Method() {
	case "plc":
	case "web":
		hostname, err := cleanDIDWebHostname(did)
		if err != nil {
			return identity.Identity{}, err
		}
		if r.webClientFactory == nil {
			return identity.Identity{}, errors.New("spacecredential: did:web transport is unavailable")
		}
		client, origin, err = r.webClientFactory("https://" + hostname)
		if err != nil {
			return identity.Identity{}, errors.New("spacecredential: configure pinned did:web transport")
		}
		path = "/.well-known/did.json"
	default:
		return identity.Identity{}, errors.New("spacecredential: unsupported authority DID method")
	}
	target, err := url.Parse(origin)
	if err != nil {
		return identity.Identity{}, errors.New("spacecredential: invalid pinned DID origin")
	}
	target.Path = path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return identity.Identity{}, errors.New("spacecredential: construct DID request")
	}
	request.Header.Set("Accept", "application/did+ld+json, application/json")
	response, err := client.Do(request)
	if err != nil {
		return identity.Identity{}, errors.New("spacecredential: resolve authority DID")
	}
	if response == nil || response.Body == nil {
		return identity.Identity{}, errors.New("spacecredential: DID resolver returned no response")
	}
	defer response.Body.Close()
	if response.Request == nil || !sameOrigin(response.Request.URL, origin) || response.StatusCode != http.StatusOK {
		return identity.Identity{}, errors.New("spacecredential: DID resolution failed")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxDIDDocumentBytes+1))
	if err != nil || len(data) > maxDIDDocumentBytes {
		return identity.Identity{}, errors.New("spacecredential: DID document exceeded limit")
	}
	var document identity.DIDDocument
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil {
		return identity.Identity{}, errors.New("spacecredential: invalid DID document")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || document.DID != did {
		return identity.Identity{}, errors.New("spacecredential: DID document identity mismatch")
	}
	ident := identity.ParseIdentity(&document)
	if ident.DID != did {
		return identity.Identity{}, errors.New("spacecredential: parsed DID identity mismatch")
	}
	r.mu.Lock()
	r.cache[did] = cachedIdentity{identity: ident, at: r.now()}
	r.mu.Unlock()
	return ident, nil
}

func cleanDIDWebHostname(did syntax.DID) (string, error) {
	if did.Method() != "web" {
		return "", errors.New("spacecredential: expected did:web")
	}
	hostname := did.Identifier()
	handle, err := syntax.ParseHandle(hostname)
	if err != nil || handle.Normalize().String() != hostname || !handle.AllowedTLD() ||
		net.ParseIP(hostname) != nil || !strings.Contains(hostname, ".") || strings.HasSuffix(hostname, ".") ||
		hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") {
		return "", errors.New("spacecredential: did:web identifier must be an exact public lowercase hostname")
	}
	return hostname, nil
}

var _ SigningKeyResolver = (*DIDSigningKeyResolver)(nil)
