package spacecredential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	cidlib "github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

const (
	credentialTokenType      = "atproto-space-credential+jwt"
	maxCredentialBytes       = 16 * 1024
	maxCredentialLifetime    = time.Hour
	credentialClockSkew      = 5 * time.Second
	defaultCredentialRenewal = 30 * time.Second
)

var (
	ErrCredentialClosed     = errors.New("spacecredential: credential is closed")
	ErrCredentialExpired    = errors.New("spacecredential: credential is expired")
	errMalformedCredential  = errors.New("spacecredential: malformed credential")
	errCredentialSigningKey = errors.New("spacecredential: resolve credential signing key")
)

type SigningKeyResolver interface {
	ResolveCredentialKey(ctx context.Context, did syntax.DID, kid string, forceRefresh bool) (atcrypto.PublicKey, error)
	ResolveSpaceHost(ctx context.Context, did syntax.DID, forceRefresh bool) (string, error)
}

type confirmationClaim struct {
	KeyID string `json:"kid"`
}

type credentialClaims struct {
	Issuer       string            `json:"iss"`
	Subject      string            `json:"sub"`
	Audience     json.RawMessage   `json:"aud,omitempty"`
	IssuedAt     int64             `json:"iat"`
	ExpiresAt    int64             `json:"exp"`
	JWTID        string            `json:"jti"`
	Confirmation confirmationClaim `json:"cnf"`
}

type Credential struct {
	account            string
	signature          cachedSignature
	atmailOnly         bool
	kemKeys            repoKEMResolver
	personalOnly       bool
	fileOnly           bool
	personalCollection string
	contactsOnly       bool
	authorityOnly      bool
	repoDID            string
	mu                 sync.Mutex
	token              string
	key                atcrypto.PrivateKey
	spaceURI           string
	origin             string
	client             *http.Client
	now                func() time.Time
	expiresAt          time.Time
	renewalWindow      time.Duration
	closed             bool
	revoked            bool
}

func (c *Credential) String() string   { return "spacecredential.Credential(redacted)" }
func (c *Credential) GoString() string { return "spacecredential.Credential{redacted}" }

func (c *Credential) ExpiresAt() time.Time {
	if c == nil {
		return time.Time{}
	}
	return c.expiresAt
}

func (c *Credential) NeedsRenewal(now time.Time) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.revoked || c.expiresAt.IsZero() {
		return true
	}
	return !now.UTC().Add(c.renewalWindow).Before(c.expiresAt)
}

func (c *Credential) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = ""
	c.key = nil
	c.signature = cachedSignature{}
	c.closed = true
}

func (c *Credential) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	if c == nil {
		return nil, ErrCredentialClosed
	}
	return c.do(oauthclient.WithRateLimitAccount(ctx, c.account), request, endpoint, c.requestAudience)
}

// ProbeWrongSpaceCredential tests the provider's credential boundary without
// allowing ordinary reads to select another space. Only certification spaces
// may probe a derived synthetic sibling, on the pinned host and account.
func (c *Credential) ProbeWrongSpaceCredential(ctx context.Context, rawCID string) (*http.Response, error) {
	if c == nil || ctx == nil || len(rawCID) > 256 {
		return nil, repository.ErrTarget
	}
	owner, err := validateSpaceURI(c.spaceURI)
	prefix := "at://" + owner + "/space/" + mailbox.MailboxSpaceType + "/comail-cert-v3-"
	if err != nil || !strings.HasPrefix(c.spaceURI, prefix) || len(c.spaceURI) == len(prefix) {
		return nil, repository.ErrTarget
	}
	probeSpace := c.spaceURI + "-wrong-space"
	if _, err := validateSpaceURI(probeSpace); err != nil {
		return nil, repository.ErrTarget
	}
	parsed, err := cidlib.Decode(rawCID)
	if err != nil || parsed.String() != rawCID {
		return nil, repository.ErrTarget
	}
	cidPrefix := parsed.Prefix()
	if cidPrefix.Version != 1 || cidPrefix.Codec != cidlib.Raw || cidPrefix.MhType != multihash.SHA2_256 || cidPrefix.MhLength != sha256.Size {
		return nil, repository.ErrTarget
	}
	const endpoint = "com.atproto.space.getBlob"
	query := url.Values{"space": {spaceuri.Wire(probeSpace)}, "repo": {owner}, "cid": {rawCID}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+"/xrpc/"+endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return nil, repository.ErrTarget
	}
	request.Header.Set("Accept", mailbox.MessageMIMEType)
	request.Header.Set("Cache-Control", "no-store")
	return c.do(ctx, request, endpoint, func(*http.Request, string) (string, error) { return owner, nil })
}

// usable checks and copies the credential under the lock.
func (c *Credential) usable() (string, atcrypto.PrivateKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		c.signature = cachedSignature{}
		return "", nil, repository.ErrRevoked
	}
	if c.closed || c.token == "" || c.key == nil {
		c.signature = cachedSignature{}
		return "", nil, ErrCredentialClosed
	}
	if !c.now().UTC().Add(-credentialClockSkew).Before(c.expiresAt) {
		c.signature = cachedSignature{}
		return "", nil, ErrCredentialExpired
	}
	return c.token, c.key, nil
}

func (c *Credential) do(ctx context.Context, request *http.Request, endpoint string, audienceFor func(*http.Request, string) (string, error)) (response *http.Response, err error) {
	defer func() {
		if c != nil && (err != nil || response != nil && (response.StatusCode < 200 || response.StatusCode >= 300)) {
			c.dropSignature()
		}
	}()
	if c == nil || request == nil || request.URL == nil || !sameOrigin(request.URL, c.origin) {
		return nil, repository.ErrTarget
	}
	if request.Host != "" && !strings.EqualFold(request.Host, request.URL.Host) {
		return nil, repository.ErrTarget
	}
	if _, err := syntax.ParseNSID(endpoint); err != nil || request.URL.EscapedPath() != "/xrpc/"+endpoint {
		return nil, repository.ErrTarget
	}
	token, key, err := c.usable()
	if err != nil {
		return nil, err
	}
	audience, err := audienceFor(request, endpoint)
	if err != nil {
		return nil, err
	}
	attempt := request.Clone(ctx)
	attempt.Header = request.Header.Clone()
	response, err = c.sendVerified(ctx, attempt, endpoint, audience, token, key)
	if err != nil && ctx.Err() == nil && retryableReadReset(request, err) {
		// The host or a proxy closed a pooled connection. Retry once on a new
		// connection; sendVerified prepares fresh authorization after the failure.
		c.client.CloseIdleConnections()
		if token, key, err = c.usable(); err != nil {
			return nil, err
		}
		attempt = request.Clone(ctx)
		attempt.Header = request.Header.Clone()
		response, err = c.sendVerified(ctx, attempt, endpoint, audience, token, key)
	}
	if err != nil {
		return nil, err
	}
	if response == nil || response.Request == nil || !sameOrigin(response.Request.URL, c.origin) ||
		(response.Request.Host != "" && !strings.EqualFold(response.Request.Host, response.Request.URL.Host)) {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, repository.ErrTarget
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		data, err := io.ReadAll(io.LimitReader(response.Body, maxCredentialResponseBytes+1))
		_ = response.Body.Close()
		if err != nil || len(data) > maxCredentialResponseBytes {
			return nil, repository.ErrUnauthorized
		}
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &failure) == nil && failure.Error == "CredentialRevoked" {
			c.mu.Lock()
			c.token = ""
			c.key = nil
			c.revoked = true
			c.mu.Unlock()
			return nil, repository.ErrRevoked
		}
		response.Body = io.NopCloser(bytes.NewReader(data))
	}
	return response, nil
}

func (c *Credential) requestAudience(request *http.Request, endpoint string) (string, error) {
	if c.atmailOnly {
		return c.atmailAudience(request, endpoint)
	}
	if c.contactsOnly {
		return c.personalContactsAudience(request, endpoint)
	}
	if c.personalOnly {
		return c.personalCalendarAudience(request, endpoint)
	}
	if c.fileOnly {
		return c.filePersonalAudience(request, endpoint)
	}
	if c.authorityOnly {
		return c.calendarAuthorityAudience(request, endpoint)
	}
	if c.repoDID != "" {
		return c.calendarAudience(request, endpoint)
	}
	// This personal mailbox profile pins authority and writer to one account
	// and one host. A service or another account on that host is not its audience.
	owner, err := validateSpaceURI(c.spaceURI)
	query, queryErr := url.ParseQuery(request.URL.RawQuery)
	if err != nil || queryErr != nil || request.Method != http.MethodGet || len(query["space"]) != 1 || query.Get("space") != spaceuri.Wire(c.spaceURI) {
		return "", repository.ErrTarget
	}
	if endpoint == "com.atproto.space.listWriters" {
		if len(query["repo"]) != 0 {
			return "", repository.ErrTarget
		}
		return owner, nil
	}
	switch endpoint {
	case "com.atproto.space.listRecords", "com.atproto.space.getRecord", "com.atproto.space.getBlob", "com.atproto.space.listBlobs", "com.atproto.space.getRepo", "com.atproto.space.getLatestCommit", "com.atproto.space.listRepoOps":
		if len(query["repo"]) == 1 && query.Get("repo") == owner {
			return owner, nil
		}
	}
	return "", repository.ErrTarget
}

func validateCredential(ctx context.Context, token, issuerDID, spaceURI, keyID string, resolver SigningKeyResolver, now time.Time) (credentialClaims, error) {
	if token == "" || len(token) > maxCredentialBytes || strings.ContainsAny(token, " \t\r\n") || resolver == nil {
		return credentialClaims{}, errMalformedCredential
	}
	did, err := syntax.ParseDID(issuerDID)
	if err != nil {
		return credentialClaims{}, repository.ErrTarget
	}
	key, err := resolver.ResolveCredentialKey(ctx, did, "#atproto", false)
	if err != nil || key == nil {
		return credentialClaims{}, errCredentialSigningKey
	}
	verify := func(key atcrypto.PublicKey) (credentialClaims, error) {
		var claims credentialClaims
		err := spacesdk.VerifyCredential(ctx, map[string]any{
			"action": "credential", "token": token, "issuer": issuerDID, "space": spaceuri.Wire(spaceURI), "keyID": keyID,
			"signingKey": key.DIDKey(), "freshKey": key.DIDKey(), "now": now.UnixMilli(),
		}, &claims)
		return claims, err
	}
	claims, err := verify(key)
	if err == nil {
		return claims, nil
	}
	fresh, refreshErr := resolver.ResolveCredentialKey(ctx, did, "#atproto", true)
	if refreshErr != nil || fresh == nil || fresh.Equal(key) {
		return credentialClaims{}, err
	}
	return verify(fresh)
}

func sameOrigin(target *url.URL, origin string) bool {
	want, err := url.Parse(origin)
	if err != nil || target == nil || target.User != nil || target.Opaque != "" || target.Host == "" || target.Fragment != "" {
		return false
	}
	return strings.EqualFold(target.Scheme, want.Scheme) && strings.EqualFold(target.Hostname(), want.Hostname()) && effectivePort(target) == effectivePort(want)
}

func effectivePort(target *url.URL) string {
	if target.Port() != "" {
		return target.Port()
	}
	if target.Scheme == "https" {
		return "443"
	}
	if target.Scheme == "http" {
		return "80"
	}
	return ""
}

// retryableReadReset reports a read whose pooled connection the host already
// closed: the request failed before any response arrived. Writes, timeouts and
// failures after the response started are never retried.
func retryableReadReset(request *http.Request, err error) bool {
	var failed *url.Error
	return request.Method == http.MethodGet && (request.Body == nil || request.Body == http.NoBody) &&
		errors.As(err, &failed) && !failed.Timeout() &&
		(errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF))
}
