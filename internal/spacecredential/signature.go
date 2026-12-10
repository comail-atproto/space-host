package spacecredential

import (
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type cachedSignature struct {
	token, audience string
	key             *atcrypto.PrivateKeyP256
	headers         map[string]string
	expiresAt       time.Time
	uses            int
}

// The credential profile permits replay to the same audience until expiry.
// Only blob authorization is cached. Response MAC key shares stay per-request.
func (c *Credential) signBlobRequest(request *http.Request, key atcrypto.PrivateKey, authorization, audience string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.revoked || c.token == "" || c.key == nil || c.key != key || authorization != "Atproto-Space-Credential "+c.token {
		return ErrCredentialClosed
	}
	now := c.now()
	if !now.Add(-credentialClockSkew).Before(c.expiresAt) {
		c.signature = cachedSignature{}
		return ErrCredentialExpired
	}
	cached := &c.signature
	if cached.headers != nil && cached.token == authorization && cached.audience == audience && cached.key == key && now.Before(cached.expiresAt) && cached.uses < 256 {
		applySignatureHeaders(request, cached.headers)
		cached.uses++
		return nil
	}
	c.signature = cachedSignature{}
	headers, err := spaceRequestHeaders(request, key, authorization, audience)
	if err != nil {
		return err
	}
	expires := now.Add(30 * time.Second)
	if c.expiresAt.Before(expires) {
		expires = c.expiresAt
	}
	c.signature = cachedSignature{token: authorization, audience: audience, key: key.(*atcrypto.PrivateKeyP256), headers: headers, expiresAt: expires, uses: 1}
	applySignatureHeaders(request, headers)
	return nil
}

// A successful paired read can supply blob authorization without another SDK call.
// Its Accept-Signature and response secret are never stored here.
func (c *Credential) seedBlobSignature(token, audience string, key *atcrypto.PrivateKeyP256, headers map[string]string, preparedAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	expires := preparedAt.Add(30 * time.Second)
	if c.expiresAt.Before(expires) {
		expires = c.expiresAt
	}
	if c.now == nil || preparedAt.IsZero() || c.closed || c.revoked || c.token != token || c.key != key || !c.now().Before(expires) {
		return
	}
	c.signature = cachedSignature{token: "Atproto-Space-Credential " + token, audience: audience, key: key, headers: maps.Clone(headers), expiresAt: expires, uses: 1}
}

func (c *Credential) dropSignature() {
	c.mu.Lock()
	c.signature = cachedSignature{}
	c.mu.Unlock()
}

func signSpaceRequest(request *http.Request, key atcrypto.PrivateKey, authorization, audience string) error {
	headers, err := spaceRequestHeaders(request, key, authorization, audience)
	if err != nil {
		return err
	}
	applySignatureHeaders(request, headers)
	return nil
}

func spaceRequestHeaders(request *http.Request, key atcrypto.PrivateKey, authorization, audience string) (map[string]string, error) {
	if request == nil || key == nil || !strings.HasPrefix(authorization, "Atproto-Space-Credential ") || strings.ContainsAny(authorization, "\r\n") {
		return nil, errors.New("spacecredential: invalid signature input")
	}
	if _, err := syntax.ParseDID(audience); err != nil {
		return nil, errors.New("spacecredential: invalid audience")
	}
	private, ok := key.(*atcrypto.PrivateKeyP256)
	if !ok {
		return nil, errors.New("spacecredential: signature key must be P-256")
	}
	var headers map[string]string
	err := spacesdk.Call(request.Context(), map[string]any{
		"action": "sign", "key": private.Bytes(),
		"token": strings.TrimPrefix(authorization, "Atproto-Space-Credential "), "audience": audience,
	}, nil, &headers)
	if err != nil {
		return nil, err
	}
	return headers, nil
}

func applySignatureHeaders(request *http.Request, headers map[string]string) {
	if request.Header == nil {
		request.Header = make(http.Header)
	}
	request.Header.Del("DPoP")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
}
