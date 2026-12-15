package spacecredential

import (
	"bytes"
	"context"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

var ErrReadResponseLimit = errors.New("spacecredential: private read response exceeds byte limit")

type repoKEMResolver interface {
	ResolveRepoKEM(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error)
}

func (r *DIDSigningKeyResolver) ResolveRepoKEM(ctx context.Context, did syntax.DID, refresh bool) (string, atcrypto.PublicKey, error) {
	ident, err := r.resolveIdentity(ctx, did, refresh)
	if err != nil {
		return "", nil, err
	}
	key, err := ident.GetPublicKey("atproto_kem")
	if err != nil {
		return "", nil, errors.New("spacecredential: repository KEM key is unavailable")
	}
	if _, ok := key.(*atcrypto.PublicKeyP256); !ok {
		return "", nil, errors.New("spacecredential: repository KEM key must be P-256")
	}
	return ident.PDSEndpoint(), key, nil
}

func (c *Credential) sendVerified(ctx context.Context, request *http.Request, endpoint, audience, token string, signingKey atcrypto.PrivateKey) (*http.Response, error) {
	action := ""
	switch endpoint {
	case "com.atproto.space.getLatestCommit":
		action = "commit"
	case "com.atproto.space.getRecord":
		action = "record"
	case "com.atproto.space.getRepo":
		action = "repo"
	case "com.atproto.space.listRepoOps":
		action = "repoOps"
	}
	if action == "" {
		if err := c.signSpaceRequest(request, signingKey, "Atproto-Space-Credential "+token, audience); err != nil {
			return nil, err
		}
		response, err := c.client.Do(request)
		if err != nil {
			c.dropSignature()
		}
		if err == nil && response != nil && response.Body != nil {
			response.Body = &signatureBody{ReadCloser: response.Body, credential: c}
		}
		return response, err
	}
	if c.kemKeys == nil {
		return nil, errors.New("spacecredential: repository KEM resolver is required")
	}
	if strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("spacecredential: invalid signature input")
	}
	if _, err := syntax.ParseDID(audience); err != nil {
		return nil, errors.New("spacecredential: invalid audience")
	}
	private, ok := signingKey.(*atcrypto.PrivateKeyP256)
	if !ok {
		return nil, errors.New("spacecredential: signature key must be P-256")
	}
	httpClient := *c.client
	if action == "repo" {
		// Verification reads the archive as it arrives. Use CallPaired's
		// deadline for both the download and verification.
		httpClient.Timeout = 0
	}
	for attempt := 0; attempt < 2; attempt++ {
		origin, key, err := c.kemKeys.ResolveRepoKEM(ctx, syntax.DID(audience), attempt != 0)
		if err != nil || key == nil || !validResolvedOrigin(origin) {
			return nil, repository.ErrTarget
		}
		if !exactResolvedOrigin(origin, c.origin) {
			// Report a move only for a document the store preflight would
			// also accept, so consecutive stores cannot disagree.
			if source, ok := c.kemKeys.(interface {
				ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error)
			}); ok {
				confirmed, _, err := source.ResolveRepoSource(ctx, syntax.DID(audience), false)
				if err != nil || !exactResolvedOrigin(confirmed, origin) {
					return nil, repository.ErrTarget
				}
			}
			return nil, repository.TargetMismatch("repo_pds_origin")
		}
		params := map[string]any{
			"action": "prepareRead", "key": private.Bytes(), "token": token,
			"audience": audience, "kem": key.DIDKey(), "readAction": action,
			"repo": audience, "space": spaceuri.Wire(c.spaceURI),
		}
		if action == "record" {
			query := request.URL.Query()
			params["uri"] = spaceuri.Wire(c.spaceURI) + "/" + audience + "/" + query.Get("collection") + "/" + query.Get("rkey")
		}
		var response *http.Response
		var signatureHeaders map[string]string
		var signaturePreparedAt time.Time
		var verifiedBody io.ReadCloser
		var repositoryOutput spacesdk.Repository
		var commitOutput spacesdk.Commit
		var recordOutput spacesdk.VerifiedRecord
		var opsOutput spacesdk.RepoOpsPage
		var repoLimit *io.LimitedReader
		var wireBytes int
		output := any(&recordOutput)
		switch action {
		case "commit":
			output = &commitOutput
		case "repo":
			output = &repositoryOutput
		case "repoOps":
			output = &opsOutput
		}
		verified, retainedBody, err := spacesdk.ReadPaired(ctx, params, func(callCtx context.Context, prepared spacesdk.PreparedRead) (spacesdk.PairedResponse, error) {
			signatureHeaders = prepared.Headers
			if c.now != nil {
				signaturePreparedAt = c.now()
			}
			outgoing := request.Clone(callCtx)
			outgoing.Header = request.Header.Clone()
			if outgoing.Header == nil {
				outgoing.Header = make(http.Header)
			}
			outgoing.Header.Del("DPoP")
			for name, value := range prepared.Headers {
				outgoing.Header.Set(name, value)
			}
			outgoing.Header.Set("Accept-Signature", prepared.AcceptSignature)
			var requestErr error
			response, requestErr = httpClient.Do(outgoing)
			if requestErr != nil {
				if response != nil && response.Body != nil {
					_ = response.Body.Close()
				}
				return spacesdk.PairedResponse{}, requestErr
			}
			if response == nil || response.Body == nil || response.Request == nil || !sameOrigin(response.Request.URL, c.origin) {
				if response != nil && response.Body != nil {
					_ = response.Body.Close()
				}
				return spacesdk.PairedResponse{}, repository.ErrTarget
			}
			if response.StatusCode != http.StatusOK {
				return spacesdk.PairedResponse{Body: response.Body}, nil
			}
			var headers [][2]string
			for _, name := range []string{"Signature-Input", "Signature", "Atproto-Space-Commit", "Atproto-Space-Record"} {
				for _, value := range response.Header.Values(name) {
					headers = append(headers, [2]string{name, value})
				}
			}
			if action == "repo" {
				repoLimit = &io.LimitedReader{R: response.Body, N: 512<<20 + 1}
				return spacesdk.PairedResponse{Headers: headers, Body: readCloser{Reader: repoLimit, Closer: response.Body}, Verify: true}, nil
			}
			wire, readErr := io.ReadAll(io.LimitReader(response.Body, 2<<20+1))
			if readErr != nil {
				_ = response.Body.Close()
				return spacesdk.PairedResponse{}, readErr
			}
			if len(wire) > 2<<20 {
				_ = response.Body.Close()
				if action == "repoOps" || action == "record" {
					return spacesdk.PairedResponse{}, ErrReadResponseLimit
				}
				return spacesdk.PairedResponse{}, spacesdk.ErrVerification
			}
			_ = response.Body.Close()
			wireBytes = len(wire)
			verifiedBody = io.NopCloser(bytes.NewReader(wire))
			return spacesdk.PairedResponse{Headers: headers, Body: io.NopCloser(bytes.NewReader(wire)), Verify: true}, nil
		}, output)
		if err != nil {
			c.dropSignature()
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			if errors.Is(err, spacesdk.ErrVerification) {
				continue
			}
			return nil, err
		}
		if !verified {
			if response != nil {
				response.Body = retainedBody
			}
			return response, nil
		}
		if response == nil || response.Body == nil {
			return nil, spacesdk.ErrVerification
		}
		// Verification uses the wire form; callers compare Comail's stored form.
		repositoryOutput.Commit.Space = spaceuri.Internal(repositoryOutput.Commit.Space)
		commitOutput.Space = spaceuri.Internal(commitOutput.Space)
		opsOutput.Commit.Space = spaceuri.Internal(opsOutput.Commit.Space)
		recordOutput.URI = spaceuri.Internal(recordOutput.URI)
		switch action {
		case "repo":
			if repoLimit == nil || repoLimit.N <= 0 {
				_ = response.Body.Close()
				return nil, spacesdk.ErrVerification
			}
			verifiedBody = spacesdk.NewRepositoryBody(repositoryOutput)
		case "commit":
			verifiedBody = spacesdk.NewCommitBody(verifiedBody, commitOutput)
		case "record":
			verifiedBody = &spacesdk.RecordBody{ReadCloser: verifiedBody, Record: recordOutput, WireBytes: wireBytes}
		case "repoOps":
			verifiedBody = &spacesdk.RepoOpsBody{Page: opsOutput, WireBytes: wireBytes}
		}
		response.Body = verifiedBody
		c.seedSignature(token, audience, private, signatureHeaders, signaturePreparedAt)
		return response, nil
	}
	return nil, spacesdk.ErrVerification
}

type readCloser struct {
	io.Reader
	io.Closer
}

// A failed response body must not leave its authorization proof cached.
type signatureBody struct {
	io.ReadCloser
	credential *Credential
}

func (b *signatureBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.credential.dropSignature()
	}
	return n, err
}

func (b *signatureBody) Close() error {
	err := b.ReadCloser.Close()
	if err != nil {
		b.credential.dropSignature()
	}
	return err
}
