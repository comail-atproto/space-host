// Package pdsproof supplies synthetic bearer sessions for disposable PDS proofs.
package pdsproof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func NewWriterSource(origin, token string) officialspaces.WriterSource {
	return &bearerWriterSource{origin: origin, token: token}
}

func NewDelegationSource(origin, token, spaceURI string) spacecredential.DelegationSource {
	return &bearerDelegationSource{origin: origin, token: token, spaceURI: spaceURI}
}

type bearerWriterSource struct {
	origin string
	token  string
}

func (s *bearerWriterSource) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if s == nil || s.token == "" {
		return nil, errors.New("synthetic bearer is unavailable")
	}
	return NewBearerDoer(s.origin, s.token)
}

type bearerDelegationSource struct {
	origin   string
	token    string
	spaceURI string
}

func (s *bearerDelegationSource) WithDelegation(ctx context.Context, exchange func(string) error) error {
	doer, err := NewBearerDoer(s.origin, s.token)
	if err != nil {
		return err
	}
	defer doer.Close()
	target := s.origin + "/xrpc/com.atproto.space.getDelegationToken?space=" + url.QueryEscape(s.spaceURI)
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	request.Header.Set("Accept", "application/json")
	response, err := doer.Do(ctx, request, "com.atproto.space.getDelegationToken")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("delegation failed with HTTP %d", response.StatusCode)
	}
	var output struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 16*1024)).Decode(&output); err != nil || output.Token == "" {
		return errors.New("delegation response was invalid")
	}
	return exchange(output.Token)
}

type bearerDoer struct {
	origin string
	token  string
	client *http.Client
}

func NewBearerDoer(origin, token string) (officialspaces.ScopedDoer, error) {
	client, cleanOrigin, err := oauthclient.NewPinnedHTTPClient(origin, true)
	if err != nil || cleanOrigin != origin || token == "" {
		return nil, errors.New("synthetic bearer target is not an exact pinned origin")
	}
	return &bearerDoer{
		origin: origin, token: token,
		client: client,
	}, nil
}

func (d *bearerDoer) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	if d == nil || d.token == "" || request == nil || request.URL == nil ||
		request.URL.Scheme+"://"+request.URL.Host != d.origin || request.URL.EscapedPath() != "/xrpc/"+endpoint {
		return nil, errors.New("synthetic bearer request target mismatch")
	}
	attempt := request.Clone(ctx)
	attempt.Header = request.Header.Clone()
	attempt.Header.Set("Authorization", "Bearer "+d.token)
	return d.client.Do(attempt)
}

func (d *bearerDoer) Close() {
	if d != nil {
		d.token = ""
		d.client.CloseIdleConnections()
	}
}
