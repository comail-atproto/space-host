// Package calendarmembership manages the provider ACL for one calendar Space.
// Callers must verify current owner policy, invitee consent, and live invitee
// authorization before Grant, then publish canonical membership separately.
package calendarmembership

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

const prefix = "com.atproto.memberspace."
const maxResponse = 64 * 1024
const maxMembers = 100

// Doer must authenticate the authority owner, pin its provider origin, and
// refuse redirects. Production callers use an owner membership SessionDoer.
type Doer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
}
type Config struct {
	Origin, SpaceURI, Epoch string
	AllowHTTP               bool
}
type Member struct {
	DID   string `json:"did"`
	Read  bool   `json:"read"`
	Write bool   `json:"write"`
}

// Client serializes its own operations. Callers must also serialize owner
// policy and ACL changes across other clients; the provider offers no ACL CAS.
type Client struct {
	origin, space, owner, epoch string
	doer                        Doer
	mu                          sync.Mutex
}

func New(cfg Config, doer Doer) (*Client, error) {
	owner, err := calendar.ParseSpaceURI(cfg.SpaceURI)
	if err != nil || cfg.Epoch != officialspaces.CalendarEpochForSpace(cfg.SpaceURI) || officialspaces.CalendarEpochForSpace(cfg.SpaceURI) == "" || doer == nil {
		return nil, repository.ErrTarget
	}
	return newClient(cfg, owner, doer)
}

func newClient(cfg Config, owner string, doer Doer) (*Client, error) {
	origin, err := url.Parse(cfg.Origin)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.Opaque != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.RawPath != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, repository.ErrTarget
	}
	if origin.Scheme == "http" {
		ip := net.ParseIP(origin.Hostname())
		if !cfg.AllowHTTP || origin.Port() == "" || ip == nil || !ip.IsLoopback() {
			return nil, repository.ErrTarget
		}
	} else if origin.Scheme != "https" {
		return nil, repository.ErrTarget
	}
	origin.Path = ""
	return &Client{origin: origin.String(), space: cfg.SpaceURI, owner: owner, epoch: cfg.Epoch, doer: doer}, nil
}

// Inspect returns provider flags, not application roles or consent evidence.
func (c *Client) Inspect(ctx context.Context) ([]Member, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inspect(ctx)
}
func (c *Client) inspect(ctx context.Context) ([]Member, error) {
	data, err := c.request(ctx, http.MethodGet, "getSpace", url.Values{"space": {spaceuri.Wire(c.space)}}, nil)
	if err != nil {
		return nil, err
	}
	if !spaceprovision.IsPrivateMembersSpace(data, c.space) {
		return nil, repository.ErrTarget
	}
	members := make([]Member, 0)
	cursor := ""
	total := len(data)
	for page := 0; page <= maxMembers; page++ {
		query := url.Values{"space": {spaceuri.Wire(c.space)}, "limit": {"100"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		data, err = c.request(ctx, http.MethodGet, "listMembers", query, nil)
		if err != nil {
			return nil, err
		}
		total += len(data)
		if total > 1024*1024 {
			return nil, errors.New("calendarmembership: member inspection exceeded limit")
		}
		fields, err := object(data, "members", "cursor")
		if err != nil {
			return nil, err
		}
		var encoded []json.RawMessage
		if json.Unmarshal(fields["members"], &encoded) != nil || encoded == nil {
			return nil, invalidResponse()
		}
		next := ""
		if raw, ok := fields["cursor"]; ok {
			if json.Unmarshal(raw, &next) != nil || !validDID(next) {
				return nil, invalidResponse()
			}
		}
		last := cursor
		for _, raw := range encoded {
			// rsky adds when the member joined and which revision they saw.
			f, err := object(raw, "did", "read", "write", "memberRev", "addedAt")
			if err != nil {
				return nil, invalidResponse()
			}
			var m Member
			if json.Unmarshal(f["did"], &m.DID) != nil || !validDID(m.DID) || m.DID <= last || !boolean(f["read"], &m.Read) || !boolean(f["write"], &m.Write) {
				return nil, invalidResponse()
			}
			members = append(members, m)
			last = m.DID
			if len(members) > maxMembers {
				return nil, errors.New("calendarmembership: member inspection exceeded limit")
			}
		}
		if next == "" {
			return members, nil
		}
		if len(encoded) == 0 || next != last || next <= cursor {
			return nil, invalidResponse()
		}
		cursor = next
	}
	return nil, errors.New("calendarmembership: member inspection exceeded limit")
}

// Grant enables reading and proposal writes, including viewer RSVP proposals.
// Provider write tracking does not give members authority over the owner's repo.
// Read-back observes the result; it is not an atomic policy/membership transaction.
func (c *Client) Grant(ctx context.Context, did string) error { return c.change(ctx, did, true) }

// Remove confirms absence from the ACL. Previously issued Space credentials
// may remain usable until their expiry; this does not prove instant revocation.
func (c *Client) Remove(ctx context.Context, did string) error { return c.change(ctx, did, false) }
func (c *Client) change(ctx context.Context, did string, grant bool) error {
	if c == nil || c.epoch != officialspaces.CalendarEpochForSpace(c.space) || !validDID(did) || did == c.owner {
		return repository.ErrTarget
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	members, err := c.inspect(ctx)
	if err != nil {
		return err
	}
	if matches(members, did, grant) {
		return nil
	}
	if grant && len(members) == maxMembers {
		found := false
		for _, m := range members {
			if m.DID == did {
				found = true
				break
			}
		}
		if !found {
			return errors.New("calendarmembership: member inspection capacity reached")
		}
	}
	input := map[string]any{"space": spaceuri.Wire(c.space), "dids": []string{did}}
	operation := "removeMembers"
	if grant {
		operation = "putMembers"
		input = map[string]any{"space": spaceuri.Wire(c.space), "members": []Member{{DID: did, Read: true, Write: true}}}
	}
	data, err := c.request(ctx, http.MethodPost, operation, nil, input)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) != 0 {
		fields, err := object(data)
		if err != nil || len(fields) != 0 {
			return invalidResponse()
		}
	}
	members, err = c.inspect(ctx)
	if err != nil {
		return err
	}
	if !matches(members, did, grant) {
		return errors.New("calendarmembership: membership change not observed")
	}
	return nil
}
func matches(members []Member, did string, grant bool) bool {
	for _, m := range members {
		if m.DID == did {
			return grant && m.Read && m.Write
		}
	}
	return !grant
}
func (c *Client) request(ctx context.Context, method, operation string, query url.Values, input any) ([]byte, error) {
	endpoint := prefix + operation
	if operation == "getSpace" {
		endpoint = "com.atproto.space.getSpace"
	}
	target := c.origin + "/xrpc/" + endpoint
	if query != nil {
		target += "?" + query.Encode()
	}
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			return nil, errors.New("calendarmembership: encode request")
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, repository.ErrTarget
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := c.doer.Do(ctx, req, endpoint)
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return nil, limited
		}
		if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
			return nil, officialspaces.ErrReauthorizationRequired
		}
		if errors.Is(err, repository.ErrUnauthorized) {
			return nil, repository.ErrUnauthorized
		}
		return nil, errors.New("calendarmembership: provider request failed")
	}
	if response == nil || response.Body == nil || response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != target || response.Request.Method != method || (response.Request.Host != "" && !strings.EqualFold(response.Request.Host, req.URL.Host)) {
		return nil, repository.ErrTarget
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return nil, repository.NewRateLimitError(response.Header)
	}
	if response.StatusCode != http.StatusOK && !(input != nil && response.StatusCode == http.StatusNoContent) {
		if operation == "getSpace" && spaceprovision.IsSpaceNotFoundResponse(response.StatusCode, response.Body) {
			return nil, spaceprovision.ErrSpaceNotFound
		}
		if operation == "getSpace" && response.StatusCode == http.StatusInternalServerError {
			return nil, &spaceprovision.StatusError{Step: "get", Status: response.StatusCode}
		}
		return nil, fmt.Errorf("calendarmembership: provider returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, invalidResponse()
	}
	return data, nil
}
func validDID(did string) bool {
	if len(did) > 256 {
		return false
	}
	_, err := syntax.ParseDID(did)
	return err == nil
}
func boolean(raw json.RawMessage, out *bool) bool {
	return (bytes.Equal(raw, []byte("true")) || bytes.Equal(raw, []byte("false"))) && json.Unmarshal(raw, out) == nil
}
func invalidResponse() error { return errors.New("calendarmembership: invalid provider response") }
func object(data []byte, allowed ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, invalidResponse()
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err = decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, invalidResponse()
		}
		valid := false
		for _, a := range allowed {
			if name == a {
				valid = true
				break
			}
		}
		if !valid || fields[name] != nil {
			return nil, invalidResponse()
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return nil, invalidResponse()
		}
		fields[name] = raw
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return nil, invalidResponse()
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, invalidResponse()
	}
	return fields, nil
}

// Target identifies the exact authority state managed by this client.
func (c *Client) Target() officialspaces.Target {
	if c == nil {
		return officialspaces.Target{}
	}
	return officialspaces.Target{Origin: c.origin, SpaceURI: c.space, RepoDID: c.owner, Epoch: c.epoch}
}
