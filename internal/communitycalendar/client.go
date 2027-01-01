// Package communitycalendar verifies public Atmosphere calendar records before
// they are copied into an actor's private calendar Space.
package communitycalendar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

const EventCollection = "community.lexicon.calendar.event"

const maxRecordBytes = 64 * 1024

var (
	ErrConflict              = errors.New("communitycalendar: write conflict")
	ErrUnavailable           = errors.New("communitycalendar: provider unavailable")
	ErrAuthorizationRequired = errors.New("communitycalendar: authorization required")
)

func unavailable(message string) error {
	return errors.Join(ErrUnavailable, errors.New(message))
}

func conflict(message string) error {
	return errors.Join(ErrConflict, errors.New(message))
}

type RepoResolver interface {
	ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error)
}

type Client struct {
	resolver              RepoResolver
	allowHTTP             bool
	network               oauthclient.IPResolver
	privateFixture        *oauthclient.PrivateFixture
	actorDID, actorOrigin string
	writer                WriterSource
}

// WithPrivateFixture pins outbound PDS calls to the synthetic staging fixture.
func (c *Client) WithPrivateFixture(fixture *oauthclient.PrivateFixture) {
	if c != nil {
		c.privateFixture = fixture
	}
}

func (c *Client) pinnedClient(origin string) (*http.Client, string, error) {
	if c.privateFixture != nil {
		return c.privateFixture.ProviderClient(origin)
	}
	return oauthclient.NewPinnedHTTPClientWithResolver(origin, c.allowHTTP, c.network)
}

type Event struct {
	Source  calendar.PublicSource
	Private map[string]any
}

func New(resolver RepoResolver, allowHTTP bool, network oauthclient.IPResolver) (*Client, error) {
	if resolver == nil {
		return nil, errors.New("communitycalendar: repository resolver is required")
	}
	return &Client{resolver: resolver, allowHTTP: allowHTTP, network: network}, nil
}

func (c *Client) Event(ctx context.Context, rawURI, expectedCID string) (Event, error) {
	uri, err := syntax.ParseATURI(rawURI)
	if err != nil || uri.String() != uri.Normalize().String() || uri.Collection().String() != EventCollection {
		return Event{}, errors.New("communitycalendar: invalid event URI")
	}
	if _, err := syntax.ParseRecordKey(uri.RecordKey().String()); err != nil {
		return Event{}, errors.New("communitycalendar: invalid event record key")
	}
	did, err := syntax.ParseDID(uri.Authority().String())
	if err != nil || !(calendar.PublicSource{URI: rawURI, CID: expectedCID}).Valid() {
		return Event{}, errors.New("communitycalendar: invalid source identity")
	}
	origin, _, err := c.resolver.ResolveRepoSource(ctx, did, true)
	if err != nil {
		return Event{}, unavailable("communitycalendar: resolve organizer repository")
	}
	httpClient, pinnedOrigin, err := c.pinnedClient(origin)
	if err != nil || pinnedOrigin != origin {
		return Event{}, unavailable("communitycalendar: unsafe organizer repository")
	}
	query := url.Values{"repo": {did.String()}, "collection": {EventCollection}, "rkey": {uri.RecordKey().String()}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/xrpc/com.atproto.repo.getRecord?"+query.Encode(), nil)
	if err != nil {
		return Event{}, errors.New("communitycalendar: build event request")
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return Event{}, unavailable("communitycalendar: read organizer event")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return Event{}, repository.NewRateLimitError(response.Header)
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return Event{}, unavailable("communitycalendar: organizer event unavailable")
	}
	var envelope struct {
		URI   string         `json:"uri"`
		CID   string         `json:"cid"`
		Value map[string]any `json:"value"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, maxRecordBytes+1))
	decoder.UseNumber()
	if err := decoder.Decode(&envelope); err != nil || envelope.URI != rawURI || envelope.CID != expectedCID || envelope.Value == nil {
		return Event{}, errors.New("communitycalendar: event response identity mismatch")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Event{}, errors.New("communitycalendar: event response exceeded its envelope")
	}
	computed, err := exactRecordCID(envelope.Value)
	if err != nil || computed != expectedCID {
		return Event{}, errors.New("communitycalendar: event payload CID mismatch")
	}
	private, err := privateEvent(envelope.Value, rawURI, expectedCID)
	if err != nil {
		return Event{}, err
	}
	return Event{Source: calendar.PublicSource{URI: rawURI, CID: expectedCID}, Private: private}, nil
}

func privateEvent(record map[string]any, uri, cid string) (map[string]any, error) {
	if record["$type"] != EventCollection {
		return nil, errors.New("communitycalendar: wrong event type")
	}
	name, ok := record["name"].(string)
	if !ok || strings.TrimSpace(name) == "" || len(utf16.Encode([]rune(name))) > 1024 {
		return nil, errors.New("communitycalendar: invalid event title")
	}
	description := ""
	if raw, exists := record["description"]; exists {
		var valid bool
		description, valid = raw.(string)
		if !valid || len(utf16.Encode([]rune(description))) > 4096 {
			return nil, errors.New("communitycalendar: event description is unsupported")
		}
	}
	created, ok := record["createdAt"].(string)
	if !ok || parseInstant(created).IsZero() {
		return nil, errors.New("communitycalendar: invalid event creation time")
	}
	startsAt, ok := record["startsAt"].(string)
	start := parseInstant(startsAt)
	if !ok || start.IsZero() {
		return nil, errors.New("communitycalendar: timed events require an offset start")
	}
	end := start
	if raw, exists := record["endsAt"]; exists {
		text, ok := raw.(string)
		end = parseInstant(text)
		if !ok || end.IsZero() || end.Before(start) {
			return nil, errors.New("communitycalendar: invalid event end")
		}
	}
	status := "confirmed"
	if raw, exists := record["status"]; exists {
		text, ok := raw.(string)
		if !ok || !strings.HasPrefix(text, EventCollection+"#") {
			return nil, errors.New("communitycalendar: invalid event status")
		}
		switch strings.TrimPrefix(text, EventCollection+"#") {
		case "scheduled", "planned", "postponed", "rescheduled":
		case "cancelled":
			status = "cancelled"
		default:
			return nil, errors.New("communitycalendar: unsupported event status")
		}
	}
	return map[string]any{
		"uid": uri, "title": strings.TrimSpace(name), "description": description,
		"start": start.UTC().Format("2006-01-02T15:04:05"), "timeZone": "UTC",
		"duration": formatDuration(end.Sub(start)), "showWithoutTime": false, "status": status,
		"publicSource": map[string]any{"uri": uri, "cid": cid},
	}, nil
}

func parseInstant(value string) time.Time {
	if len(value) <= 10 || value[10] != 'T' || (!strings.HasSuffix(value, "Z") && !strings.Contains(value[11:], "+") && !strings.Contains(value[11:], "-")) {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func formatDuration(value time.Duration) string {
	seconds := int64(value / time.Second)
	days, seconds := seconds/86400, seconds%86400
	hours, seconds := seconds/3600, seconds%3600
	minutes, seconds := seconds/60, seconds%60
	var result strings.Builder
	result.WriteByte('P')
	if days > 0 {
		fmt.Fprintf(&result, "%dD", days)
	}
	if days == 0 || hours > 0 || minutes > 0 || seconds > 0 {
		result.WriteByte('T')
		if hours > 0 {
			fmt.Fprintf(&result, "%dH", hours)
		}
		if minutes > 0 {
			fmt.Fprintf(&result, "%dM", minutes)
		}
		if seconds > 0 || hours == 0 && minutes == 0 {
			fmt.Fprintf(&result, "%dS", seconds)
		}
	}
	return result.String()
}
