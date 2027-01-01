package communitycalendar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

const RSVPCollection = "community.lexicon.calendar.rsvp"

type AuthenticatedDoer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
	Close()
}

type WriterSource interface {
	Acquire(context.Context) (AuthenticatedDoer, error)
}

type WriteResult struct {
	URI string `json:"uri"`
	CID string `json:"cid"`
}

type PublishInput struct {
	RequestID   string `json:"requestId"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	StartsAt    string `json:"startsAt"`
	EndsAt      string `json:"endsAt,omitempty"`
	// Location is copied to the public record only when it has coordinates.
	Location *calendar.Location `json:"location,omitempty"`
}

func (c *Client) WithWriter(actorDID, origin string, source WriterSource) error {
	did, err := syntax.ParseDID(actorDID)
	if c == nil || err != nil || did.String() != actorDID || source == nil {
		return errors.New("communitycalendar: invalid writer")
	}
	_, pinned, err := oauthclient.NewPinnedHTTPClientWithResolver(origin, c.allowHTTP, c.network)
	if err != nil || pinned != origin {
		return errors.New("communitycalendar: unsafe writer origin")
	}
	c.actorDID, c.actorOrigin, c.writer = actorDID, origin, source
	return nil
}

func (c *Client) RSVP(ctx context.Context, requestID, eventURI, eventCID, expectedRSVPCID, status string) (WriteResult, error) {
	if c == nil || c.writer == nil || len(requestID) < 16 || len(requestID) > 256 || !slices.Contains([]string{"going", "interested", "notgoing"}, status) {
		return WriteResult{}, errors.New("communitycalendar: invalid RSVP")
	}
	if expectedRSVPCID != "" {
		cid, err := syntax.ParseCID(expectedRSVPCID)
		if err != nil || cid.String() != expectedRSVPCID {
			return WriteResult{}, errors.New("communitycalendar: invalid RSVP revision")
		}
	}
	if _, err := c.Event(ctx, eventURI, eventCID); err != nil {
		return WriteResult{}, err
	}
	rkey := stableRKey(c.actorDID + "\x00" + eventURI)
	doer, err := c.writer.Acquire(ctx)
	if errors.Is(err, ErrAuthorizationRequired) {
		return WriteResult{}, ErrAuthorizationRequired
	}
	if err != nil || doer == nil {
		return WriteResult{}, unavailable("communitycalendar: public writer unavailable")
	}
	defer doer.Close()
	existing, found, err := c.getOwn(ctx, doer, RSVPCollection, rkey)
	if err != nil {
		return WriteResult{}, err
	}
	record := map[string]any{
		"$type":   RSVPCollection,
		"subject": map[string]any{"uri": eventURI, "cid": eventCID},
		"status":  RSVPCollection + "#" + status,
	}
	if found && reflect.DeepEqual(existing.Value, record) {
		return WriteResult{URI: existing.URI, CID: existing.CID}, nil
	}
	if expectedRSVPCID == "" {
		if found {
			return WriteResult{}, conflict("communitycalendar: RSVP create precondition failed")
		}
	} else if !found || existing.CID != expectedRSVPCID {
		return WriteResult{}, conflict("communitycalendar: RSVP update precondition failed")
	}
	var result WriteResult
	if found {
		result, err = c.put(ctx, doer, RSVPCollection, rkey, record, expectedRSVPCID)
	} else {
		result, err = c.create(ctx, doer, RSVPCollection, rkey, record)
	}
	if err == nil {
		return result, nil
	}
	if limited := repository.RateLimit(err); limited != nil {
		return WriteResult{}, limited
	}
	readback, readFound, readErr := c.getOwn(ctx, doer, RSVPCollection, rkey)
	if readErr == nil && readFound && reflect.DeepEqual(readback.Value, record) {
		return WriteResult{URI: readback.URI, CID: readback.CID}, nil
	}
	if readErr == nil && (readFound || expectedRSVPCID != "") {
		return WriteResult{}, conflict("communitycalendar: concurrent RSVP write")
	}
	return WriteResult{}, err
}

func (c *Client) Publish(ctx context.Context, input PublishInput) (WriteResult, error) {
	if c == nil || c.writer == nil || len(input.RequestID) < 16 || len(input.RequestID) > 256 || strings.TrimSpace(input.Name) == "" || len(utf16.Encode([]rune(input.Name))) > 500 || len(input.Description) > 20_000 {
		return WriteResult{}, errors.New("communitycalendar: invalid public event")
	}
	// A name alone has no public location shape. Refuse it, so the owner is
	// not told the place was published when it was not.
	if input.Location != nil && (!input.Location.Valid() || !input.Location.HasCoordinates()) {
		return WriteResult{}, errors.New("communitycalendar: invalid public event location")
	}
	start := parseInstant(input.StartsAt)
	if start.IsZero() {
		return WriteResult{}, errors.New("communitycalendar: public event requires an offset start")
	}
	if input.EndsAt != "" {
		end := parseInstant(input.EndsAt)
		if end.IsZero() || end.Before(start) {
			return WriteResult{}, errors.New("communitycalendar: invalid public event end")
		}
	}
	rkey := stableRKey(c.actorDID + "\x00" + input.RequestID)
	doer, err := c.writer.Acquire(ctx)
	if errors.Is(err, ErrAuthorizationRequired) {
		return WriteResult{}, ErrAuthorizationRequired
	}
	if err != nil || doer == nil {
		return WriteResult{}, unavailable("communitycalendar: public writer unavailable")
	}
	defer doer.Close()
	existing, found, err := c.getOwn(ctx, doer, EventCollection, rkey)
	if err != nil {
		return WriteResult{}, err
	}
	record := map[string]any{"$type": EventCollection, "name": strings.TrimSpace(input.Name), "startsAt": input.StartsAt, "createdAt": time.Now().UTC().Format(time.RFC3339)}
	if input.Description != "" {
		record["description"] = input.Description
	}
	if input.EndsAt != "" {
		record["endsAt"] = input.EndsAt
	}
	if locations := publicLocations(input.Location); len(locations) > 0 {
		record["locations"] = locations
	}
	if found {
		candidate := maps.Clone(existing.Value)
		delete(candidate, "createdAt")
		expected := maps.Clone(record)
		delete(expected, "createdAt")
		if !reflect.DeepEqual(candidate, expected) {
			return WriteResult{}, errors.New("communitycalendar: publish request identity was reused")
		}
		return WriteResult{URI: existing.URI, CID: existing.CID}, nil
	}
	return c.create(ctx, doer, EventCollection, rkey, record)
}

// publicLocations maps a private event location to community calendar
// locations. Publish refuses a location without coordinates before this runs.
func publicLocations(location *calendar.Location) []any {
	if location == nil || !location.HasCoordinates() {
		return nil
	}
	locations := []any{map[string]any{
		"$type":    "community.lexicon.location.geo",
		"latitude": location.Latitude, "longitude": location.Longitude, "name": location.Name,
	}}
	if location.Source != "" {
		locations = append(locations, map[string]any{"$type": EventCollection + "#uri", "uri": location.Source, "name": location.Name})
	}
	return locations
}

type ownRecord struct {
	URI, CID string
	Value    map[string]any
}

func (c *Client) getOwn(ctx context.Context, doer AuthenticatedDoer, collection, rkey string) (ownRecord, bool, error) {
	query := url.Values{"repo": {c.actorDID}, "collection": {collection}, "rkey": {rkey}}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.actorOrigin+"/xrpc/com.atproto.repo.getRecord?"+query.Encode(), nil)
	response, err := doer.Do(ctx, request, "com.atproto.repo.getRecord")
	if err != nil {
		return ownRecord{}, false, unavailable("communitycalendar: public record read failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusBadRequest {
		var problem struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&problem)
		if problem.Error == "RecordNotFound" {
			return ownRecord{}, false, nil
		}
	}
	if response.StatusCode == http.StatusTooManyRequests {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return ownRecord{}, false, repository.NewRateLimitError(response.Header)
	}
	if response.StatusCode != http.StatusOK {
		return ownRecord{}, false, unavailable("communitycalendar: public record read failed")
	}
	var out ownRecord
	if json.NewDecoder(io.LimitReader(response.Body, maxRecordBytes+1)).Decode(&out) != nil || out.URI != "at://"+c.actorDID+"/"+collection+"/"+rkey || out.CID == "" || out.Value == nil {
		return ownRecord{}, false, unavailable("communitycalendar: invalid public record readback")
	}
	cid, err := exactRecordCID(out.Value)
	if err != nil || cid != out.CID {
		return ownRecord{}, false, unavailable("communitycalendar: public readback CID mismatch")
	}
	return out, true, nil
}

func (c *Client) create(ctx context.Context, doer AuthenticatedDoer, collection, rkey string, record map[string]any) (WriteResult, error) {
	input := map[string]any{"repo": c.actorDID, "collection": collection, "rkey": rkey, "record": record, "validate": true}
	result, err := c.write(ctx, doer, "com.atproto.repo.createRecord", input)
	if err == nil {
		return result, nil
	}
	if limited := repository.RateLimit(err); limited != nil {
		return WriteResult{}, limited
	}
	readback, found, readErr := c.getOwn(ctx, doer, collection, rkey)
	if readErr == nil && found && reflect.DeepEqual(readback.Value, record) {
		return WriteResult{URI: readback.URI, CID: readback.CID}, nil
	}
	return WriteResult{}, err
}

func (c *Client) put(ctx context.Context, doer AuthenticatedDoer, collection, rkey string, record map[string]any, swap string) (WriteResult, error) {
	input := map[string]any{"repo": c.actorDID, "collection": collection, "rkey": rkey, "record": record, "validate": true, "swapRecord": swap}
	result, err := c.write(ctx, doer, "com.atproto.repo.putRecord", input)
	if err == nil {
		return result, nil
	}
	if limited := repository.RateLimit(err); limited != nil {
		return WriteResult{}, limited
	}
	readback, found, readErr := c.getOwn(ctx, doer, collection, rkey)
	if readErr == nil && found && reflect.DeepEqual(readback.Value, record) {
		return WriteResult{URI: readback.URI, CID: readback.CID}, nil
	}
	return WriteResult{}, err
}

func (c *Client) write(ctx context.Context, doer AuthenticatedDoer, endpoint string, input map[string]any) (WriteResult, error) {
	body, _ := json.Marshal(input)
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.actorOrigin+"/xrpc/"+endpoint, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response, err := doer.Do(ctx, request, endpoint)
	if err != nil {
		return WriteResult{}, unavailable("communitycalendar: public write failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return WriteResult{}, repository.NewRateLimitError(response.Header)
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return WriteResult{}, unavailable("communitycalendar: public write rejected")
	}
	var result WriteResult
	if json.NewDecoder(io.LimitReader(response.Body, 16*1024)).Decode(&result) != nil || result.URI == "" || result.CID == "" {
		return WriteResult{}, unavailable("communitycalendar: invalid public write response")
	}
	return result, nil
}

func stableRKey(seed string) string {
	const alphabet = "234567abcdefghijklmnopqrstuvwxyz"
	digest := sha256.Sum256([]byte(seed))
	result := make([]byte, 13)
	for i := range result {
		result[i] = alphabet[int(digest[i])%len(alphabet)]
	}
	result[0] = alphabet[int(digest[0])%16]
	return string(result)
}
