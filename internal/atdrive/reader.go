package atdrive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

var (
	// ErrNotConnected means that Comail has no usable permission for the
	// member's private AT Drive documents.
	ErrNotConnected = errors.New("atdrive: not connected")
	ErrNotFound     = errors.New("atdrive: document not found")
	ErrUnavailable  = errors.New("atdrive: documents unavailable")
)

const (
	pageLimit  = 50
	maxRecords = 5000
	// A document record also holds its text and its history. Comail reads past
	// those without keeping them.
	maxListingBytes = 256 << 20
	maxRecordBytes  = 8 << 20
)

// listBudget stops a slow listing before its caller gives up on it. The member
// then sees the first part of the list.
var listBudget = 18 * time.Second

// Doer sends a request with the member's AT Drive permission.
type Doer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
}

// Reader reads one member's documents on their own PDS.
type Reader struct {
	DID    string
	Origin string
	// Public sends requests without any credential.
	Public *http.Client
}

// listing counts what one List has read.
type listing struct {
	stop      time.Time
	bytes     int64
	truncated bool
}

// List returns the member's documents and folders.
func (r Reader) List(ctx context.Context, private Doer) (Inventory, error) {
	progress := &listing{stop: time.Now().Add(listBudget)}
	var records []record
	// The names of the folders come first, so a list that stops early has them.
	for _, collection := range []string{FolderCollection, RefCollection, DocumentCollection, SheetCollection, DeckCollection} {
		if err := r.each(ctx, private, "com.atproto.space.listRecords", r.space(), collection, progress, func(item record) { records = append(records, item) }); err != nil {
			return Inventory{}, err
		}
	}
	public := map[string]bool{}
	for _, kind := range kinds {
		if !slices.ContainsFunc(records, func(item record) bool { return item.collection == kind.private }) {
			continue
		}
		if err := r.each(ctx, publicDoer{r.Public}, "com.atproto.repo.listRecords", url.Values{"repo": {r.DID}}, kind.public, progress, func(item record) { public[item.collection+"/"+item.key] = true }); err != nil {
			return Inventory{}, err
		}
	}
	return Inventory{ActorDID: r.DID, Connected: true, Truncated: progress.truncated, Entries: arrange(records, public)}, nil
}

// Access says who can open one document now.
func (r Reader) Access(ctx context.Context, private Doer, kind, key string) (string, error) {
	index := slices.IndexFunc(kinds, func(known struct{ kind, private, public string }) bool { return known.kind == kind })
	if index < 0 || recordKey(text(key)) == "" {
		return "", ErrNotFound
	}
	for _, place := range []struct {
		endpoint, collection, access string
		doer                         Doer
		query                        url.Values
	}{
		{"com.atproto.repo.getRecord", kinds[index].public, AccessLink, publicDoer{r.Public}, url.Values{"repo": {r.DID}}},
		{"com.atproto.space.getRecord", RefCollection, AccessPeople, private, r.space()},
		{"com.atproto.space.getRecord", kinds[index].private, AccessPrivate, private, r.space()},
	} {
		place.query.Set("collection", place.collection)
		place.query.Set("rkey", key)
		body, err := r.get(ctx, place.doer, place.endpoint, place.query)
		if errors.Is(err, errNoRepo) {
			continue
		}
		if err != nil {
			return "", err
		}
		_ = body.Close()
		return place.access, nil
	}
	return "", ErrNotFound
}

// Check proves that the permission can read the private Space.
func (r Reader) Check(ctx context.Context, private Doer) error {
	query := r.space()
	query.Set("collection", FolderCollection)
	query.Set("limit", "1")
	body, err := r.get(ctx, private, "com.atproto.space.listRecords", query)
	if errors.Is(err, errNoRepo) {
		// A member who never used AT Drive has an empty list.
		return nil
	}
	if err == nil {
		err = body.Close()
	}
	return err
}

func (r Reader) space() url.Values {
	return url.Values{"space": {spaceuri.Wire(SpaceURI(r.DID))}, "repo": {r.DID}}
}

func (r Reader) each(ctx context.Context, doer Doer, endpoint string, query url.Values, collection string, progress *listing, keep func(record)) error {
	query.Set("collection", collection)
	query.Set("limit", strconv.Itoa(pageLimit))
	if endpoint == "com.atproto.space.listRecords" {
		query.Set("excludeValues", "false")
	}
	cursors := map[string]bool{}
	for count := 0; ; {
		body, err := r.get(ctx, doer, endpoint, query)
		if errors.Is(err, errNoRepo) {
			return nil
		}
		if err != nil {
			return err
		}
		page := &countingReader{reader: body}
		cursor, err := r.page(page, collection, func(item record) { count++; keep(item) })
		_ = body.Close()
		progress.bytes += page.bytes
		if err != nil {
			return err
		}
		if cursor == "" {
			return nil
		}
		if count >= maxRecords || progress.bytes >= maxListingBytes || time.Now().After(progress.stop) {
			progress.truncated = true
			return nil
		}
		if cursors[cursor] || len(cursor) > 2048 {
			return ErrUnavailable
		}
		cursors[cursor] = true
		query.Set("cursor", cursor)
	}
}

type countingReader struct {
	reader io.Reader
	// left is what one record may still take.
	left, bytes int64
}

func (c *countingReader) Read(data []byte) (int, error) {
	if c.left <= 0 {
		return 0, ErrUnavailable
	}
	n, err := c.reader.Read(data[:min(int64(len(data)), c.left)])
	c.left -= int64(n)
	c.bytes += int64(n)
	return n, err
}

// page reads one page record by record, because together they can be large.
func (r Reader) page(body *countingReader, collection string, keep func(record)) (cursor string, err error) {
	body.left = maxRecordBytes
	decoder := json.NewDecoder(body)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", ErrUnavailable
	}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return "", ErrUnavailable
		}
		switch name {
		case "cursor":
			if decoder.Decode(&cursor) != nil {
				return "", ErrUnavailable
			}
		case "records":
			if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
				return "", ErrUnavailable
			}
			for decoder.More() {
				var item struct {
					URI        string          `json:"uri"`
					Collection string          `json:"collection"`
					Key        string          `json:"rkey"`
					Value      json.RawMessage `json:"value"`
				}
				body.left = maxRecordBytes
				if decoder.Decode(&item) != nil {
					return "", ErrUnavailable
				}
				// The public list names a record by URI, the Space list by its parts.
				if item.URI != "" {
					key, ok := strings.CutPrefix(item.URI, "at://"+r.DID+"/"+collection+"/")
					if !ok {
						return "", ErrUnavailable
					}
					item.Key, item.Collection = key, collection
				}
				if item.Collection != collection || recordKey(text(item.Key)) == "" {
					return "", ErrUnavailable
				}
				found := record{collection: collection, key: item.Key}
				// A record with another form still has a key. It gets no title.
				_ = json.Unmarshal(item.Value, &found.value)
				keep(found)
			}
			if _, err := decoder.Token(); err != nil {
				return "", ErrUnavailable
			}
		default:
			var other json.RawMessage
			if decoder.Decode(&other) != nil {
				return "", ErrUnavailable
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return "", ErrUnavailable
	}
	return cursor, nil
}

// errNoRepo is a PDS answer for a Space, repository or record that does not exist.
var errNoRepo = errors.New("atdrive: no such repository or record")

func (r Reader) get(ctx context.Context, doer Doer, endpoint string, query url.Values) (io.ReadCloser, error) {
	if doer == nil {
		return nil, ErrNotConnected
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Origin+"/xrpc/"+endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := doer.Do(ctx, request, endpoint)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusOK {
		return response.Body, nil
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		return nil, repository.NewRateLimitError(response.Header)
	}
	var reply struct {
		Error string `json:"error"`
	}
	data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	_ = json.Unmarshal(data, &reply)
	switch reply.Error {
	case "SpaceNotFound", "RepoNotFound", "RecordNotFound":
		return nil, errNoRepo
	case "ScopeMissingError", "ScopeMissing":
		return nil, ErrNotConnected
	}
	return nil, fmt.Errorf("%w: PDS returned HTTP %d", ErrUnavailable, response.StatusCode)
}

type publicDoer struct{ client *http.Client }

func (p publicDoer) Do(_ context.Context, request *http.Request, _ string) (*http.Response, error) {
	response, err := p.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return response, nil
}
