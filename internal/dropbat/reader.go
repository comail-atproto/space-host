package dropbat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

var (
	// ErrNotConnected means that Comail has no usable permission for the
	// member's private dropb.at files.
	ErrNotConnected = errors.New("dropbat: not connected")
	ErrNotFound     = errors.New("dropbat: file not found")
	ErrTooLarge     = errors.New("dropbat: file exceeds the size limit")
	ErrUnavailable  = errors.New("dropbat: files unavailable")
)

const (
	pageLimit       = 100
	maxRecords      = 5000
	maxPageBytes    = 8 << 20
	maxListingBytes = 32 << 20
	maxRecordBytes  = 1 << 20
)

// listBudget stops a slow listing before its caller gives up on it. The member
// then sees the first part of the drive.
var listBudget = 18 * time.Second

// Doer sends a request with the member's read-only dropb.at permission.
type Doer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
}

// Reader reads one member's drive from their own PDS.
type Reader struct {
	DID    string
	Origin string
	// Public sends requests without any credential.
	Public *http.Client
}

// List returns the drive with the member's private and public files.
func (r Reader) List(ctx context.Context, private Doer) (Inventory, error) {
	inventory := Inventory{ActorDID: r.DID, Connected: true}
	stop := time.Now().Add(listBudget)
	var records []record
	for _, collection := range []string{FolderCollection, FolderItemCollection, FileCollection} {
		query := url.Values{"space": {spaceuri.Wire(SpaceURI(r.DID))}, "repo": {r.DID}, "excludeValues": {"false"}}
		page, truncated, err := r.records(ctx, private, "com.atproto.space.listRecords", query, collection, stop)
		if err != nil {
			return Inventory{}, err
		}
		records = append(records, page...)
		inventory.Truncated = inventory.Truncated || truncated
	}
	// Public files come last. A file that the member makes public meanwhile is
	// then in both lists, not in neither.
	public, truncated, err := r.records(ctx, r.publicDoer(), "com.atproto.repo.listRecords", url.Values{"repo": {r.DID}}, FileCollection, stop)
	if err != nil {
		return Inventory{}, err
	}
	inventory.Truncated = inventory.Truncated || truncated
	inventory.Entries, inventory.Skipped = arrange(records, public)
	return inventory, nil
}

// Check proves that the permission can read the private Space.
func (r Reader) Check(ctx context.Context, private Doer) error {
	query := url.Values{"space": {spaceuri.Wire(SpaceURI(r.DID))}, "repo": {r.DID}, "excludeValues": {"false"}, "collection": {FolderCollection}, "limit": {"1"}}
	_, _, _, err := r.page(ctx, private, "com.atproto.space.listRecords", query, FolderCollection)
	return err
}

func (r Reader) records(ctx context.Context, doer Doer, endpoint string, query url.Values, collection string, stop time.Time) ([]record, bool, error) {
	query.Set("collection", collection)
	query.Set("limit", strconv.Itoa(pageLimit))
	var records []record
	cursors, total := map[string]bool{}, 0
	for {
		page, cursor, size, err := r.page(ctx, doer, endpoint, query, collection)
		if err != nil {
			return nil, false, err
		}
		records = append(records, page...)
		total += size
		if cursor == "" {
			return records, false, nil
		}
		if len(records) >= maxRecords || total >= maxListingBytes || time.Now().After(stop) {
			return records, true, nil
		}
		if cursors[cursor] || len(cursor) > 2048 {
			return nil, false, ErrUnavailable
		}
		cursors[cursor] = true
		query.Set("cursor", cursor)
	}
}

func (r Reader) page(ctx context.Context, doer Doer, endpoint string, query url.Values, collection string) ([]record, string, int, error) {
	data, err := r.get(ctx, doer, endpoint, query, maxPageBytes)
	if errors.Is(err, errNoRepo) {
		return nil, "", 0, nil
	}
	if err != nil {
		return nil, "", 0, err
	}
	var output struct {
		Cursor  string `json:"cursor"`
		Records []struct {
			URI        string          `json:"uri"`
			Collection string          `json:"collection"`
			Key        string          `json:"rkey"`
			Value      json.RawMessage `json:"value"`
		} `json:"records"`
	}
	if json.Unmarshal(data, &output) != nil {
		return nil, "", 0, ErrUnavailable
	}
	var records []record
	for _, item := range output.Records {
		// The public list names a record by URI, the Space list by its parts.
		if item.URI != "" {
			key, ok := strings.CutPrefix(item.URI, "at://"+r.DID+"/"+collection+"/")
			if !ok {
				return nil, "", 0, ErrUnavailable
			}
			item.Key, item.Collection = key, collection
		}
		if item.Collection != collection || recordKey(item.Key) == "" {
			return nil, "", 0, ErrUnavailable
		}
		records = append(records, record{Collection: collection, Key: item.Key, Value: item.Value})
	}
	return records, output.Cursor, len(data), nil
}

// Download returns one file after checking its bytes against its record.
func (r Reader) Download(ctx context.Context, private Doer, id string) (Entry, []byte, error) {
	doer, recordEndpoint, blobEndpoint := private, "com.atproto.space.getRecord", "com.atproto.space.getBlob"
	space := spaceuri.Wire(SpaceURI(r.DID))
	query, blobQuery := url.Values{"space": {space}, "repo": {r.DID}}, url.Values{"space": {space}, "repo": {r.DID}}
	key, isPrivate := strings.CutPrefix(id, privateID)
	if !isPrivate {
		var isPublic bool
		if key, isPublic = strings.CutPrefix(id, publicID); !isPublic {
			return Entry{}, nil, ErrNotFound
		}
		doer, recordEndpoint, blobEndpoint = r.publicDoer(), "com.atproto.repo.getRecord", "com.atproto.sync.getBlob"
		query, blobQuery = url.Values{"repo": {r.DID}}, url.Values{"did": {r.DID}}
	}
	if _, err := syntax.ParseRecordKey(key); err != nil {
		return Entry{}, nil, ErrNotFound
	}
	if doer == nil {
		return Entry{}, nil, ErrNotConnected
	}
	query.Set("collection", FileCollection)
	query.Set("rkey", key)
	data, err := r.get(ctx, doer, recordEndpoint, query, maxRecordBytes)
	if errors.Is(err, errNoRepo) {
		err = ErrNotFound
	}
	if err != nil {
		return Entry{}, nil, err
	}
	var output struct {
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(data, &output) != nil {
		return Entry{}, nil, ErrUnavailable
	}
	value, ok := parseFile(output.Value)
	if !ok {
		return Entry{}, nil, ErrNotFound
	}
	if value.size > MaxFileBytes {
		return Entry{}, nil, ErrTooLarge
	}
	blobQuery.Set("cid", value.cid.String())
	data, err = r.get(ctx, doer, blobEndpoint, blobQuery, MaxFileBytes)
	if errors.Is(err, errNoRepo) {
		err = ErrNotFound
	}
	if err != nil {
		return Entry{}, nil, err
	}
	if int64(len(data)) != value.size || !matchesCID(value.cid, data) {
		clear(data)
		return Entry{}, nil, fmt.Errorf("%w: file bytes do not match their record", ErrUnavailable)
	}
	return Entry{ID: id, Name: value.name, MIMEType: value.mimeType, Size: value.size, CreatedAt: value.createdAt, Public: !isPrivate}, data, nil
}

// errNoRepo is a PDS answer for a drive or record that does not exist.
var errNoRepo = errors.New("dropbat: no such repository or record")

func (r Reader) get(ctx context.Context, doer Doer, endpoint string, query url.Values, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Origin+"/xrpc/"+endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	request.Header.Set("Accept", "*/*")
	request.Header.Set("Cache-Control", "no-store")
	response, err := doer.Do(ctx, request, endpoint)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		return nil, repository.NewRateLimitError(response.Header)
	}
	if response.StatusCode != http.StatusOK {
		var reply struct {
			Error string `json:"error"`
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		_ = json.Unmarshal(data, &reply)
		switch reply.Error {
		case "RepoNotFound", "SpaceNotFound", "RecordNotFound", "BlobNotFound":
			return nil, errNoRepo
		case "ScopeMissingError", "ScopeMissing":
			return nil, ErrNotConnected
		}
		return nil, fmt.Errorf("%w: PDS returned HTTP %d", ErrUnavailable, response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, ErrUnavailable
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, ErrTooLarge
	}
	return data, nil
}

type publicDoer struct{ client *http.Client }

func (p publicDoer) Do(_ context.Context, request *http.Request, _ string) (*http.Response, error) {
	response, err := p.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return response, nil
}

func (r Reader) publicDoer() Doer { return publicDoer{r.Public} }
