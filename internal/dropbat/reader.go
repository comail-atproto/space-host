package dropbat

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
	// member's private dropb.at files.
	ErrNotConnected = errors.New("dropbat: not connected")
	ErrNotFound     = errors.New("dropbat: file not found")
	ErrTooLarge     = errors.New("dropbat: file exceeds the size limit")
	ErrUnavailable  = errors.New("dropbat: files unavailable")
	// ErrReadOnly means that the member did not allow changes.
	ErrReadOnly = errors.New("dropbat: changes are not allowed")
	// ErrConflict means that the file changed after the member saw it.
	ErrConflict = errors.New("dropbat: the file changed")
	ErrInvalid  = errors.New("dropbat: invalid change")
	ErrNotEmpty = errors.New("dropbat: the folder is not empty")
	// ErrUnknown means that Comail does not fully understand the record.
	ErrUnknown = errors.New("dropbat: unknown record format")
)

const (
	pageLimit       = 100
	maxRecords      = 5000
	maxPageBytes    = 8 << 20
	maxListingBytes = 32 << 20
	maxRecordBytes  = 1 << 20
	maxSharedFiles  = 200
)

// listBudget stops a slow listing before its caller gives up on it. The member
// then sees the first part of the drive.
var listBudget = 18 * time.Second

// Doer sends a request with the member's dropb.at permission.
type Doer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
	// MayChange is true if the permission allows changes and shared files.
	MayChange() bool
}

// Reader reads and changes one member's drive on their own PDS.
type Reader struct {
	DID    string
	Origin string
	// Public sends requests without any credential.
	Public *http.Client
}

// List returns the drive with the member's private and public files. With
// changes, it also has what a change needs, and the files that they shared.
func (r Reader) List(ctx context.Context, private Doer, changes bool) (Inventory, error) {
	inventory := Inventory{ActorDID: r.DID, Connected: true, Changes: changes && private.MayChange()}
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
	var shared []record
	if inventory.Changes {
		if shared, truncated, err = r.shared(ctx, private, stop); err != nil {
			return Inventory{}, err
		}
		inventory.Truncated = inventory.Truncated || truncated
	}
	inventory.Entries, inventory.Skipped = arrange(records, public, shared)
	// Comail can only change what it can name a version of.
	inventory.Changes = inventory.Changes && !slices.ContainsFunc(inventory.Entries, func(entry Entry) bool { return entry.Revision == "" })
	for index := range inventory.Entries {
		if !inventory.Changes {
			inventory.Entries[index].Revision = ""
		}
	}
	return inventory, nil
}

// shared lists the files that the member shared. Each one has its own Space.
func (r Reader) shared(ctx context.Context, doer Doer, stop time.Time) ([]record, bool, error) {
	spaces, err := r.sharedSpaces(ctx, doer)
	if err != nil {
		return nil, false, err
	}
	var files []record
	for _, key := range spaces {
		if len(files) >= maxSharedFiles || time.Now().After(stop) {
			return files, true, nil
		}
		page, more, err := r.records(ctx, doer, "com.atproto.space.listRecords", url.Values{"space": {spaceuri.Wire(sharedSpaceURI(r.DID, key))}, "repo": {r.DID}, "excludeValues": {"false"}}, FileCollection, stop)
		if err != nil {
			return nil, false, err
		}
		for index := range page {
			page[index].Space = key
		}
		if files = append(files, page...); more {
			return files, true, nil
		}
	}
	return files, false, nil
}

// sharedSpaces returns the keys of the Spaces that hold the shared files.
func (r Reader) sharedSpaces(ctx context.Context, doer Doer) ([]string, error) {
	query := url.Values{"spaceDid": {r.DID}, "spaceType": {SharedSpaceType}, "limit": {strconv.Itoa(pageLimit)}}
	var keys []string
	for cursors := map[string]bool{}; ; {
		data, err := r.get(ctx, doer, "com.atproto.space.listSpaces", query, maxPageBytes)
		if err != nil {
			return nil, err
		}
		var output struct {
			Cursor string `json:"cursor"`
			Spaces []struct {
				Space string `json:"space"`
			} `json:"spaces"`
		}
		if json.Unmarshal(data, &output) != nil {
			return nil, ErrUnavailable
		}
		for _, item := range output.Spaces {
			key := SharedSpaceKey(item.Space, r.DID)
			if key == "" {
				return nil, ErrUnavailable
			}
			keys = append(keys, key)
		}
		if output.Cursor == "" {
			return keys, nil
		}
		if cursors[output.Cursor] || len(output.Cursor) > 2048 || len(cursors) > maxSharedFiles {
			return nil, ErrUnavailable
		}
		cursors[output.Cursor] = true
		query.Set("cursor", output.Cursor)
	}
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
			CID        string          `json:"cid"`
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
		records = append(records, record{Collection: collection, Key: item.Key, Value: item.Value, CID: item.CID})
	}
	return records, output.Cursor, len(data), nil
}

// home is the place that holds one record: the private Space, the public
// repository or the Space of a shared file.
type home struct {
	id, collection, key string
	space               string // wire form, "" for the public repository
}

// find reads the place of an entry from its id.
func (r Reader) find(id string) (home, error) {
	prefix, rest, _ := strings.Cut(id, ":")
	at := home{id: id, collection: FileCollection, key: rest, space: spaceuri.Wire(SpaceURI(r.DID))}
	switch prefix + ":" {
	case privateID:
	case publicID:
		at.space = ""
	case folderID:
		at.collection = FolderCollection
	case sharedID:
		split := strings.LastIndex(rest, ":")
		if split < 0 || recordKey(rest[:split]) == "" {
			return home{}, ErrNotFound
		}
		at.space, at.key = spaceuri.Wire(sharedSpaceURI(r.DID, rest[:split])), rest[split+1:]
	default:
		return home{}, ErrNotFound
	}
	if recordKey(at.key) == "" {
		return home{}, ErrNotFound
	}
	return at, nil
}

// read returns one record and its CID.
func (r Reader) read(ctx context.Context, doer Doer, at home) (json.RawMessage, string, error) {
	endpoint, query := "com.atproto.space.getRecord", url.Values{"space": {at.space}, "repo": {r.DID}, "collection": {at.collection}, "rkey": {at.key}}
	if at.space == "" {
		endpoint, doer = "com.atproto.repo.getRecord", r.publicDoer()
		query.Del("space")
	}
	if doer == nil {
		return nil, "", ErrNotConnected
	}
	data, err := r.get(ctx, doer, endpoint, query, maxRecordBytes)
	if errors.Is(err, errNoRepo) {
		err = ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	var output struct {
		CID   string          `json:"cid"`
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(data, &output) != nil {
		return nil, "", ErrUnavailable
	}
	return output.Value, output.CID, nil
}

// Download returns one file after checking its bytes against its record.
func (r Reader) Download(ctx context.Context, private Doer, id string) (Entry, []byte, error) {
	at, err := r.find(id)
	if err != nil || at.collection != FileCollection {
		return Entry{}, nil, ErrNotFound
	}
	record, revision, err := r.read(ctx, private, at)
	if err != nil {
		return Entry{}, nil, err
	}
	value, ok := parseFile(record)
	if !ok {
		return Entry{}, nil, ErrNotFound
	}
	if value.size > MaxFileBytes {
		return Entry{}, nil, ErrTooLarge
	}
	endpoint, query := "com.atproto.space.getBlob", url.Values{"space": {at.space}, "repo": {r.DID}, "cid": {value.cid.String()}}
	if at.space == "" {
		endpoint, private = "com.atproto.sync.getBlob", r.publicDoer()
		query = url.Values{"did": {r.DID}, "cid": {value.cid.String()}}
	}
	data, err := r.get(ctx, private, endpoint, query, MaxFileBytes)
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
	return Entry{ID: id, Name: value.name, MIMEType: value.mimeType, CID: value.cid.String(), Size: value.size, CreatedAt: value.createdAt, Public: at.space == "", Shared: strings.HasPrefix(id, sharedID), Revision: revision}, data, nil
}

// errNoRepo is a PDS answer for a drive or record that does not exist.
var errNoRepo = errors.New("dropbat: no such repository or record")

// errNoSpace is errNoRepo for a member who never used private dropb.at files.
var errNoSpace = fmt.Errorf("%w: no Space", errNoRepo)

var errExists = errors.New("dropbat: the record exists")

func (r Reader) get(ctx context.Context, doer Doer, endpoint string, query url.Values, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Origin+"/xrpc/"+endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	return r.send(ctx, doer, endpoint, request, limit)
}

func (r Reader) send(ctx context.Context, doer Doer, endpoint string, request *http.Request, limit int64) ([]byte, error) {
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
		case "SpaceNotFound":
			return nil, errNoSpace
		case "RepoNotFound", "RecordNotFound", "BlobNotFound":
			return nil, errNoRepo
		case "RecordAlreadyExists", "SpaceAlreadyExists":
			return nil, errExists
		case "InvalidSwap":
			return nil, ErrConflict
		case "ScopeMissingError", "ScopeMissing":
			return nil, ErrNotConnected
		}
		if response.StatusCode == http.StatusRequestEntityTooLarge {
			return nil, ErrTooLarge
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

func (publicDoer) MayChange() bool { return false }

func (r Reader) publicDoer() Doer { return publicDoer{r.Public} }
