package dropbat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

// fields is a record as dropb.at saved it. A change keeps every field that it
// does not name, also those that Comail does not know.
type fields map[string]json.RawMessage

// Change names the parts of an entry that a member changes. A nil part stays.
type Change struct {
	Name *string
	// ParentID is a folder's id, or "" for the top level.
	ParentID *string
}

type write struct {
	Type       string `json:"$type"`
	Collection string `json:"collection"`
	RKey       string `json:"rkey"`
	Value      fields `json:"value,omitempty"`
}

const (
	applyWrites       = "com.atproto.space.applyWrites"
	applyPublicWrites = "com.atproto.repo.applyWrites"
)

func createOf(collection, key string, value fields) write {
	return write{applyWrites + "#create", collection, key, value}
}
func updateOf(at home, value fields) write {
	return write{applyWrites + "#update", at.collection, at.key, value}
}
func deleteOf(at home) write { return write{applyWrites + "#delete", at.collection, at.key, nil} }

func raw(value any) json.RawMessage {
	encoded, _ := json.Marshal(value)
	return encoded
}

func now() json.RawMessage { return raw(syntax.DatetimeNow().String()) }

// Upload saves a new private file. The caller picks the key, so a second try
// after a lost answer does not save the file twice.
func (r Reader) Upload(ctx context.Context, doer Doer, key, name, mimeType, parentID string, data []byte) (Entry, error) {
	if !doer.MayChange() {
		return Entry{}, ErrReadOnly
	}
	if !validKey(key) || !validName(name) || mimeType != cleanMIMEType(mimeType) {
		return Entry{}, ErrInvalid
	}
	parent, err := r.folder(ctx, doer, parentID)
	if err != nil {
		return Entry{}, err
	}
	blob, id, err := r.uploadBlob(ctx, doer, mimeType, data)
	if err != nil {
		return Entry{}, err
	}
	writes := []write{createOf(FileCollection, key, fields{"$type": raw(FileCollection), "name": raw(name), "blob": blob, "createdAt": now()})}
	if parent != "" {
		writes = append(writes, createOf(FolderItemCollection, key, fields{"$type": raw(FolderItemCollection), "folder": raw(parent)}))
	}
	if err := r.create(ctx, doer, writes); errors.Is(err, errExists) {
		// The key is taken by an earlier try, or by another file.
		place, _, err := r.known(ctx, doer, r.placeOf(key), "")
		if err != nil && !errors.Is(err, ErrNotFound) {
			return Entry{}, err
		}
		if place.text("folder") != parent {
			return Entry{}, ErrConflict
		}
	} else if err != nil {
		return Entry{}, err
	}
	at, _ := r.find(privateID + key)
	saved, revision, err := r.read(ctx, doer, at)
	if err != nil {
		return Entry{}, err
	}
	value, ok := parseFile(saved)
	if !ok || value.name != name || !value.cid.Equals(id) {
		return Entry{}, ErrConflict
	}
	return Entry{ID: at.id, Name: name, ParentID: parentID, MIMEType: value.mimeType, CID: id.String(), Size: value.size, CreatedAt: value.createdAt, Revision: revision}, nil
}

// CreateFolder makes a private folder.
func (r Reader) CreateFolder(ctx context.Context, doer Doer, key, name, parentID string) (Entry, error) {
	if !doer.MayChange() {
		return Entry{}, ErrReadOnly
	}
	if !validKey(key) || !validName(name) {
		return Entry{}, ErrInvalid
	}
	parent, err := r.folder(ctx, doer, parentID)
	if err != nil {
		return Entry{}, err
	}
	value := fields{"$type": raw(FolderCollection), "name": raw(name), "createdAt": now()}
	if parent != "" {
		value["folder"] = raw(parent)
	}
	if err := r.create(ctx, doer, []write{createOf(FolderCollection, key, value)}); err != nil && !errors.Is(err, errExists) {
		return Entry{}, err
	}
	at, _ := r.find(folderID + key)
	saved, revision, err := r.known(ctx, doer, at, "")
	if err != nil {
		return Entry{}, err
	}
	if saved.text("name") != name || saved.text("folder") != parent {
		return Entry{}, ErrConflict
	}
	return Entry{ID: at.id, Folder: true, Name: name, ParentID: parentID, Revision: revision}, nil
}

// Update renames or moves a file or folder.
func (r Reader) Update(ctx context.Context, doer Doer, id, revision string, change Change) error {
	at, record, err := r.changing(ctx, doer, id, revision)
	if err != nil {
		return err
	}
	if change.Name == nil && change.ParentID == nil || change.Name != nil && !validName(*change.Name) {
		return ErrInvalid
	}
	parent := ""
	if change.ParentID != nil {
		if parent, err = r.folder(ctx, doer, *change.ParentID); err != nil {
			return err
		}
	}
	if at.collection == FolderCollection {
		if parent != "" {
			if err := r.outside(ctx, doer, at.key, parent); err != nil {
				return err
			}
		}
		if change.Name != nil {
			record["name"] = raw(*change.Name)
		}
		if change.ParentID != nil {
			record.place(parent)
		}
		return r.apply(ctx, doer, at.space, []write{updateOf(at, record)})
	}
	var writes, places []write
	if change.Name != nil {
		record["name"], record["updatedAt"] = raw(*change.Name), now()
		writes = append(writes, updateOf(at, record))
	}
	if change.ParentID != nil {
		if places, err = r.placing(ctx, doer, at.key, parent); err != nil {
			return err
		}
	}
	if at.space == r.space() {
		return r.apply(ctx, doer, at.space, append(writes, places...))
	}
	// The place of a public or shared file is in the private Space. It goes last,
	// so that a refused change moves nothing.
	if err := r.save(ctx, doer, at, revision, writes); err != nil || len(places) == 0 {
		return err
	}
	return r.create(ctx, doer, places)
}

// Replace saves new bytes for a file. dropb.at keeps no older version, so the
// old bytes are gone.
func (r Reader) Replace(ctx context.Context, doer Doer, id, revision, mimeType string, data []byte) error {
	at, record, err := r.changing(ctx, doer, id, revision)
	if err != nil {
		return err
	}
	if at.collection != FileCollection || mimeType != cleanMIMEType(mimeType) {
		return ErrInvalid
	}
	blob, _, err := r.uploadBlob(ctx, doer, mimeType, data)
	if err != nil {
		return err
	}
	// An upload takes a while, so look again for a change made meanwhile.
	if _, _, err := r.known(ctx, doer, at, revision); err != nil {
		return err
	}
	record["blob"], record["updatedAt"] = blob, now()
	// The old picture does not show the new bytes.
	delete(record, "thumbnail")
	return r.save(ctx, doer, at, revision, []write{updateOf(at, record)})
}

// Delete removes a file for good, or an empty folder. A file that is already
// gone counts as deleted.
func (r Reader) Delete(ctx context.Context, doer Doer, id, revision string) error {
	if _, err := r.find(id); err != nil {
		return ErrInvalid
	}
	at, _, err := r.changing(ctx, doer, id, revision)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if at.collection == FolderCollection {
		if err != nil {
			return nil
		}
		// dropb.at moves what a deleted folder held to the top level. Comail does
		// not delete such a folder, so that the member decides about each file.
		if err := r.empty(ctx, doer, at.key); err != nil {
			return err
		}
		return r.apply(ctx, doer, at.space, []write{deleteOf(at)})
	}
	other, lookup := r.elsewhere(ctx, doer, at)
	if lookup != nil {
		return lookup
	}
	if err != nil {
		if other {
			// The member made it private, public or shared after they saw it here.
			return ErrConflict
		}
		return nil
	}
	place := r.placeOf(at.key)
	var places []write
	if !other {
		if _, _, err := r.read(ctx, doer, place); err == nil {
			places = []write{deleteOf(place)}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	switch at.space {
	case r.space():
		return r.apply(ctx, doer, at.space, append([]write{deleteOf(at)}, places...))
	case "":
		err = r.post(ctx, doer, "com.atproto.repo.deleteRecord", map[string]any{"repo": r.DID, "collection": at.collection, "rkey": at.key, "swapRecord": revision})
	default:
		// The Space exists only for this file. If it holds more, leave it.
		page, more, err := r.records(ctx, doer, "com.atproto.space.listRecords", url.Values{"space": {at.space}, "repo": {r.DID}, "excludeValues": {"false"}}, FileCollection, time.Now().Add(listBudget))
		if err != nil {
			return err
		}
		if more || len(page) != 1 {
			return ErrUnknown
		}
		if err := r.post(ctx, doer, "com.atproto.space.deleteSpace", map[string]any{"space": at.space}); err != nil {
			return err
		}
	}
	if err != nil || len(places) == 0 {
		return err
	}
	return r.apply(ctx, doer, r.space(), places)
}

// elsewhere reports whether the same file is also in another place. dropb.at
// keeps the key of a file that it makes private, public or shared, and there is
// one folder place for all of them.
func (r Reader) elsewhere(ctx context.Context, doer Doer, at home) (bool, error) {
	spaces, err := r.sharedSpaces(ctx, doer)
	if err != nil {
		return false, err
	}
	ids := []string{privateID + at.key, publicID + at.key}
	for _, space := range spaces {
		// The key of a shared Space holds the key of its file.
		if strings.Contains(space, at.key) {
			ids = append(ids, sharedID+space+":"+at.key)
		}
	}
	for _, id := range ids {
		if id == at.id {
			continue
		}
		place, err := r.find(id)
		if err != nil {
			continue
		}
		if _, _, err = r.read(ctx, doer, place); err == nil {
			return true, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return false, err
		}
	}
	return false, nil
}

// empty returns ErrNotEmpty if a file or folder is in this folder.
func (r Reader) empty(ctx context.Context, doer Doer, folder string) error {
	stop := time.Now().Add(listBudget)
	for _, collection := range []string{FolderCollection, FolderItemCollection} {
		records, more, err := r.records(ctx, doer, "com.atproto.space.listRecords", url.Values{"space": {r.space()}, "repo": {r.DID}, "excludeValues": {"false"}}, collection, stop)
		if err != nil {
			return err
		}
		if more {
			return ErrUnavailable
		}
		for _, item := range records {
			var value struct {
				Folder json.RawMessage `json:"folder"`
			}
			var parent string
			if json.Unmarshal(item.Value, &value) != nil || value.Folder != nil && json.Unmarshal(value.Folder, &parent) != nil {
				if bytes.Contains(item.Value, []byte(folder)) {
					return ErrUnknown
				}
				continue
			}
			if parent != folder {
				continue
			}
			if collection == FolderItemCollection {
				// The place can be left over from a file that is gone.
				if found, err := r.elsewhere(ctx, doer, home{key: item.Key}); err != nil {
					return err
				} else if !found {
					continue
				}
			}
			return ErrNotEmpty
		}
	}
	return nil
}

func (r Reader) placeOf(key string) home {
	return home{collection: FolderItemCollection, key: key, space: r.space()}
}

func (r Reader) space() string { return spaceuri.Wire(SpaceURI(r.DID)) }

// changing returns the current record, if it is the version the member saw.
func (r Reader) changing(ctx context.Context, doer Doer, id, revision string) (home, fields, error) {
	if !doer.MayChange() {
		return home{}, nil, ErrReadOnly
	}
	at, err := r.find(id)
	if err != nil {
		return home{}, nil, err
	}
	if revision == "" {
		return home{}, nil, ErrInvalid
	}
	record, _, err := r.known(ctx, doer, at, revision)
	return at, record, err
}

// known returns a record that Comail fully understands. With a revision, it
// must also be that version.
func (r Reader) known(ctx context.Context, doer Doer, at home, revision string) (fields, string, error) {
	value, current, err := r.read(ctx, doer, at)
	if err != nil {
		return nil, "", err
	}
	if revision != "" && current != revision {
		return nil, "", ErrConflict
	}
	var record fields
	if json.Unmarshal(value, &record) != nil || !record.understood(at.collection) {
		return nil, "", ErrUnknown
	}
	return record, current, nil
}

// understood checks the fields that dropb.at's schemas name. Comail keeps any
// other field as it is.
func (f fields) understood(collection string) bool {
	var kind string
	if json.Unmarshal(f["$type"], &kind) != nil || kind != collection {
		return false
	}
	if collection == FileCollection {
		if _, ok := parseFile(raw(f)); !ok {
			return false
		}
	}
	for _, name := range []string{"name", "folder", "createdAt", "updatedAt"} {
		var text *string
		if value, set := f[name]; set && (json.Unmarshal(value, &text) != nil || text == nil) {
			return false
		}
	}
	return true
}

func (f fields) text(name string) (value string) {
	_ = json.Unmarshal(f[name], &value)
	return value
}

func (f fields) place(folder string) {
	if folder == "" {
		delete(f, "folder")
		return
	}
	f["folder"] = raw(folder)
}

// folder returns the key of a folder that exists, or "" for the top level.
func (r Reader) folder(ctx context.Context, doer Doer, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	at, err := r.find(id)
	if err != nil || at.collection != FolderCollection {
		return "", ErrNotFound
	}
	_, _, err = r.known(ctx, doer, at, "")
	return at.key, err
}

// outside makes sure that a folder does not move into itself.
func (r Reader) outside(ctx context.Context, doer Doer, folder, parent string) error {
	for range maxFolderDepth {
		if parent == folder {
			return ErrInvalid
		}
		record, _, err := r.known(ctx, doer, home{collection: FolderCollection, key: parent, space: r.space()}, "")
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if parent = recordKey(record.text("folder")); parent == "" {
			return nil
		}
	}
	return ErrInvalid
}

// placing returns the write that puts a file in a folder.
func (r Reader) placing(ctx context.Context, doer Doer, key, folder string) ([]write, error) {
	at := r.placeOf(key)
	record, _, err := r.known(ctx, doer, at, "")
	if errors.Is(err, ErrNotFound) {
		if folder == "" {
			return nil, nil
		}
		return []write{createOf(FolderItemCollection, key, fields{"$type": raw(FolderItemCollection), "folder": raw(folder)})}, nil
	}
	if err != nil {
		return nil, err
	}
	record.place(folder)
	return []write{updateOf(at, record)}, nil
}

// save writes one file record where it is. In the public repository, the change
// fails if anything there changed after Comail read the record. Spaces have no
// such check yet, so Comail reads the record right before it writes.
func (r Reader) save(ctx context.Context, doer Doer, at home, revision string, writes []write) error {
	if at.space != "" || len(writes) == 0 {
		return r.apply(ctx, doer, at.space, writes)
	}
	for index := range writes {
		writes[index].Type = applyPublicWrites + "#update"
	}
	var err error
	// Any new post in the repository refuses the change. The file is still the
	// version that the member saw, or known says no.
	for range 3 {
		var data []byte
		if data, err = r.get(ctx, r.publicDoer(), "com.atproto.sync.getLatestCommit", url.Values{"did": {r.DID}}, maxRecordBytes); err != nil {
			return err
		}
		var commit struct {
			CID string `json:"cid"`
		}
		if json.Unmarshal(data, &commit) != nil || commit.CID == "" {
			return ErrUnavailable
		}
		if _, _, err = r.known(ctx, doer, at, revision); err != nil {
			return err
		}
		err = r.post(ctx, doer, applyPublicWrites, map[string]any{"repo": r.DID, "writes": writes, "swapCommit": commit.CID})
		if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return err
}

// create is apply for new private records. The first one also needs the Space.
func (r Reader) create(ctx context.Context, doer Doer, writes []write) error {
	err := r.apply(ctx, doer, r.space(), writes)
	if !errors.Is(err, errNoSpace) {
		return err
	}
	err = r.post(ctx, doer, "com.atproto.space.createSpace", map[string]any{"spaceType": SpaceType, "skey": SpaceKey, "policy": map[string]string{"$type": PersonalPolicy}})
	if err != nil && !errors.Is(err, errExists) {
		return err
	}
	return r.apply(ctx, doer, r.space(), writes)
}

// apply saves all writes of one Space, or none of them.
func (r Reader) apply(ctx context.Context, doer Doer, space string, writes []write) error {
	if len(writes) == 0 {
		return nil
	}
	err := r.post(ctx, doer, applyWrites, map[string]any{"space": space, "repo": r.DID, "writes": writes})
	if errors.Is(err, errNoRepo) && !errors.Is(err, errNoSpace) {
		// The record went away after Comail read it.
		return ErrConflict
	}
	return err
}

func cidOf(data []byte) (cid.Cid, error) {
	return cid.V1Builder{Codec: cid.Raw, MhType: multihash.SHA2_256}.Sum(data)
}

func (r Reader) uploadBlob(ctx context.Context, doer Doer, mimeType string, data []byte) (json.RawMessage, cid.Cid, error) {
	if len(data) > MaxFileBytes {
		return nil, cid.Undef, ErrTooLarge
	}
	id, err := cidOf(data)
	if err != nil {
		return nil, cid.Undef, ErrUnavailable
	}
	const endpoint = "com.atproto.repo.uploadBlob"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Origin+"/xrpc/"+endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, cid.Undef, ErrUnavailable
	}
	request.Header.Set("Content-Type", mimeType)
	answer, err := r.send(ctx, doer, endpoint, request, maxRecordBytes)
	if err != nil {
		return nil, cid.Undef, err
	}
	var output struct {
		Blob json.RawMessage `json:"blob"`
	}
	if json.Unmarshal(answer, &output) != nil {
		return nil, cid.Undef, ErrUnavailable
	}
	saved, ok := parseFile(raw(fields{"$type": raw(FileCollection), "blob": output.Blob}))
	if !ok || !saved.cid.Equals(id) || saved.size != int64(len(data)) {
		return nil, cid.Undef, fmt.Errorf("%w: the server did not save the same bytes", ErrUnavailable)
	}
	return output.Blob, id, nil
}

func (r Reader) post(ctx context.Context, doer Doer, endpoint string, input any) error {
	body, err := json.Marshal(input)
	if err != nil {
		return ErrInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Origin+"/xrpc/"+endpoint, bytes.NewReader(body))
	if err != nil {
		return ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	_, err = r.send(ctx, doer, endpoint, request, maxRecordBytes)
	return err
}

func validKey(key string) bool {
	_, err := syntax.ParseTID(key)
	return err == nil
}

func validName(name string) bool {
	return name != "" && cleanName(name) == name && strings.TrimSpace(name) == name
}
