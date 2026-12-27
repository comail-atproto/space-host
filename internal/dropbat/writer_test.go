package dropbat

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// change answers like a PDS: all writes of a request, or none.
func (f *fakePDS) change(w http.ResponseWriter, r *http.Request, endpoint string) {
	if f.beforeWrite != nil && endpoint != "com.atproto.repo.uploadBlob" {
		f.beforeWrite()
	}
	body, _ := io.ReadAll(r.Body)
	if r.Header.Get("Authorization") != "test" {
		problem(w, http.StatusUnauthorized, "InvalidToken")
		return
	}
	var input struct {
		Space, Repo, Collection, RKey, SKey, SwapRecord, SwapCommit string
		Policy                                                      map[string]string
		Writes                                                      []struct {
			Type             string `json:"$type"`
			Collection, RKey string
			Value            json.RawMessage
		}
	}
	if endpoint != "com.atproto.repo.uploadBlob" && json.Unmarshal(body, &input) != nil {
		problem(w, http.StatusBadRequest, "InvalidRequest")
		return
	}
	records := f.private
	switch endpoint {
	case "com.atproto.repo.uploadBlob":
		id, _ := cidOf(body)
		if f.blobs == nil {
			f.blobs = map[string]string{}
		}
		f.blobs[id.String()] = string(body)
		_ = json.NewEncoder(w).Encode(map[string]any{"blob": map[string]any{"$type": "blob", "ref": map[string]string{"$link": id.String()}, "mimeType": r.Header.Get("Content-Type"), "size": len(body)}})
		return
	case "com.atproto.space.createSpace":
		if input.SKey != SpaceKey || input.Policy["$type"] != PersonalPolicy {
			problem(w, http.StatusBadRequest, "InvalidRequest")
			return
		}
		f.noSpace = false
		_, _ = w.Write([]byte(`{}`))
		return
	case "com.atproto.space.deleteSpace":
		delete(f.shared, input.Space[strings.LastIndex(input.Space, "/")+1:])
		return
	case "com.atproto.repo.deleteRecord":
		if input.SwapRecord != recordCID([]byte(f.public[input.Collection][input.RKey])) {
			problem(w, http.StatusBadRequest, "InvalidSwap")
			return
		}
		delete(f.public[input.Collection], input.RKey)
		_, _ = w.Write([]byte(`{}`))
		return
	case "com.atproto.repo.applyWrites":
		if records = f.public; input.SwapCommit != "commit"+string(rune('0'+f.commit)) {
			problem(w, http.StatusBadRequest, "InvalidSwap")
			return
		}
		f.commit++
	case applyWrites:
		if f.noSpace {
			problem(w, http.StatusBadRequest, "SpaceNotFound")
			return
		}
		if key := SharedSpaceKey(input.Space, testDID); key != "" {
			records = map[string]map[string]string{FileCollection: f.shared[key]}
		}
	default:
		problem(w, http.StatusNotFound, "MethodNotImplemented")
		return
	}
	for _, write := range input.Writes {
		_, exists := records[write.Collection][write.RKey]
		if creates := strings.HasSuffix(write.Type, "#create"); creates == exists {
			problem(w, http.StatusBadRequest, map[bool]string{true: "RecordAlreadyExists", false: "RecordNotFound"}[creates])
			return
		}
	}
	for _, write := range input.Writes {
		if strings.HasSuffix(write.Type, "#delete") {
			delete(records[write.Collection], write.RKey)
			continue
		}
		if records[write.Collection] == nil {
			records[write.Collection] = map[string]string{}
		}
		records[write.Collection][write.RKey] = string(write.Value)
	}
	_, _ = w.Write([]byte(`{}`))
}

var member = signedDoer{changes: true}

func emptyPDS() *fakePDS {
	return &fakePDS{private: map[string]map[string]string{}, public: map[string]map[string]string{FileCollection: {}}, shared: map[string]map[string]string{}}
}

func listed(t *testing.T, r Reader, id string) Entry {
	t.Helper()
	inventory, err := r.List(t.Context(), member, true)
	if err != nil || !inventory.Changes {
		t.Fatal(inventory, err)
	}
	return byID(inventory.Entries)[id]
}

func pointer(value string) *string { return &value }

func TestFirstUploadMakesTheSpaceAndFollowsTheSchemas(t *testing.T) {
	pds := emptyPDS()
	pds.noSpace = true
	reader := testReader(t, pds)
	folder, err := reader.CreateFolder(t.Context(), member, "3maaaaaaaaa22", "Taxes & <more>", "")
	if err != nil || folder.ID != "folder:3maaaaaaaaa22" || folder.Revision == "" {
		t.Fatal(folder, err)
	}
	for range 2 { // A second try after a lost answer changes nothing.
		file, err := reader.Upload(t.Context(), member, "3maaaaaaaab22", "naïve.txt", "text/plain", folder.ID, []byte("hello"))
		if err != nil || file.ID != "private:3maaaaaaaab22" || file.ParentID != folder.ID || file.Size != 5 {
			t.Fatal(file, err)
		}
		if again, err := reader.CreateFolder(t.Context(), member, "3maaaaaaaaa22", "Taxes & <more>", ""); err != nil || again.Revision != folder.Revision {
			t.Fatal(again, err)
		}
	}
	var record map[string]any
	if json.Unmarshal([]byte(pds.private[FileCollection]["3maaaaaaaab22"]), &record) != nil || len(record) != 4 || record["$type"] != FileCollection || record["name"] != "naïve.txt" {
		t.Fatal(record)
	}
	if created, err := syntax.ParseDatetime(record["createdAt"].(string)); err != nil || time.Since(created.Time()) > time.Minute {
		t.Fatal("time", created, err)
	}
	if got := pds.private[FolderItemCollection]["3maaaaaaaab22"]; got != `{"$type":"at.dropb.folderItem","folder":"3maaaaaaaaa22"}` {
		t.Fatal(got)
	}
	if _, err := reader.Upload(t.Context(), member, "3maaaaaaaab22", "other.txt", "text/plain", "", []byte("hello")); !errors.Is(err, ErrConflict) {
		t.Fatal("a used key was taken again", err)
	}
	if _, err := reader.Upload(t.Context(), member, "3maaaaaaaab22", "naïve.txt", "text/plain", "", []byte("hello")); !errors.Is(err, ErrConflict) {
		t.Fatal("answered with a folder that the file is not in", err)
	}
	for name, err := range map[string]error{
		"no permission": second(reader.Upload(t.Context(), signedDoer{}, "3maaaaaaaac22", "a", "text/plain", "", nil)),
		"slash":         second(reader.Upload(t.Context(), member, "3maaaaaaaac22", "a/b", "text/plain", "", nil)),
		"key":           second(reader.Upload(t.Context(), member, "self", "a", "text/plain", "", nil)),
		"type":          second(reader.Upload(t.Context(), member, "3maaaaaaaac22", "a", "Text", "", nil)),
		"lost folder":   second(reader.Upload(t.Context(), member, "3maaaaaaaac22", "a", "text/plain", "folder:gone", nil)),
		"large":         second(reader.Upload(t.Context(), member, "3maaaaaaaac22", "a", "text/plain", "", make([]byte, MaxFileBytes+1))),
	} {
		if err == nil {
			t.Fatal(name, "was accepted")
		}
	}
	if len(pds.private[FileCollection]) != 1 {
		t.Fatal("a refused upload was saved")
	}
}

func second(_ Entry, err error) error { return err }

func TestChangesKeepUnknownFieldsAndNewerVersions(t *testing.T) {
	pds := emptyPDS()
	reader := testReader(t, pds)
	withMore := strings.Replace(fileRecord(t, "plan.txt", "old"), `"blob"`, `"later":{"n":9007199254740993},"thumbnail":{"$type":"blob"},"blob"`, 1)
	pds.private = map[string]map[string]string{FileCollection: {"3maaaaaaaaa22": withMore},
		FolderCollection:     {"trips": `{"$type":"at.dropb.folder","name":"Trips","color":"red"}`, "inner": `{"$type":"at.dropb.folder","name":"Inner","folder":"trips"}`},
		FolderItemCollection: {"3maaaaaaaaa22": `{"$type":"at.dropb.folderItem","folder":"trips","pinned":true}`}}
	pds.public[FileCollection]["3maaaaaaaab22"] = withMore
	pds.shared["3maaaaaaaac22-secret"] = map[string]string{"3maaaaaaaac22": withMore}
	for _, id := range []string{"private:3maaaaaaaaa22", "public:3maaaaaaaab22", "shared:3maaaaaaaac22-secret:3maaaaaaaac22"} {
		before := listed(t, reader, id)
		if before.Shared != strings.HasPrefix(id, "shared:") || before.Public != IsPublicID(id) {
			t.Fatal(before)
		}
		if err := reader.Update(t.Context(), member, id, before.Revision, Change{Name: pointer("new " + id[:6]), ParentID: pointer("folder:inner")}); err != nil {
			t.Fatal(id, err)
		}
		for name, err := range map[string]error{
			"rename":  reader.Update(t.Context(), member, id, before.Revision, Change{Name: pointer("lost")}),
			"replace": reader.Replace(t.Context(), member, id, before.Revision, "text/plain", []byte("lost")),
			"delete":  reader.Delete(t.Context(), member, id, before.Revision),
		} {
			if !errors.Is(err, ErrConflict) {
				t.Fatal(id, name, "over a newer version:", err)
			}
		}
		after := listed(t, reader, id)
		if after.Name != "new "+id[:6] || after.ParentID != "folder:inner" {
			t.Fatal(after)
		}
		if err := reader.Replace(t.Context(), member, id, after.Revision, "text/csv", []byte("a,b")); err != nil {
			t.Fatal(id, err)
		}
		at, _ := reader.find(id)
		saved, _, err := reader.read(t.Context(), member, at)
		if err != nil || !strings.Contains(string(saved), "9007199254740993") || !strings.Contains(string(saved), `"updatedAt"`) || strings.Contains(string(saved), "thumbnail") || !strings.Contains(string(saved), "text/csv") {
			t.Fatal(id, string(saved), err)
		}
		if _, data, err := reader.Download(t.Context(), member, id); err != nil || string(data) != "a,b" {
			t.Fatal(id, string(data), err)
		}
		if err := reader.Update(t.Context(), member, id, listed(t, reader, id).Revision, Change{ParentID: pointer("")}); err != nil || listed(t, reader, id).ParentID != "" {
			t.Fatal(id, "to the top", err)
		}
	}
	if got := pds.private[FolderItemCollection]["3maaaaaaaaa22"]; got != `{"$type":"at.dropb.folderItem","pinned":true}` {
		t.Fatal(got)
	}
	trips := listed(t, reader, "folder:trips")
	if err := reader.Update(t.Context(), member, trips.ID, trips.Revision, Change{ParentID: pointer("folder:inner")}); !errors.Is(err, ErrInvalid) {
		t.Fatal("a folder moved into itself", err)
	}
	if err := reader.Update(t.Context(), member, trips.ID, trips.Revision, Change{Name: pointer("Travel")}); err != nil || !strings.Contains(pds.private[FolderCollection]["trips"], `"color":"red"`) {
		t.Fatal(pds.private[FolderCollection]["trips"], err)
	}
}

func TestAChangeMadeMeanwhileIsKept(t *testing.T) {
	pds := emptyPDS()
	reader := testReader(t, pds)
	pds.public[FileCollection]["3maaaaaaaaa22"] = fileRecord(t, "plan.txt", "old")
	public := listed(t, reader, "public:3maaaaaaaaa22")
	pds.private[FolderCollection] = map[string]string{"trips": `{"$type":"at.dropb.folder"}`}
	pds.beforeWrite = func() { pds.commit++ }
	if err := reader.Update(t.Context(), member, public.ID, public.Revision, Change{Name: pointer("lost"), ParentID: pointer("folder:trips")}); !errors.Is(err, ErrConflict) || len(pds.private[FolderItemCollection]) != 0 {
		t.Fatal("a refused change moved the file", err)
	}
	// One new post in the repository is no change of this file.
	once := true
	pds.beforeWrite = func() {
		if once {
			once = false
			pds.commit++
		}
	}
	if err := reader.Update(t.Context(), member, public.ID, public.Revision, Change{Name: pointer("new")}); err != nil || listed(t, reader, public.ID).Name != "new" {
		t.Fatal(err)
	}
	pds.private[FileCollection] = map[string]string{"3maaaaaaaab22": fileRecord(t, "gone.txt", "old")}
	private := listed(t, reader, "private:3maaaaaaaab22")
	pds.beforeWrite = func() { delete(pds.private[FileCollection], "3maaaaaaaab22") }
	if err := reader.Update(t.Context(), member, private.ID, private.Revision, Change{Name: pointer("back")}); !errors.Is(err, ErrConflict) || len(pds.private[FileCollection]) != 0 {
		t.Fatal("a deleted file came back", err)
	}
}

func TestUnknownRecordsAreNeverChanged(t *testing.T) {
	pds := emptyPDS()
	reader := testReader(t, pds)
	good := fileRecord(t, "a.txt", "a")
	for name, value := range map[string]string{
		"other type": strings.Replace(good, "at.dropb.file", "at.dropb.file2", 1),
		"blob":       `{"$type":"at.dropb.file","blob":"later format"}`,
		"name":       strings.Replace(good, `"a.txt"`, `{"en":"a.txt"}`, 1),
		"time":       strings.Replace(good, `"2026-12-20T10:00:00.000Z"`, `7`, 1),
	} {
		pds.private[FileCollection] = map[string]string{"3maaaaaaaaa22": value}
		revision := recordCID([]byte(value))
		for _, err := range []error{
			reader.Update(t.Context(), member, "private:3maaaaaaaaa22", revision, Change{Name: pointer("b")}),
			reader.Replace(t.Context(), member, "private:3maaaaaaaaa22", revision, "text/plain", nil),
			reader.Delete(t.Context(), member, "private:3maaaaaaaaa22", revision),
		} {
			if !errors.Is(err, ErrUnknown) {
				t.Fatal(name, err)
			}
		}
		if pds.private[FileCollection]["3maaaaaaaaa22"] != value {
			t.Fatal(name, "changed")
		}
	}
}

func TestDelete(t *testing.T) {
	pds := emptyPDS()
	reader := testReader(t, pds)
	record := fileRecord(t, "a.txt", "a")
	pds.private = map[string]map[string]string{FileCollection: {"3maaaaaaaaa22": record}, FolderCollection: {"trips": `{"$type":"at.dropb.folder"}`}, FolderItemCollection: {
		"3maaaaaaaaa22": `{"$type":"at.dropb.folderItem","folder":"trips"}`, "3maaaaaaaab22": `{"$type":"at.dropb.folderItem","folder":"trips"}`, "3maaaaaaaac22": `{"$type":"at.dropb.folderItem"}`, "3mzzzzzzzzz22": `{"$type":"at.dropb.folderItem","folder":"trips"}`}}
	pds.public[FileCollection]["3maaaaaaaab22"] = record
	pds.shared["3maaaaaaaac22-secret"] = map[string]string{"3maaaaaaaac22": record}
	pds.shared["two"] = map[string]string{"3maaaaaaaad22": record, "3maaaaaaaae22": record}
	trips := listed(t, reader, "folder:trips")
	if err := reader.Delete(t.Context(), member, trips.ID, trips.Revision); !errors.Is(err, ErrNotEmpty) {
		t.Fatal("folder with files", err)
	}
	for _, id := range []string{"private:3maaaaaaaaa22", "public:3maaaaaaaab22", "shared:3maaaaaaaac22-secret:3maaaaaaaac22"} {
		revision := listed(t, reader, id).Revision
		if err := reader.Delete(t.Context(), member, id, ""); !errors.Is(err, ErrInvalid) {
			t.Fatal("delete without a version", err)
		}
		for range 2 {
			if err := reader.Delete(t.Context(), member, id, revision); err != nil {
				t.Fatal(id, err)
			}
		}
		if listed(t, reader, id).ID != "" {
			t.Fatal(id, "is still there")
		}
	}
	if len(pds.private[FolderItemCollection]) != 1 || len(pds.shared) != 1 {
		t.Fatal(pds.private[FolderItemCollection], pds.shared)
	}
	both := listed(t, reader, "shared:two:3maaaaaaaad22")
	if err := reader.Delete(t.Context(), member, both.ID, both.Revision); !errors.Is(err, ErrUnknown) || len(pds.shared) != 1 {
		t.Fatal("a Space with two files was deleted", err)
	}
	if err := reader.Delete(t.Context(), member, trips.ID, trips.Revision); err != nil || len(pds.private[FolderCollection]) != 0 {
		t.Fatal("empty folder", err)
	}
}

func TestDeleteSaysNoWhenTheFileOnlyMoved(t *testing.T) {
	pds := emptyPDS()
	reader := testReader(t, pds)
	const key = "3maaaaaaaaa22"
	record := fileRecord(t, "a.txt", "a")
	place := `{"$type":"at.dropb.folderItem","folder":"trips"}`
	revision := recordCID([]byte(record))
	for _, move := range []func(){
		func() { pds.public[FileCollection][key] = record },
		func() { pds.shared[key+"-secret"] = map[string]string{key: record} },
	} {
		pds.private, pds.public, pds.shared = map[string]map[string]string{FileCollection: {}, FolderItemCollection: {key: place}}, map[string]map[string]string{FileCollection: {}}, map[string]map[string]string{}
		move()
		if err := reader.Delete(t.Context(), member, "private:"+key, revision); !errors.Is(err, ErrConflict) {
			t.Fatal("a file that still exists counts as deleted", err)
		}
		// The place stays while another copy of the file uses it.
		pds.private[FileCollection][key] = record
		if err := reader.Delete(t.Context(), member, "private:"+key, revision); err != nil || len(pds.private[FileCollection]) != 0 || pds.private[FolderItemCollection][key] != place {
			t.Fatal(pds.private, err)
		}
	}
	for _, id := range []string{"bogus", "shared:x", "private:"} {
		if err := reader.Delete(t.Context(), member, id, revision); !errors.Is(err, ErrInvalid) {
			t.Fatal(id, err)
		}
	}
}

func TestAnEmptyFolderCanGoWhileOtherRecordsAreUnreadable(t *testing.T) {
	pds := emptyPDS()
	reader := testReader(t, pds)
	pds.private = map[string]map[string]string{FileCollection: {"3maaaaaaaaa22": `{"$type":"later"}`}, FolderCollection: {
		"trips": `{"$type":"at.dropb.folder","name":"Trips"}`, "odd": `{"$type":"at.dropb.folder","folder":{"other":1}}`, "inner": `{"$type":"at.dropb.folder","folder":"trips"}`}}
	trips := listed(t, reader, "folder:trips")
	if err := reader.Delete(t.Context(), member, trips.ID, trips.Revision); !errors.Is(err, ErrNotEmpty) {
		t.Fatal("folder with a folder", err)
	}
	pds.private[FolderCollection]["inner"] = `{"$type":"at.dropb.folder","folder":["trips"]}`
	if err := reader.Delete(t.Context(), member, trips.ID, trips.Revision); !errors.Is(err, ErrUnknown) {
		t.Fatal("folder that a new format may use", err)
	}
	delete(pds.private[FolderCollection], "inner")
	if err := reader.Delete(t.Context(), member, trips.ID, trips.Revision); err != nil {
		t.Fatal(err)
	}
}

func TestReadOnlyMembersSeeNoSharedFilesOrRevisions(t *testing.T) {
	pds := emptyPDS()
	reader := testReader(t, pds)
	pds.private[FileCollection] = map[string]string{"3maaaaaaaaa22": fileRecord(t, "a.txt", "a")}
	pds.shared["x"] = map[string]string{"3maaaaaaaab22": fileRecord(t, "b.txt", "b")}
	for _, test := range []struct{ asked, allowed bool }{{false, true}, {true, false}, {false, false}} {
		inventory, err := reader.List(t.Context(), signedDoer{changes: test.allowed}, test.asked)
		if err != nil || inventory.Changes || len(inventory.Entries) != 1 || inventory.Entries[0].Revision != "" {
			t.Fatal(test, inventory, err)
		}
	}
}
