package dropbat

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

const (
	testDID   = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	testSpace = "at:space/" + testDID + "/at.dropb.privateFiles/self"
)

func recordCID(value []byte) string { return fmt.Sprintf("%x", sha256.Sum256(value)) }

func blobCID(t *testing.T, data string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(data))
	hash, err := multihash.Encode(digest[:], multihash.SHA2_256)
	if err != nil {
		t.Fatal(err)
	}
	return cid.NewCidV1(cid.Raw, hash).String()
}

func fileRecord(t *testing.T, name, data string) string {
	t.Helper()
	encoded, _ := json.Marshal(name)
	return fmt.Sprintf(`{"$type":"at.dropb.file","name":%s,"createdAt":"2026-12-20T10:00:00.000Z","blob":{"$type":"blob","ref":{"$link":%q},"mimeType":"text/plain","size":%d}}`, encoded, blobCID(t, data), len(data))
}

// fakePDS answers like a PDS: public records by URI, Space records by parts.
type fakePDS struct {
	private, public map[string]map[string]string
	shared          map[string]map[string]string // by Space key, files only
	noSpace         bool
	commit          int
	beforeWrite     func()
	blobs           map[string]string
	fail            map[string]func(http.ResponseWriter)
	pageSize        int
	requests        []string
}

func (f *fakePDS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	endpoint, query := strings.TrimPrefix(r.URL.Path, "/xrpc/"), r.URL.Query()
	if fail := f.fail[endpoint]; fail != nil {
		fail(w)
		return
	}
	if r.Method == http.MethodPost {
		f.change(w, r, endpoint)
		return
	}
	private := strings.HasPrefix(endpoint, "com.atproto.space.")
	shared, isShared := f.shared[strings.TrimPrefix(query.Get("space"), "at:space/"+testDID+"/at.dropb.sharedFiles/")]
	if SharedSpaceKey(query.Get("space"), testDID) != "" && !isShared {
		problem(w, http.StatusBadRequest, "SpaceNotFound")
		return
	}
	if private && (r.Header.Get("Authorization") != "test" || endpoint != "com.atproto.space.listSpaces" && !isShared && query.Get("space") != testSpace) || !private && r.Header.Get("Authorization") != "" {
		problem(w, http.StatusUnauthorized, "InvalidToken")
		return
	}
	if private && f.noSpace {
		problem(w, http.StatusBadRequest, "SpaceNotFound")
		return
	}
	records := f.public
	if private {
		records = f.private
	}
	if isShared {
		records = map[string]map[string]string{FileCollection: shared}
	}
	switch endpoint {
	case "com.atproto.space.listSpaces":
		spaces := []map[string]string{}
		for key := range f.shared {
			spaces = append(spaces, map[string]string{"space": "at:space/" + testDID + "/at.dropb.sharedFiles/" + key})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"spaces": spaces})
	case "com.atproto.sync.getLatestCommit":
		_ = json.NewEncoder(w).Encode(map[string]string{"cid": fmt.Sprint("commit", f.commit), "rev": fmt.Sprint("rev", f.commit)})
	case "com.atproto.space.getLatestCommit":
		_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]any{"rev": recordCID(fmt.Append(nil, f.private)), "mac": len(f.requests)}})
	case "com.atproto.space.listRecords", "com.atproto.repo.listRecords":
		collection := query.Get("collection")
		var keys []string
		for key := range records[collection] {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		output := map[string]any{}
		if f.pageSize > 0 {
			start := 0
			_, _ = fmt.Sscanf(query.Get("cursor"), "c%d", &start)
			end := min(start+f.pageSize, len(keys))
			if end < len(keys) {
				output["cursor"] = fmt.Sprintf("c%d", end)
			}
			keys = keys[start:end]
		}
		list := []map[string]any{}
		for _, key := range keys {
			value := json.RawMessage(records[collection][key])
			if private {
				list = append(list, map[string]any{"collection": collection, "rkey": key, "cid": recordCID(value), "value": value})
			} else {
				list = append(list, map[string]any{"uri": "at://" + testDID + "/" + collection + "/" + key, "cid": recordCID(value), "value": value})
			}
		}
		output["records"] = list
		_ = json.NewEncoder(w).Encode(output)
	case "com.atproto.space.getRecord", "com.atproto.repo.getRecord":
		value, ok := records[query.Get("collection")][query.Get("rkey")]
		if !ok {
			problem(w, http.StatusBadRequest, "RecordNotFound")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cid": recordCID([]byte(value)), "value": json.RawMessage(value)})
	case "com.atproto.space.getBlob", "com.atproto.sync.getBlob":
		data, ok := f.blobs[query.Get("cid")]
		if !ok {
			problem(w, http.StatusBadRequest, "BlobNotFound")
			return
		}
		_, _ = w.Write([]byte(data))
	default:
		problem(w, http.StatusNotFound, "MethodNotImplemented")
	}
}

func problem(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

type signedDoer struct{ changes bool }

func (d signedDoer) MayChange() bool { return d.changes }

func (signedDoer) Do(_ context.Context, request *http.Request, _ string) (*http.Response, error) {
	request.Header.Set("Authorization", "test")
	return http.DefaultClient.Do(request)
}

func testReader(t *testing.T, pds *fakePDS) Reader {
	t.Helper()
	server := httptest.NewServer(pds)
	t.Cleanup(server.Close)
	return Reader{DID: testDID, Origin: server.URL, Public: server.Client()}
}

func byID(entries []Entry) map[string]Entry {
	found := map[string]Entry{}
	for _, entry := range entries {
		found[entry.ID] = entry
	}
	return found
}

func TestListJoinsPrivatePublicAndFolders(t *testing.T) {
	pds := &fakePDS{pageSize: 1, private: map[string]map[string]string{
		FileCollection: {"3aaaaaaaaaaa2": fileRecord(t, "plan.txt", "private plan"), "3aaaaaaaaaab2": fileRecord(t, "moved.txt", "private copy")},
		FolderCollection: {
			"trips":  `{"$type":"at.dropb.folder","name":"Trips"}`,
			"lisbon": `{"$type":"at.dropb.folder","name":"Lisbon","folder":"trips"}`,
		},
		FolderItemCollection: {
			"3aaaaaaaaaaa2": `{"$type":"at.dropb.folderItem","folder":"lisbon"}`,
			"3aaaaaaaaaac2": `{"$type":"at.dropb.folderItem","folder":"trips"}`,
			"3aaaaaaaaaab2": `{"$type":"at.dropb.folderItem"}`,
		},
	}, public: map[string]map[string]string{FileCollection: {
		"3aaaaaaaaaab2": fileRecord(t, "moved.txt", "public copy"),
		"3aaaaaaaaaac2": fileRecord(t, "map.txt", "public map"),
	}}}
	inventory, err := testReader(t, pds).List(t.Context(), signedDoer{}, false)
	if err != nil || !inventory.Connected || inventory.Skipped != 0 || inventory.Truncated || len(inventory.Entries) != 5 {
		t.Fatalf("inventory: %+v %v", inventory, err)
	}
	entries := byID(inventory.Entries)
	if entries["folder:lisbon"].ParentID != "folder:trips" || entries["private:3aaaaaaaaaaa2"].ParentID != "folder:lisbon" ||
		entries["public:3aaaaaaaaaac2"].ParentID != "folder:trips" || !entries["public:3aaaaaaaaaac2"].Public || entries["private:3aaaaaaaaaab2"].ParentID != "" {
		t.Fatalf("wrong places: %+v", inventory.Entries)
	}
	if _, twice := entries["public:3aaaaaaaaaab2"]; twice {
		t.Fatal("a file that moved is listed twice")
	}
	for _, request := range pds.requests {
		if !strings.HasPrefix(request, "GET ") {
			t.Fatal("reader wrote to the PDS:", request)
		}
	}
}

func TestUnknownRecordsAreLeftOut(t *testing.T) {
	good := fileRecord(t, "good.txt", "good")
	entries, skipped := arrange([]record{
		{Collection: FileCollection, Key: "a", Value: json.RawMessage(good)},
		{Collection: FileCollection, Key: "b", Value: json.RawMessage(strings.Replace(good, "at.dropb.file", "at.dropb.other", 1))},
		{Collection: FileCollection, Key: "c", Value: json.RawMessage(`{"$type":"at.dropb.file","blob":"later format"}`)},
		{Collection: FileCollection, Key: "d", Value: json.RawMessage(`{"$type":"at.dropb.file","blob":{"$type":"blob","ref":{"$link":"not a cid"},"size":1}}`)},
		{Collection: FileCollection, Key: "e", Value: json.RawMessage(`[]`)},
		{Collection: FolderCollection, Key: "f", Value: json.RawMessage(`null`)},
		{Collection: FolderItemCollection, Key: "a", Value: json.RawMessage(`{"$type":"at.dropb.folderItem","folder":7}`)},
	}, nil, nil)
	if skipped != 5 || len(entries) != 1 || entries[0].Name != "good.txt" || entries[0].ParentID != "" {
		t.Fatalf("entries %+v skipped %d", entries, skipped)
	}
}

func TestFolderLoopsAndLostParentsGoToTheTop(t *testing.T) {
	folder := func(key, parent string) record {
		return record{Collection: FolderCollection, Key: key, Value: json.RawMessage(fmt.Sprintf(`{"$type":"at.dropb.folder","name":%q,"folder":%q}`, key, parent))}
	}
	entries, skipped := arrange([]record{folder("a", "b"), folder("b", "a"), folder("self", "self"), folder("lost", "gone"), folder("child", "lost")}, nil, nil)
	found := byID(entries)
	if skipped != 0 || len(entries) != 5 || found["folder:child"].ParentID != "folder:lost" {
		t.Fatalf("%+v", entries)
	}
	for _, key := range []string{"a", "b", "self", "lost"} {
		if found["folder:"+key].ParentID != "" {
			t.Fatalf("%s is not at the top: %+v", key, entries)
		}
	}
	// A folder below a loop must still lead to the top.
	entries, _ = arrange([]record{folder("a", "b"), folder("b", "a"), folder("under", "a")}, nil, nil)
	for _, entry := range entries {
		seen := map[string]bool{}
		for id := entry.ID; id != ""; id = byID(entries)[id].ParentID {
			if seen[id] {
				t.Fatal("a loop survived")
			}
			seen[id] = true
		}
	}
}

func TestNamesAreSafeAndUnique(t *testing.T) {
	for raw, want := range map[any]string{
		"../../etc/passwd": "..-..-etc-passwd", "": "Untitled", "..": "Untitled", nil: "Untitled", 7: "Untitled",
		"in\u202egpj.exe": "ingpj.exe", "a\x00b\nc": "abc", `C:\x`: "C:-x",
		strings.Repeat("é", 200) + ".pdf": strings.Repeat("é", 125) + ".pdf",
	} {
		if got := cleanName(raw); got != want {
			t.Fatalf("%q became %q, want %q", raw, got, want)
		}
	}
	used := map[string]int{}
	if freeName(used, "", "a.txt") != "a.txt" || freeName(used, "", "A.txt") != "A (2).txt" || freeName(used, "", "a.txt") != "a (3).txt" || freeName(used, "folder:x", "a.txt") != "a.txt" || freeName(used, "", ".env") != ".env" || freeName(used, "", ".env") != ".env (2)" {
		t.Fatal("repeated names were not numbered")
	}
	long := strings.Repeat("a", 251) + ".txt"
	if freeName(used, "", long); len(freeName(used, "", long)) > maxNameBytes {
		t.Fatal("numbered name is too long")
	}
	for raw, want := range map[string]string{"Text/HTML; charset=utf-8": "text/html", "": defaultMIMEType, "inode/directory": defaultMIMEType, "a/b\r\nX: y": defaultMIMEType} {
		if got := cleanMIMEType(raw); got != want {
			t.Fatalf("type %q became %q", raw, got)
		}
	}
}

func TestDownloadChecksTheBytes(t *testing.T) {
	const data = "hello from dropb.at"
	record := fileRecord(t, "hello.txt", data)
	pds := &fakePDS{private: map[string]map[string]string{FileCollection: {"3aaaaaaaaaaa2": record}}, public: map[string]map[string]string{FileCollection: {"3aaaaaaaaaac2": record}},
		blobs: map[string]string{blobCID(t, data): data}}
	reader := testReader(t, pds)
	for _, id := range []string{"private:3aaaaaaaaaaa2", "public:3aaaaaaaaaac2"} {
		entry, got, err := reader.Download(t.Context(), signedDoer{}, id)
		if err != nil || string(got) != data || entry.Name != "hello.txt" || entry.Public != IsPublicID(id) {
			t.Fatalf("%s: %+v %q %v", id, entry, got, err)
		}
	}
	if _, _, err := reader.Download(t.Context(), nil, "private:3aaaaaaaaaaa2"); !errors.Is(err, ErrNotConnected) {
		t.Fatal("private download without a permission:", err)
	}
	for _, id := range []string{"private:gone", "folder:3aaaaaaaaaaa2", "3aaaaaaaaaaa2", "private:../x", ""} {
		if _, _, err := reader.Download(t.Context(), signedDoer{}, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	pds.blobs[blobCID(t, data)] = "HELLO from dropb.at"
	if _, got, err := reader.Download(t.Context(), signedDoer{}, "private:3aaaaaaaaaaa2"); !errors.Is(err, ErrUnavailable) || got != nil {
		t.Fatal("changed bytes were accepted", err)
	}
	pds.private[FileCollection]["big"] = strings.Replace(record, fmt.Sprintf(`"size":%d`, len(data)), fmt.Sprintf(`"size":%d`, MaxFileBytes+1), 1)
	if _, _, err := reader.Download(t.Context(), signedDoer{}, "private:big"); !errors.Is(err, ErrTooLarge) {
		t.Fatal("large file:", err)
	}
}

func TestPDSAnswers(t *testing.T) {
	const list = "com.atproto.space.listRecords"
	pds := &fakePDS{fail: map[string]func(http.ResponseWriter){}}
	reader := testReader(t, pds)
	for name, test := range map[string]struct {
		answer func(http.ResponseWriter)
		want   error
	}{
		"no dropb.at yet": {func(w http.ResponseWriter) { problem(w, http.StatusBadRequest, "RepoNotFound") }, nil},
		"no space yet":    {func(w http.ResponseWriter) { problem(w, http.StatusBadRequest, "SpaceNotFound") }, nil},
		"scope refused":   {func(w http.ResponseWriter) { problem(w, http.StatusForbidden, "ScopeMissingError") }, ErrNotConnected},
		"server problem":  {func(w http.ResponseWriter) { problem(w, http.StatusBadGateway, "") }, ErrUnavailable},
		"not JSON":        {func(w http.ResponseWriter) { _, _ = w.Write([]byte("<html>")) }, ErrUnavailable},
		"other records":   {func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"records":[{"collection":"x.y.z","rkey":"a"}]}`)) }, ErrUnavailable},
		"same cursor":     {func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"records":[],"cursor":"again"}`)) }, ErrUnavailable},
	} {
		pds.fail[list] = test.answer
		inventory, err := reader.List(t.Context(), signedDoer{}, false)
		if !errors.Is(err, test.want) || test.want == nil && (err != nil || !inventory.Connected || len(inventory.Entries) != 0) {
			t.Fatalf("%s: %+v %v", name, inventory, err)
		}
	}
	pds.fail[list] = func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
	}
	if _, err := reader.List(t.Context(), signedDoer{}, false); repository.RateLimit(err) == nil {
		t.Fatal("rate limit was lost:", err)
	}
	if err := reader.Check(t.Context(), signedDoer{}); repository.RateLimit(err) == nil {
		t.Fatal("check ignored the PDS answer:", err)
	}
	delete(pds.fail, list)
	if err := reader.Check(t.Context(), signedDoer{}); err != nil {
		t.Fatal(err)
	}
}

func TestNumberedNamesStayShortAndQuick(t *testing.T) {
	used := map[string]int{}
	dotted := cleanName("1. " + strings.Repeat("a", 300))
	for number := range 3 {
		if name := freeName(used, "", dotted); len(name) > maxNameBytes || number > 0 && !strings.HasSuffix(name, fmt.Sprintf(" (%d)", number+1)) {
			t.Fatal(len(name), name)
		}
	}
	if freeName(used, "", "b (2)") != "b (2)" || freeName(used, "", "b") != "b" || freeName(used, "", "b") != "b (3)" {
		t.Fatal("a member's own numbered name was reused")
	}
	started := time.Now()
	for range 4 * maxRecords {
		freeName(used, "", "Untitled")
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatal("repeated names took", took)
	}
}

func TestSlowDrivesShowTheirFirstPart(t *testing.T) {
	budget := listBudget
	t.Cleanup(func() { listBudget = budget })
	listBudget = 0
	value := fileRecord(t, "a.txt", "a")
	files := map[string]string{"k1": value, "k2": value}
	inventory, err := testReader(t, &fakePDS{pageSize: 1, private: map[string]map[string]string{FileCollection: files}}).List(t.Context(), signedDoer{}, false)
	if err != nil || !inventory.Connected || !inventory.Truncated || len(inventory.Entries) != 1 {
		t.Fatalf("%+v %v", inventory, err)
	}
}

func TestVeryLargeDrivesAreCut(t *testing.T) {
	files := map[string]string{}
	value := fileRecord(t, "a.txt", "a")
	for i := range maxRecords + 150 {
		files[fmt.Sprintf("k%05d", i)] = value
	}
	inventory, err := testReader(t, &fakePDS{pageSize: 100, public: map[string]map[string]string{FileCollection: files}}).List(t.Context(), signedDoer{}, false)
	if err != nil || !inventory.Truncated || len(inventory.Entries) != maxRecords {
		t.Fatal(len(inventory.Entries), inventory.Truncated, err)
	}
}
