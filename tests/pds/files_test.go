//go:build pdslab

package pds

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	cidlib "github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

func (s *service) files(m member, method, route string, input, output any) error {
	return s.asInbox(m, "files", fileauthority.PersonalSpaceType, "private", officialspaces.FilePersonalPinnedEpoch, fileapi.FilesAudience,
		method, "/files/api/v1/"+route, nil, input, output)
}

// put saves a new file, or a new version when file has an ID. Without data, the
// new version keeps the content.
func (s *service) put(m member, file fileauthority.File, data []byte) (fileauthority.File, error) {
	parents, keep := []string{}, file.FileID != "" && data == nil
	if file.FileID == "" {
		file.FileID = fileauthority.StableFileID(m.did, rand.Text())
	} else {
		parents = append(parents, file.RevisionID)
	}
	input := map[string]any{
		"fileId": file.FileID, "operationId": fileauthority.StableOperationID(file.FileID, rand.Text()), "name": file.Name, "mimeType": file.MIMEType,
		"bytes": append([]byte{}, data...), "parents": parents,
	}
	if keep {
		delete(input, "bytes")
	}
	if file.ParentID != "" {
		input["parentId"] = file.ParentID
	}
	var saved fileauthority.File
	return saved, s.files(m, http.MethodPost, "put", input, &saved)
}

func (s *service) tombstone(m member, file fileauthority.File) error {
	return s.files(m, http.MethodPost, "tombstone", map[string]any{
		"fileId": file.FileID, "operationId": fileauthority.StableOperationID(file.FileID, rand.Text()), "expectedHeads": []string{file.RevisionID},
	}, nil)
}

// wantFiles checks that the member has exactly these files and that each one
// opens with its own bytes. Folders have the content "/".
func (s *service) wantFiles(t *testing.T, m member, want map[string]string) {
	t.Helper()
	var inventory fileapi.Inventory
	if err := s.files(m, http.MethodGet, "inventory", nil, &inventory); err != nil {
		t.Fatal(err)
	}
	if len(inventory.Files) != len(want) {
		t.Fatalf("the member sees %d files, want %d", len(inventory.Files), len(want))
	}
	for _, file := range inventory.Files {
		content, known := want[file.Name]
		if !known {
			t.Fatalf("unexpected file %q", file.Name)
		}
		if file.MIMEType == fileauthority.DirectoryMIMEType {
			if content != "/" {
				t.Fatalf("%q is a folder", file.Name)
			}
			continue
		}
		var data []byte
		if err := s.files(m, http.MethodPost, "download", map[string]any{"fileId": file.FileID, "revisionId": file.RevisionID}, &data); err != nil || string(data) != content {
			t.Fatalf("%q does not open as it was saved: %v (%d bytes)", file.Name, err, len(data))
		}
	}
}

// account is a plain session of a member at their PDS, without Comail.
type account struct {
	member
	token string
}

func newSession(t *testing.T, m member) account {
	t.Helper()
	var session struct{ AccessJWT string }
	if status, data := (account{}).do(t, http.MethodPost, "com.atproto.server.createSession", nil, "application/json", mustJSON(t, map[string]string{"identifier": m.handle, "password": password})); status != http.StatusOK || json.Unmarshal(data, &session) != nil {
		t.Fatalf("plain sign-in at the PDS: %d %.300s", status, data)
	}
	return account{m, session.AccessJWT}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// do calls the PDS. Without a token it is a stranger.
func (a account) do(t *testing.T, method, endpoint string, query url.Values, mimeType string, body []byte) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, pdsOrigin+"/xrpc/"+endpoint+"?"+query.Encode(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if mimeType != "" {
		request.Header.Set("Content-Type", mimeType)
	}
	if a.token != "" {
		request.Header.Set("Authorization", "Bearer "+a.token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, data
}

// asking lets this account ask for a credential for another Space.
func (a account) asking(t *testing.T, space string) delegation {
	return func(_ context.Context, exchange func(string) error) error {
		status, data := a.do(t, http.MethodGet, "com.atproto.space.getDelegationToken", url.Values{"space": {spaceuri.Wire(space)}}, "", nil)
		var answer struct{ Token string }
		if status != http.StatusOK || json.Unmarshal(data, &answer) != nil {
			return fmt.Errorf("delegation refused: %d %.200s", status, data)
		}
		return exchange(answer.Token)
	}
}

type delegation func(context.Context, func(string) error) error

func (d delegation) WithDelegation(ctx context.Context, exchange func(string) error) error {
	return d(ctx, exchange)
}

func blobCID(t *testing.T, data []byte) string {
	t.Helper()
	digest, err := multihash.Sum(data, multihash.SHA2_256, -1)
	if err != nil {
		t.Fatal(err)
	}
	return cidlib.NewCidV1(cidlib.Raw, digest).String()
}

// TestFiles saves, changes and deletes files of every size, and then tries to
// read them as someone else.
func TestFiles(t *testing.T) {
	needSpaces(t)
	s := newService(t)
	m := newMember(t, "files")
	space := "at://" + m.did + "/space/" + fileauthority.PersonalSpaceType + "/private"
	// A sign-in from before the upload permission.
	s.signInWith(t, m, false)
	if t.Failed() {
		t.FailNow()
	}
	want := map[string]string{"old.txt": "saved in pieces"}
	if _, err := s.put(m, fileauthority.File{Name: "old.txt", MIMEType: "text/plain"}, []byte(want["old.txt"])); err != nil {
		t.Fatal(err)
	}
	owner := newSession(t, m)
	// blobs lists the blobs that the member's file records name.
	blobs := func() map[string]bool {
		found := map[string]bool{}
		status, data := owner.do(t, http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {spaceuri.Wire(space)}, "repo": {m.did}, "collection": {fileauthority.ManifestCollection}, "limit": {"100"}}, "", nil)
		var page struct {
			Records []struct {
				Value struct{ Raw *mailbox.BlobRef }
			}
		}
		if status != http.StatusOK || json.Unmarshal(data, &page) != nil || len(page.Records) == 0 {
			t.Fatalf("the member cannot list their own file records: %d %.300s", status, data)
		}
		for _, record := range page.Records {
			if record.Value.Raw != nil {
				found[record.Value.Raw.Ref.Link] = true
			}
		}
		return found
	}
	if len(blobs()) != 0 {
		t.Fatal("a sign-in without the upload permission saved a blob")
	}

	// The next sign-in asks for uploads too, still on one screen.
	s.signIn(t, m)
	s.wantFiles(t, m, want)
	secret := []byte("a private file that nobody else may read " + rand.Text())
	want["note.txt"] = string(secret)
	note, err := s.put(m, fileauthority.File{Name: "note.txt", MIMEType: "text/plain"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !blobs()[blobCID(t, secret)] {
		t.Fatal("the new file is not one blob")
	}
	s.wantFiles(t, m, want)

	t.Run("change files", func(t *testing.T) {
		folder, err := s.put(m, fileauthority.File{Name: "Trip", MIMEType: fileauthority.DirectoryMIMEType}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Rename and move, then replace the content.
		note.Name, note.ParentID = "moved.txt", folder.FileID
		if note, err = s.put(m, note, secret); err != nil {
			t.Fatal("rename and move: ", err)
		}
		delete(want, "note.txt")
		want["Trip"], want["moved.txt"] = "/", string(secret)
		s.wantFiles(t, m, want)
		second := []byte("the second version")
		if note, err = s.put(m, note, second); err != nil {
			t.Fatal("replace: ", err)
		}
		want["moved.txt"] = string(second)
		if err := s.tombstone(m, folder); err == nil {
			t.Fatal("deleted a folder that still has a file")
		}
		empty, err := s.put(m, fileauthority.File{Name: "empty", MIMEType: "text/plain"}, nil)
		if err != nil {
			t.Fatal("an empty file: ", err)
		}
		want["empty"] = ""
		s.wantFiles(t, m, want)
		if err := s.tombstone(m, empty); err != nil {
			t.Fatal("delete: ", err)
		}
		delete(want, "empty")
		s.wantFiles(t, m, want)
	})
	t.Run("large files", func(t *testing.T) {
		// Together these are more than a Space could hold in pieces.
		for _, name := range []string{"large-1", "large-2"} {
			data := make([]byte, fileauthority.MaxFileBytes)
			_, _ = rand.Read(data)
			began := time.Now()
			file, err := s.put(m, fileauthority.File{Name: name, MIMEType: "application/zip"}, data)
			if err != nil {
				t.Fatal(name, ": ", err)
			}
			saved := time.Since(began)
			began = time.Now()
			file.Name += "-renamed"
			if file, err = s.put(m, file, nil); err != nil {
				t.Fatal("rename ", name, ": ", err)
			}
			renamed := time.Since(began)
			began = time.Now()
			var back []byte
			if err := s.files(m, http.MethodPost, "download", map[string]any{"fileId": file.FileID, "revisionId": file.RevisionID}, &back); err != nil || !bytes.Equal(back, data) {
				t.Fatal(name, " changed: ", err)
			}
			t.Logf("35 MiB as a blob=%t: saved in %s, renamed in %s, opened in %s", blobs()[blobCID(t, data)], saved.Round(time.Millisecond), renamed.Round(time.Millisecond), time.Since(began).Round(time.Millisecond))
			if err := s.tombstone(m, file); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.put(m, fileauthority.File{Name: "too-large", MIMEType: "application/zip"}, make([]byte, fileauthority.MaxFileBytes+1)); err == nil {
			t.Fatal("took a file over the limit")
		}
		s.wantFiles(t, m, want)
	})
	t.Run("nobody else can read them", func(t *testing.T) {
		wire := spaceuri.Wire(space)
		// Bytes that no record names yet, as in a save that is still running.
		loose := []byte("not saved yet " + rand.Text())
		if status, data := owner.do(t, http.MethodPost, "com.atproto.repo.uploadBlob", nil, "application/octet-stream", loose); status != http.StatusOK {
			t.Fatalf("upload: %d %.200s", status, data)
		}
		other := newSession(t, newMember(t, "other"))
		target := func(more ...string) url.Values {
			query := url.Values{"space": {wire}, "repo": {m.did}}
			for i := 0; i < len(more); i += 2 {
				query.Set(more[i], more[i+1])
			}
			return query
		}
		type read struct {
			endpoint string
			query    url.Values
		}
		reads := []read{
			{"com.atproto.space.getRepo", target()},
			{"com.atproto.space.getLatestCommit", target()},
			{"com.atproto.space.listRecords", target("collection", fileauthority.FileCollection)},
			{"com.atproto.space.listRecords", target("collection", fileauthority.ManifestCollection)},
			{"com.atproto.space.listBlobs", target()},
			{"com.atproto.repo.listRecords", url.Values{"repo": {m.did}, "collection": {fileauthority.FileCollection}}},
			{"com.atproto.repo.listRecords", url.Values{"repo": {m.did}, "collection": {fileauthority.ManifestCollection}}},
			{"com.atproto.sync.listBlobs", url.Values{"did": {m.did}}},
			{"com.atproto.sync.getRepo", url.Values{"did": {m.did}}},
		}
		for _, data := range [][]byte{secret, loose} {
			reads = append(reads,
				read{"com.atproto.space.getBlob", target("cid", blobCID(t, data))},
				read{"com.atproto.sync.getBlob", url.Values{"did": {m.did}, "cid": {blobCID(t, data)}}})
		}
		private := []string{string(secret), string(loose), "saved in pieces", "moved.txt", "old.txt", blobCID(t, secret), blobCID(t, loose), note.FileID}
		for name, reader := range map[string]account{"a stranger": {}, "another account": other} {
			for _, read := range reads {
				status, data := reader.do(t, http.MethodGet, read.endpoint, read.query, "", nil)
				if strings.HasPrefix(read.endpoint, "com.atproto.space.") && status == http.StatusOK || strings.HasSuffix(read.endpoint, ".getBlob") && status == http.StatusOK {
					t.Errorf("%s may call %s", name, read.endpoint)
				}
				if status >= http.StatusInternalServerError {
					t.Errorf("%s: %s broke: %d", name, read.endpoint, status)
				}
				for _, text := range private {
					// The PDS may repeat what the caller already sent.
					if bytes.Contains(data, []byte(text)) && !strings.Contains(read.query.Encode(), text) {
						t.Errorf("%s sees %q in %s", name, text, read.endpoint)
					}
				}
			}
		}
		// The same calls work for the member, so the refusals above mean something.
		if status, data := owner.do(t, http.MethodGet, "com.atproto.space.getBlob", target("cid", blobCID(t, secret)), "", nil); status != http.StatusOK || !bytes.Equal(data, secret) {
			t.Errorf("the member cannot read their own blob: %d", status)
		}

		keys, err := spacecredential.NewDIDSigningKeyResolver("https://plc.directory", false)
		if err != nil {
			t.Fatal(err)
		}
		exchange := func(from account, spaceURI string) (*spacecredential.Credential, error) {
			config := spacecredential.Config{SpaceURI: spaceURI, SpaceHostOrigin: pdsOrigin, SigningKeys: keys, AppAccess: spacecredential.AppAccessOpen}
			var exchanger *spacecredential.Exchanger
			var err error
			if spaceURI == space {
				exchanger, err = spacecredential.NewFilePersonal(spacecredential.FilePersonalConfig{Config: config, RepoDID: m.did, RepoOrigin: pdsOrigin, RepoSigningKeys: keys})
			} else {
				exchanger, err = spacecredential.New(config)
			}
			if err != nil {
				t.Fatal(err)
			}
			return exchanger.Acquire(t.Context(), from.asking(t, spaceURI))
		}
		mine, err := exchange(owner, space)
		if err != nil {
			t.Fatal("the member gets no credential for their own files: ", err)
		}
		mine.Close()
		if theirs, err := exchange(other, space); err == nil {
			theirs.Close()
			t.Error("another account got a credential for the member's files")
		}
		// A credential for the member's mail does not open their files.
		mail, err := exchange(owner, "at://"+m.did+"/space/"+mailbox.MailboxSpaceType+"/primary")
		if err != nil {
			t.Fatal(err)
		}
		defer mail.Close()
		const getBlob = "com.atproto.space.getBlob"
		request, err := http.NewRequest(http.MethodGet, pdsOrigin+"/xrpc/"+getBlob+"?"+url.Values{
			"space": {spaceuri.Wire("at://" + m.did + "/space/" + mailbox.MailboxSpaceType + "/primary")}, "repo": {m.did}, "cid": {blobCID(t, secret)},
		}.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if response, err := mail.Do(t.Context(), request, getBlob); err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				t.Error("a credential for mail reads a file by its hash")
			}
		}
	})
	t.Run("sign in again", func(t *testing.T) {
		// Inbox stops asking when its switch is off. A permission that the member
		// gave stays, and so do the files.
		s.signInWith(t, m, false)
		s.wantFiles(t, m, want)
	})
}
