package fileapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

type syntheticStore struct {
	records             map[string]fileauthority.MetadataRecord
	bytes               map[string][]byte
	calls               int
	hook                func()
	lastRead, lastWrite []byte
	readErr             error
}

func (s *syntheticStore) ConfirmPrivateBytes(context.Context, fileauthority.Target) error { return nil }
func (s *syntheticStore) WritePrivate(_ context.Context, _ fileauthority.Target, data []byte, mime string, _ int64) (fileauthority.Blob, error) {
	s.calls++
	s.lastWrite = data
	hash := sha256.Sum256(data)
	id := "private-" + hex.EncodeToString(hash[:])
	s.bytes[id] = append([]byte(nil), data...)
	return fileauthority.Blob{CID: id, MIMEType: mime, Size: int64(len(data))}, nil
}
func (s *syntheticStore) CreateMetadata(_ context.Context, _ fileauthority.Target, r fileauthority.MetadataRecord, _ int64) error {
	s.calls++
	if _, ok := s.records[r.Key]; ok {
		return fileauthority.ErrConflict
	}
	s.records[r.Key] = r
	return nil
}
func (s *syntheticStore) ReadMetadata(_ context.Context, _ fileauthority.Target, key string) (fileauthority.MetadataRecord, error) {
	s.calls++
	r, ok := s.records[key]
	if !ok {
		return r, fileauthority.ErrNotFound
	}
	return r, nil
}
func (s *syntheticStore) Inventory(context.Context, fileauthority.Target, int, int64) (fileauthority.Inventory, error) {
	s.calls++
	if s.hook != nil {
		s.hook()
	}
	records := []fileauthority.MetadataRecord{}
	for _, r := range s.records {
		records = append(records, r)
	}
	return fileauthority.Inventory{Records: records, Complete: true}, nil
}
func (s *syntheticStore) ReadPrivate(_ context.Context, _ fileauthority.Target, id string, _ int64) ([]byte, error) {
	s.calls++
	data, ok := s.bytes[id]
	if !ok {
		return nil, fileauthority.ErrNotFound
	}
	s.lastRead = append([]byte(nil), data...)
	return s.lastRead, s.readErr
}

type syntheticACL struct {
	target officialspaces.Target
	denied bool
	calls  int
}

func (a *syntheticACL) Target() officialspaces.Target { return a.target }
func (a *syntheticACL) Verify(context.Context) error {
	a.calls++
	if a.denied {
		return repository.ErrUnauthorized
	}
	return nil
}
func fixture(t *testing.T) (*Handler, ed25519.PrivateKey, *syntheticStore, *syntheticACL) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target, err := fileauthority.NewTarget("https://pds.example", actor, "private")
	if err != nil {
		t.Fatal(err)
	}
	s := &syntheticStore{records: map[string]fileauthority.MetadataRecord{}, bytes: map[string][]byte{}}
	a, err := fileauthority.New(target, s, fileauthority.Limits{Enabled: true, MaxFileBytes: 1024, MaxFiles: 8, MaxInventoryBytes: 8192})
	if err != nil {
		t.Fatal(err)
	}
	acl := &syntheticACL{target: officialspaces.Target{Origin: target.Origin, SpaceURI: target.SpaceURI, RepoDID: actor, Epoch: officialspaces.FilePersonalPinnedEpoch}}
	h, err := NewHandler(HandlerConfig{Issuer: "https://inbox.example", ActorDID: actor, SpaceURI: target.SpaceURI, ProfileID: "alice-files", Epoch: officialspaces.FilePersonalPinnedEpoch}, pub, a, acl)
	if err != nil {
		t.Fatal(err)
	}
	return h, key, s, acl
}
func request(t *testing.T, h *Handler, key ed25519.PrivateKey, method, path, body string, mutate func(*ActorClaims)) *httptest.ResponseRecorder {
	t.Helper()
	hash := sha256.Sum256([]byte(body))
	now := time.Now()
	claims := ActorClaims{SpaceURI: h.config.SpaceURI, OwnerDID: actor, Epoch: h.config.Epoch, ProfileID: h.config.ProfileID, Method: method, RequestTarget: path, BodySHA256: hex.EncodeToString(hash[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: h.config.Issuer, Subject: actor, Audience: jwt.ClaimStrings{FilesAudience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: "synthetic-request-1234"}}
	if mutate != nil {
		mutate(&claims)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	if method != "GET" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestPersonalFileHTTPRoundTripAndExactRetry(t *testing.T) {
	h, key, s, acl := fixture(t)
	id := fileauthority.StableFileID(actor, "upload")
	op := fileauthority.StableOperationID(id, "one")
	put := `{"fileId":"` + id + `","operationId":"` + op + `","name":"hello.txt","mimeType":"text/plain","bytes":"aGVsbG8=","parents":[]}`
	w := request(t, h, key, "POST", apiPrefix+"/put", put, nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var file fileauthority.File
	if json.Unmarshal(w.Body.Bytes(), &file) != nil || file.FileID != id {
		t.Fatal("bad put response")
	}
	before := len(s.records)
	w = request(t, h, key, "POST", apiPrefix+"/put", put, nil)
	if w.Code != 200 || len(s.records) != before {
		t.Fatal("retry changed records", w.Code)
	}
	w = request(t, h, key, "GET", apiPrefix+"/inventory", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), file.RevisionID) {
		t.Fatal(w.Code, w.Body.String())
	}
	download := `{"fileId":"` + id + `","revisionId":"` + file.RevisionID + `"}`
	w = request(t, h, key, "POST", apiPrefix+"/download", download, nil)
	if w.Code != 200 || w.Body.String() != "hello" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") || w.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatal("unsafe download", w.Code, w.Header(), w.Body.String())
	}
	if acl.calls != 8 {
		t.Fatal("ACL not rechecked around every operation", acl.calls)
	}
	del := `{"fileId":"` + id + `","operationId":"` + fileauthority.StableOperationID(id, "delete") + `","expectedHeads":["` + file.RevisionID + `"]}`
	w = request(t, h, key, "POST", apiPrefix+"/tombstone", del, nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(t, h, key, "POST", apiPrefix+"/download", download, nil)
	if w.Code != 404 {
		t.Fatal("deleted file exposed", w.Code, w.Body.String())
	}
}
func TestRenameKeepsTheContentWithoutSendingIt(t *testing.T) {
	h, key, _, _ := fixture(t)
	id := fileauthority.StableFileID(actor, "rename")
	put := func(op, name, mimeType, rest string) (int, fileauthority.File) {
		body := `{"fileId":"` + id + `","operationId":"` + fileauthority.StableOperationID(id, op) + `","name":"` + name + `","mimeType":"` + mimeType + `",` + rest + `}`
		w := request(t, h, key, "POST", apiPrefix+"/put", body, nil)
		var file fileauthority.File
		_ = json.Unmarshal(w.Body.Bytes(), &file)
		return w.Code, file
	}
	if code, _ := put("none", "a.txt", "text/plain", `"parents":[]`); code != 400 {
		t.Fatal("a new file without content was accepted", code)
	}
	_, first := put("one", "a.txt", "text/plain", `"bytes":"aGVsbG8=","parents":[]`)
	parents := `"parents":["` + first.RevisionID + `"]`
	if code, _ := put("type", "b.txt", "text/html", parents); code != 409 {
		t.Fatal("a rename changed the type", code)
	}
	for range 2 { // The second one is an exact retry.
		code, second := put("two", "b.txt", "text/plain", parents)
		if code != 200 || second.Name != "b.txt" || second.Blob != first.Blob || second.SHA256 != first.SHA256 || second.Size != 5 {
			t.Fatal("rename", code, second)
		}
		w := request(t, h, key, "POST", apiPrefix+"/download", `{"fileId":"`+id+`","revisionId":"`+second.RevisionID+`"}`, nil)
		if w.Code != 200 || w.Body.String() != "hello" {
			t.Fatal("content after rename", w.Code, w.Body.String())
		}
	}
	if code, _ := put("three", "c.txt", "text/plain", parents); code != 409 {
		t.Fatal("a rename of an older version was accepted", code)
	}
}

func TestFileAssertionsRejectWrongBindingsBeforeSourceUse(t *testing.T) {
	for _, field := range []string{"actor", "space", "profile", "epoch", "method", "target", "body", "audience", "expiry"} {
		t.Run(field, func(t *testing.T) {
			h, key, s, acl := fixture(t)
			w := request(t, h, key, "GET", apiPrefix+"/inventory", "", func(c *ActorClaims) {
				switch field {
				case "actor":
					c.Subject = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
				case "space":
					c.SpaceURI += "other"
				case "profile":
					c.ProfileID = "mail"
				case "epoch":
					c.Epoch = "calendar"
				case "method":
					c.Method = "POST"
				case "target":
					c.RequestTarget += "?other=1"
				case "body":
					c.BodySHA256 = strings.Repeat("0", 64)
				case "audience":
					c.Audience = jwt.ClaimStrings{"comail-space-host-calendar"}
				case "expiry":
					c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(5 * time.Minute))
				}
			})
			if w.Code != 401 || s.calls != 0 || acl.calls != 0 {
				t.Fatal("invalid assertion touched provider", w.Code, s.calls, acl.calls)
			}
		})
	}
}
func TestFileHTTPRejectsACLDriftAndMalformedRequests(t *testing.T) {
	h, key, s, acl := fixture(t)
	acl.denied = true
	w := request(t, h, key, "GET", apiPrefix+"/inventory", "", nil)
	if w.Code != 403 || s.calls != 0 {
		t.Fatal("denied ACL used source", w.Code, s.calls)
	}
	acl.denied = false
	s.hook = func() { acl.denied = true }
	w = request(t, h, key, "GET", apiPrefix+"/inventory", "", nil)
	if w.Code != 403 || strings.Contains(w.Body.String(), "files") {
		t.Fatal("post-read ACL drift exposed response", w.Code, w.Body.String())
	}
	s.hook = nil
	acl.denied = false
	for _, body := range []string{`null`, `{"origin":"https://other.example"}`, `{"fileId":"one","fileId":"two"}`, `{} {}`, strings.Repeat("x", maxControlBody+1)} {
		before := s.calls
		w = request(t, h, key, "POST", apiPrefix+"/download", body, nil)
		if w.Code != 400 || s.calls != before {
			t.Fatal("malformed body touched source", w.Code)
		}
	}
	w = request(t, h, key, "GET", apiPrefix+"/inventory?actor=other", "", nil)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	h.config.Epoch = "bad"
	_, err := NewHandler(h.config, h.key, h.authority, acl)
	if !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid target accepted", err)
	}
}

func TestFileHTTPRejectsBrowserHeadersMissingAssertionAndUnsafeConfiguration(t *testing.T) {
	h, key, s, acl := fixture(t)
	for _, mode := range []string{"missing", "duplicate", "origin", "fetch", "bad-signature"} {
		hash := sha256.Sum256(nil)
		claims := ActorClaims{SpaceURI: h.config.SpaceURI, OwnerDID: actor, Epoch: h.config.Epoch, ProfileID: h.config.ProfileID, Method: "GET", RequestTarget: apiPrefix + "/inventory", BodySHA256: hex.EncodeToString(hash[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: h.config.Issuer, Subject: actor, Audience: jwt.ClaimStrings{FilesAudience}, IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)), ID: "synthetic-request-1234"}}
		signingKey := key
		if mode == "bad-signature" {
			_, signingKey, _ = ed25519.GenerateKey(nil)
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(signingKey)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", apiPrefix+"/inventory", nil)
		if mode != "missing" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		switch mode {
		case "duplicate":
			r.Header.Add("Authorization", "Bearer "+token)
		case "origin":
			r.Header.Set("Origin", "https://inbox.example")
		case "fetch":
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 401 || s.calls != 0 || acl.calls != 0 {
			t.Fatal(mode, w.Code, s.calls, acl.calls)
		}
	}
	for _, mode := range []string{"issuer", "profile", "actor", "space", "epoch", "key", "acl"} {
		cfg := h.config
		public := h.key
		copyACL := *acl
		switch mode {
		case "issuer":
			cfg.Issuer = "https://inbox.example?other=1"
		case "profile":
			cfg.ProfileID = ""
		case "actor":
			cfg.ActorDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
		case "space":
			cfg.SpaceURI += "other"
		case "epoch":
			cfg.Epoch = "calendar"
		case "key":
			public = nil
		case "acl":
			copyACL.target.RepoDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
		}
		if _, err := NewHandler(cfg, public, h.authority, &copyACL); err == nil {
			t.Fatal("unsafe config", mode)
		}
	}
}

func TestFileHTTPWithholdsAndClearsBytesWhenACLChangesDuringDownloadOrWrite(t *testing.T) {
	h, key, s, acl := fixture(t)
	id := fileauthority.StableFileID(actor, "drift")
	put := `{"fileId":"` + id + `","operationId":"` + fileauthority.StableOperationID(id, "one") + `","name":"a.txt","mimeType":"text/plain","bytes":"aGVsbG8=","parents":[]}`
	w := request(t, h, key, "POST", apiPrefix+"/put", put, nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var file fileauthority.File
	if json.Unmarshal(w.Body.Bytes(), &file) != nil {
		t.Fatal("invalid put response")
	}
	s.hook = func() { acl.denied = true }
	w = request(t, h, key, "POST", apiPrefix+"/download", `{"fileId":"`+id+`","revisionId":"`+file.RevisionID+`"}`, nil)
	if w.Code != 403 || strings.Contains(w.Body.String(), "hello") || w.Header().Get("Content-Disposition") != "" {
		t.Fatal("download released after ACL drift", w.Code, w.Body.String())
	}
	for _, b := range s.lastRead {
		if b != 0 {
			t.Fatal("denied download bytes retained")
		}
	}
	h, key, s, acl = fixture(t)
	s.hook = func() { acl.denied = true }
	w = request(t, h, key, "POST", apiPrefix+"/put", put, nil)
	if w.Code != 403 || len(s.records) != 1 || strings.Contains(w.Body.String(), id) {
		t.Fatal("write acknowledged after ACL drift", w.Code, w.Body.String(), len(s.records))
	}
	for _, b := range s.lastWrite {
		if b != 0 {
			t.Fatal("denied write upload bytes retained")
		}
	}
}

func TestFileAuthorizationAndLazyLoadRequireExactInboxAssertion(t *testing.T) {
	h, key, store, acl := fixture(t)
	loads, tickets := 0, 0
	config := h.config
	config.Authorize = func(context.Context) (string, error) { tickets++; return strings.Repeat("A", 43), nil }
	lazy, err := NewLazyHandler(config, h.key, func(context.Context) (*fileauthority.Authority, Access, error) {
		loads++
		return h.authority, acl, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wrong := request(t, lazy, key, "POST", apiPrefix+"/authorization", `{}`, func(claims *ActorClaims) { claims.OwnerDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb" })
	if wrong.Code != 401 || loads != 0 || tickets != 0 {
		t.Fatal("foreign assertion initialized files", wrong.Code)
	}
	started := request(t, lazy, key, "POST", apiPrefix+"/authorization", `{}`, nil)
	if started.Code != 200 || tickets != 1 || loads != 0 || store.calls != 0 {
		t.Fatal("authorization touched file data", started.Code)
	}
	if request(t, lazy, key, "POST", apiPrefix+"/authorization", `{"target":"other"}`, nil).Code != 400 || tickets != 1 {
		t.Fatal("authorization accepted target input")
	}
	if request(t, lazy, key, "GET", apiPrefix+"/inventory", "", nil).Code != 200 || loads != 1 {
		t.Fatal("valid inventory did not initialize authority")
	}
}

type observedFileBody struct{ reads int }

func (b *observedFileBody) Read([]byte) (int, error) { b.reads++; return 0, io.EOF }
func (b *observedFileBody) Close() error             { return nil }

func TestFileUploadRejectsBadAssertionBeforeReadingBytes(t *testing.T) {
	h, _, store, acl := fixture(t)
	body := &observedFileBody{}
	r := httptest.NewRequest("POST", apiPrefix+"/put", nil)
	r.Body = body
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer invalid")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, r)
	if response.Code != 401 || body.reads != 0 || store.calls != 0 || acl.calls != 0 {
		t.Fatal("unauthenticated upload consumed bytes", response.Code, body.reads)
	}
}

func TestDownloadPreservesRateLimitsAndIntegrityFailures(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
		retry  string
	}{
		{"rate limit", repository.NewRateLimitError(http.Header{"Retry-After": {"120"}}), 429, "120"},
		{"integrity", errors.New("synthetic private upstream error"), 503, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, key, store, _ := fixture(t)
			id := fileauthority.StableFileID(actor, "download-refusal")
			file, err := h.authority.Put(t.Context(), fileauthority.PutRequest{FileID: id, OperationID: fileauthority.StableOperationID(id, "upload"), Name: "hello.txt", MIMEType: "text/plain", Bytes: []byte("private file bytes")})
			if err != nil {
				t.Fatal(err)
			}
			store.readErr = test.err
			w := request(t, h, key, "POST", apiPrefix+"/download", `{"fileId":"`+id+`","revisionId":"`+file.RevisionID+`"}`, nil)
			if w.Code != test.status || w.Header().Get("Retry-After") != test.retry {
				t.Fatalf("status=%d Retry-After=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
			}
			if strings.Contains(w.Body.String(), "private") || strings.Trim(string(store.lastRead), "\x00") != "" {
				t.Fatal("failed download retained or exposed private data")
			}
		})
	}
}
