package dropbatapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/dropbat"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

type driveStub struct {
	err   error
	calls []string
}

func (d *driveStub) List(_ context.Context, changes bool) (dropbat.Inventory, error) {
	d.calls = append(d.calls, fmt.Sprint("list ", changes))
	return dropbat.Inventory{ActorDID: actor, Connected: true, Entries: []dropbat.Entry{{ID: "private:a", Name: "a.txt", Size: 1}}}, d.err
}

func (d *driveStub) Version(_ context.Context, changes bool) (string, error) {
	d.calls = append(d.calls, fmt.Sprint("version ", changes))
	return "v1", d.err
}

func (d *driveStub) Download(_ context.Context, id string) (dropbat.Entry, []byte, error) {
	d.calls = append(d.calls, "download "+id)
	return dropbat.Entry{ID: id, Name: "naïve \"plan\".html", MIMEType: "text/html"}, []byte("<b>hi</b>"), d.err
}

func (d *driveStub) Authorize(_ context.Context, changes bool) (string, error) {
	d.calls = append(d.calls, fmt.Sprint("authorize ", changes))
	return "ticket", d.err
}

func (d *driveStub) Disconnect(context.Context) error {
	d.calls = append(d.calls, "disconnect")
	return d.err
}

func (d *driveStub) Change(_ context.Context, action string, input Request) (dropbat.Entry, error) {
	encoded, _ := json.Marshal(input)
	d.calls = append(d.calls, action+" "+string(encoded))
	if action == "upload" || action == "folder" {
		return dropbat.Entry{ID: "private:" + input.Key, Name: *input.Name}, d.err
	}
	return dropbat.Entry{}, d.err
}

func fixture(t *testing.T) (Handler, ed25519.PrivateKey, *driveStub) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	drive := new(driveStub)
	return Handler{Key: public, Drive: drive, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: "https://inbox.example", ActorDID: actor,
		SpaceURI: dropbat.SpaceURI(actor), ProfileID: "profile", Epoch: Epoch}}, private, drive
}

func send(t *testing.T, h Handler, key ed25519.PrivateKey, method, path, body string, mutate func(*fileapi.ActorClaims, *http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	digest := sha256.Sum256([]byte(body))
	now := time.Now()
	claims := fileapi.ActorClaims{SpaceURI: dropbat.SpaceURI(actor), OwnerDID: actor, Epoch: Epoch, ProfileID: "profile", Method: method, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
		RegisteredClaims: jwt.RegisteredClaims{Issuer: "https://inbox.example", Subject: actor, Audience: jwt.ClaimStrings{Audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-dropbat-0001"}}
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if mutate != nil {
		mutate(&claims, request)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if request.Header.Get("Authorization") == "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	return response
}

func TestRoutes(t *testing.T) {
	h, key, drive := fixture(t)
	for route, want := range map[string]string{
		"inventory":     `"id":"private:a"`,
		"version":       `{"version":"v1"}`,
		"authorization": `"ticket":"ticket"`,
		"disconnect":    `"disconnected":true`,
	} {
		if response := send(t, h, key, "POST", Prefix+route, "{}", nil); response.Code != 200 || !strings.Contains(response.Body.String(), want) || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(route, response.Code, response.Body.String())
		}
	}
	response := send(t, h, key, "POST", Prefix+"download", `{"id":"private:a"}`, nil)
	if response.Code != 200 || response.Body.String() != "<b>hi</b>" || response.Header().Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(response.Header().Get("Content-Disposition"), "attachment") {
		t.Fatal("download", response.Code, response.Header())
	}
	if len(drive.calls) != 5 {
		t.Fatal(drive.calls)
	}
}

func TestRequestsNeedTheirExactAssertion(t *testing.T) {
	h, key, drive := fixture(t)
	_, stranger, _ := ed25519.GenerateKey(nil)
	for name, mutate := range map[string]func(*fileapi.ActorClaims, *http.Request){
		"files audience": func(c *fileapi.ActorClaims, _ *http.Request) { c.Audience = jwt.ClaimStrings{fileapi.FilesAudience} },
		"files space": func(c *fileapi.ActorClaims, _ *http.Request) {
			c.SpaceURI = "at://" + actor + "/space/email.atmos.filePersonal/private"
		},
		"other member":  func(c *fileapi.ActorClaims, _ *http.Request) { c.Subject = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb" },
		"other profile": func(c *fileapi.ActorClaims, _ *http.Request) { c.ProfileID = "other" },
		"other route":   func(c *fileapi.ActorClaims, _ *http.Request) { c.RequestTarget = Prefix + "disconnect" },
		"other body":    func(c *fileapi.ActorClaims, _ *http.Request) { c.BodySHA256 = strings.Repeat("0", 64) },
		"expired": func(c *fileapi.ActorClaims, _ *http.Request) {
			c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
		},
		"browser":  func(_ *fileapi.ActorClaims, r *http.Request) { r.Header.Set("Origin", "https://inbox.comail.at") },
		"no token": func(_ *fileapi.ActorClaims, r *http.Request) { r.Header.Set("Authorization", "Bearer x") },
	} {
		if response := send(t, h, key, "POST", Prefix+"inventory", "{}", mutate); response.Code != http.StatusUnauthorized {
			t.Fatal(name, response.Code)
		}
	}
	if response := send(t, h, stranger, "POST", Prefix+"inventory", "{}", nil); response.Code != http.StatusUnauthorized {
		t.Fatal("other key", response.Code)
	}
	for _, test := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", Prefix + "inventory", "", 405}, {"POST", Prefix + "share", "{}", 404}, {"POST", Prefix + "inventory?x=1", "{}", 404}, {"POST", Prefix, "{}", 404},
		{"POST", Prefix + "inventory", "", 400}, {"POST", Prefix + "inventory", `{"id":"private:a"}`, 400}, {"POST", Prefix + "download", "{}", 400}, {"POST", Prefix + "download", `{"id":"a","did":"b"}`, 400},
		{"POST", Prefix + "download", `{"id":"` + strings.Repeat("a", maxRequestBytes) + `"}`, 413},
	} {
		if response := send(t, h, key, test.method, test.path, test.body, nil); response.Code != test.want {
			t.Fatal(test.method, test.path, len(test.body), response.Code)
		}
	}
	if len(drive.calls) != 0 {
		t.Fatal("a rejected request reached the files", drive.calls)
	}
}

func TestErrors(t *testing.T) {
	h, key, drive := fixture(t)
	for _, test := range []struct {
		err  error
		code int
		body string
	}{
		{dropbat.ErrNotConnected, 409, "authorization_required"}, {dropbat.ErrNotFound, 404, "not_found"}, {dropbat.ErrTooLarge, 413, "too_large"},
		{dropbat.ErrReadOnly, 403, "read_only"}, {dropbat.ErrConflict, 409, "conflict"}, {dropbat.ErrNotEmpty, 409, "not_empty"}, {dropbat.ErrUnknown, 409, "unknown_format"}, {dropbat.ErrInvalid, 400, "invalid_request"},
		{repository.NewRateLimitError(http.Header{"Retry-After": {"7"}}), 429, "rate_limited"}, {errors.New("secret detail"), 503, "files_unavailable"},
	} {
		drive.err = test.err
		for route, body := range map[string]string{"inventory": "{}", "authorization": "{}", "disconnect": "{}", "download": `{"id":"private:a"}`, "delete": `{"id":"private:a","revision":"r"}`} {
			response := send(t, h, key, "POST", Prefix+route, body, nil)
			if response.Code != test.code || strings.TrimSpace(response.Body.String()) != `{"error":"`+test.body+`"}` || (test.code == 429) != (response.Header().Get("Retry-After") != "") {
				t.Fatal(route, test, response.Code, response.Body.String())
			}
		}
	}
}

func TestChangeRoutesTakeOnlyTheirOwnFields(t *testing.T) {
	h, key, drive := fixture(t)
	for _, test := range []struct{ route, body, call string }{
		{"inventory", `{"changes":true}`, "list true"},
		{"authorization", `{"changes":true}`, "authorize true"},
		{"upload", `{"key":"k","name":"a","mimeType":"text/plain","parentId":"folder:f","bytes":"aGk="}`, `upload {"key":"k","name":"a","parentId":"folder:f","mimeType":"text/plain","bytes":"aGk="}`},
		{"upload", `{"key":"k","name":"a","mimeType":"text/plain","bytes":""}`, `upload {"key":"k","name":"a","mimeType":"text/plain"}`},
		{"folder", `{"key":"k","name":"a"}`, `folder {"key":"k","name":"a"}`},
		{"update", `{"id":"private:a","revision":"r","parentId":""}`, `update {"id":"private:a","revision":"r","parentId":""}`},
		{"replace", `{"id":"private:a","revision":"r","mimeType":"text/plain","bytes":"aGk="}`, `replace {"id":"private:a","revision":"r","mimeType":"text/plain","bytes":"aGk="}`},
		{"delete", `{"id":"private:a","revision":"r"}`, `delete {"id":"private:a","revision":"r"}`},
	} {
		drive.calls = nil
		response := send(t, h, key, "POST", Prefix+test.route, test.body, nil)
		if response.Code != 200 || len(drive.calls) != 1 || drive.calls[0] != test.call {
			t.Fatal(test, response.Code, response.Body.String(), drive.calls)
		}
	}
	drive.calls = nil
	for route, bodies := range map[string][]string{
		"upload":  {`{}`, `{"key":"k","name":"a","mimeType":"text/plain"}`, `{"key":"k","name":"a","mimeType":"text/plain","bytes":"?"}`, `{"id":"x","key":"k","name":"a","mimeType":"text/plain","bytes":""}`},
		"update":  {`{"id":"private:a","name":"b"}`, `{"id":"private:a","revision":"r","name":null}`, `{"id":"private:a","revision":"r","bytes":""}`},
		"replace": {`{"id":"private:a","mimeType":"text/plain","bytes":""}`},
		"delete":  {`{"id":"private:a"}`, `{"id":"private:a","revision":"r","name":"b"}`},
		"folder":  {`{"name":"a"}`}, "disconnect": {`{"changes":true}`},
	} {
		for _, body := range bodies {
			if response := send(t, h, key, "POST", Prefix+route, body, nil); response.Code != http.StatusBadRequest || len(drive.calls) != 0 {
				t.Fatal(route, body, response.Code, drive.calls)
			}
		}
	}
}
