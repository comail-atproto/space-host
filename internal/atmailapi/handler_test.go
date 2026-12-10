package atmailapi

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

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
)

const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
const recipient = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"

func testHandler(t *testing.T, backend Backend) (*Handler, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(fileapi.HandlerConfig{Issuer: "https://inbox.example", ActorDID: actor, SpaceURI: "at://" + actor + "/space/network.atmail.mailbox/atmail", ProfileID: "profile", Epoch: officialspaces.AtmailMailboxPinnedEpoch}, public, backend)
	if err != nil {
		t.Fatal(err)
	}
	return h, private
}
func request(t *testing.T, h *Handler, private ed25519.PrivateKey, route, body string, change func(*fileapi.ActorClaims, *http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://broker.example/atmail/api/v1/"+route, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	digest := sha256.Sum256([]byte(body))
	now := time.Now()
	claims := fileapi.ActorClaims{OwnerDID: actor, SpaceURI: h.config.SpaceURI, Epoch: h.config.Epoch, ProfileID: "profile", Method: r.Method, RequestTarget: r.RequestURI, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: "https://inbox.example", Subject: actor, Audience: jwt.ClaimStrings{Audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: "synthetic-request-123"}}
	if change != nil {
		change(&claims, r)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func validSend() string {
	return `{"recipients":["` + recipient + `"],"subject":"hello","markdown":"body","idempotencyKey":"synthetic-key","createdAt":"2026-12-09T12:00:00Z","extensions":{"custom":{"enabled":true}}}`
}
func testBackend() Backend {
	return Backend{
		Verify: func(context.Context) error { return nil }, Provision: func(context.Context) error { return nil },
		Discover: func(context.Context, string) (Destination, error) {
			return Destination{SpaceURI: "at://" + recipient + "/space/network.atmail.mailbox/key", Limits: atmail.Ceilings()}, nil
		},
		Publish: func(context.Context, string, string, json.RawMessage) (Receipt, error) {
			return Receipt{URI: "synthetic-uri", CID: "synthetic-cid"}, nil
		},
		Read: func(context.Context) (officialspaces.AtmailRead, error) { return officialspaces.AtmailRead{}, nil },
	}
}
func TestAuthenticationAndLimits(t *testing.T) {
	b := testBackend()
	calls := 0
	b.Verify = func(context.Context) error { calls++; return nil }
	h, key := testHandler(t, b)
	for _, change := range []func(*fileapi.ActorClaims, *http.Request){
		func(c *fileapi.ActorClaims, r *http.Request) { c.Subject = recipient }, func(c *fileapi.ActorClaims, r *http.Request) { c.Audience = jwt.ClaimStrings{fileapi.FilesAudience} }, func(c *fileapi.ActorClaims, r *http.Request) { c.BodySHA256 = strings.Repeat("0", 64) }, func(c *fileapi.ActorClaims, r *http.Request) { c.RequestTarget += "/other" }, func(c *fileapi.ActorClaims, r *http.Request) { r.Header.Set("Origin", "https://inbox.example") }, func(c *fileapi.ActorClaims, r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }, func(c *fileapi.ActorClaims, r *http.Request) {
			c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(5 * time.Minute))
		},
	} {
		if w := request(t, h, key, "send", validSend(), change); w.Code != 401 {
			t.Fatalf("auth: %d %s", w.Code, w.Body)
		}
	}
	for _, body := range []string{`{}`, strings.Replace(validSend(), recipient, "bob.example", 1), strings.Replace(validSend(), `["`+recipient+`"]`, `["`+recipient+`","`+recipient+`"]`, 1), strings.Replace(validSend(), `"hello"`, `"`+strings.Repeat("x", 1025)+`"`, 1), strings.Replace(validSend(), `"body"`, `"`+strings.Repeat("x", 256*1024+1)+`"`, 1), strings.Replace(validSend(), `"custom"`, `"sender"`, 1), strings.Replace(validSend(), `"createdAt":"2026-12-09T12:00:00Z",`, "", 1), `{"recipients":[],"recipients":[]}`, `{"unknown":1}`, strings.Repeat("x", MaxRequestBody+1)} {
		if w := request(t, h, key, "send", body, nil); w.Code != 400 {
			t.Fatalf("input: %d %s", w.Code, w.Body)
		}
	}
	if calls != 0 {
		t.Fatal("invalid request accessed backend")
	}
}
func TestProvisionAndAuthorizationRequired(t *testing.T) {
	b := testBackend()
	calls := 0
	b.Provision = func(context.Context) error { calls++; return nil }
	h, key := testHandler(t, b)
	for i := 0; i < 2; i++ {
		if w := request(t, h, key, "provision", `{}`, nil); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	b.Verify = func(context.Context) error { return fileapi.ErrAuthorizationRequired }
	h, key = testHandler(t, b)
	for _, route := range []string{"provision", "sync", "send"} {
		body := `{}`
		if route == "send" {
			body = validSend()
		}
		w := request(t, h, key, route, body, nil)
		if w.Code != 409 || !strings.Contains(w.Body.String(), `"authorization_required"`) {
			t.Fatal(w.Code, w.Body)
		}
	}
}
func TestSendResultsAndRetry(t *testing.T) {
	b := testBackend()
	var records []string
	var keys []string
	b.Publish = func(_ context.Context, space, key string, record json.RawMessage) (Receipt, error) {
		records = append(records, string(record))
		keys = append(keys, key)
		return Receipt{URI: "uri", CID: "cid"}, nil
	}
	h, key := testHandler(t, b)
	for i := 0; i < 2; i++ {
		w := request(t, h, key, "send", validSend(), nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"published"`) {
			t.Fatal(w.Code, w.Body)
		}
	}
	if records[0] != records[1] || keys[0] != keys[1] {
		t.Fatal("retry changed delivery")
	}
	for _, pair := range []struct {
		err    error
		status string
	}{{ErrNoDeclaration, "no_declaration"}, {ErrUnsupported, "unsupported"}, {errors.New("unavailable"), "failed"}} {
		b.Discover = func(context.Context, string) (Destination, error) { return Destination{}, pair.err }
		h, key = testHandler(t, b)
		w := request(t, h, key, "send", validSend(), nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"`+pair.status+`"`) {
			t.Fatal(w.Code, w.Body)
		}
	}
	b = testBackend()
	b.Publish = func(context.Context, string, string, json.RawMessage) (Receipt, error) {
		return Receipt{}, errors.New("uncertain")
	}
	h, key = testHandler(t, b)
	if w := request(t, h, key, "send", validSend(), nil); !strings.Contains(w.Body.String(), `"status":"failed"`) {
		t.Fatal(w.Body)
	}
}
func TestSyncShape(t *testing.T) {
	b := testBackend()
	b.Read = func(context.Context) (officialspaces.AtmailRead, error) {
		return officialspaces.AtmailRead{Invalid: 2, Unsupported: 3, UnavailableWriters: []string{recipient}, Deliveries: []officialspaces.AtmailDelivery{{URI: "uri", CID: "cid", Delivery: atmail.Received{BodyType: "network.atmail.markdown", Message: atmail.Message{Sender: recipient, ID: "id", To: []string{actor}, Subject: "hello", Markdown: "body", CreatedAt: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC), Extensions: map[string]any{"custom": true}}}}}}, nil
	}
	h, key := testHandler(t, b)
	w := request(t, h, key, "sync", `{}`, nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var out map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal(w.Body)
	}
	if string(out["invalid"]) != "2" || string(out["unsupported"]) != "3" || string(out["unavailable"]) != "1" {
		t.Fatal(w.Body)
	}
	var rows []map[string]any
	if json.Unmarshal(out["deliveries"], &rows) != nil || len(rows) != 1 {
		t.Fatal(w.Body)
	}
	for _, field := range []string{"uri", "cid", "sender", "messageId", "to", "cc", "subject", "bodyType", "markdown", "createdAt", "extensions"} {
		if _, ok := rows[0][field]; !ok {
			t.Fatal("missing", field)
		}
	}
}

func TestSendAcceptsIntegerExtensions(t *testing.T) {
	h, key := testHandler(t, testBackend())
	body := strings.Replace(validSend(), `"enabled":true`, `"count":1`, 1)
	if w := request(t, h, key, "send", body, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
}
func TestSendRecipientBoundsAndSharedIdentity(t *testing.T) {
	b := testBackend()
	records := []string{}
	keys := []string{}
	b.Publish = func(_ context.Context, _ string, key string, record json.RawMessage) (Receipt, error) {
		records = append(records, string(record))
		keys = append(keys, key)
		return Receipt{URI: "uri", CID: "cid"}, nil
	}
	b.Discover = func(_ context.Context, did string) (Destination, error) {
		return Destination{SpaceURI: "at://" + did + "/space/network.atmail.mailbox/key", Limits: atmail.Ceilings()}, nil
	}
	h, key := testHandler(t, b)
	for _, count := range []int{0, 100, 101} {
		recipients := make([]string, count)
		for i := range recipients {
			recipients[i] = fmt.Sprintf("did:example:synthetic%d", i)
		}
		raw, _ := json.Marshal(recipients)
		body := strings.Replace(validSend(), `["`+recipient+`"]`, string(raw), 1)
		w := request(t, h, key, "send", body, nil)
		want := 400
		if count == 100 {
			want = 200
		}
		if w.Code != want {
			t.Fatal(count, w.Code, w.Body)
		}
	}
	if len(records) != 100 {
		t.Fatal("wrong publication count", len(records))
	}
	seen := map[string]bool{}
	for i, record := range records {
		if record != records[0] || seen[keys[i]] {
			t.Fatal("recipients did not share envelope or had duplicate record keys")
		}
		seen[keys[i]] = true
	}
}

func TestSendRequiresContentFields(t *testing.T) {
	h, key := testHandler(t, testBackend())
	for _, field := range []string{`"subject":"hello",`, `"markdown":"body",`} {
		if w := request(t, h, key, "send", strings.Replace(validSend(), field, "", 1), nil); w.Code != 400 {
			t.Fatal("accepted missing field", field, w.Code)
		}
	}
}

func TestSendRejectsRoundedIntegerExtensions(t *testing.T) {
	b := testBackend()
	b.Publish = func(context.Context, string, string, json.RawMessage) (Receipt, error) {
		t.Fatal("rounded extension reached writer")
		return Receipt{}, nil
	}
	h, key := testHandler(t, b)
	body := strings.Replace(validSend(), `"enabled":true`, `"count":9007199254740993`, 1)
	if w := request(t, h, key, "send", body, nil); w.Code != 400 {
		t.Fatal(w.Code, w.Body)
	}
}
