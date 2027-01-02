package settingsapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/settings"
	"github.com/golang-jwt/jwt/v5"
)

const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

type stub struct {
	err   error
	calls []string
}

func (s *stub) Read(_ context.Context, key string) (settings.Document, error) {
	s.calls = append(s.calls, "read "+key)
	return settings.Document{Settings: `{"theme":"dark"}`, Revision: "v1"}, s.err
}

func (s *stub) Save(_ context.Context, key, value, revision string) (string, error) {
	s.calls = append(s.calls, "save "+key+" "+value+" "+revision)
	return "v2", s.err
}

func (s *stub) Delete(_ context.Context, key string) error {
	s.calls = append(s.calls, "delete "+key)
	return s.err
}

func send(t *testing.T, h Handler, key ed25519.PrivateKey, route, body, audience string) *httptest.ResponseRecorder {
	t.Helper()
	digest, now := sha256.Sum256([]byte(body)), time.Now()
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, fileapi.ActorClaims{SpaceURI: h.Config.SpaceURI, OwnerDID: actor, Epoch: Epoch, ProfileID: "profile",
		Method: "POST", RequestTarget: Prefix + route, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: h.Config.Issuer, Subject: actor,
			Audience: jwt.ClaimStrings{audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(30 * time.Second)), ID: "synthetic-settings-0001"}}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", Prefix+route, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	return response
}

func TestSettingsRoutes(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := new(stub)
	h := Handler{Key: public, Settings: store, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: "https://inbox.example", ActorDID: actor, SpaceURI: settings.SpaceURI(actor), ProfileID: "profile", Epoch: Epoch}}
	for _, test := range []struct {
		route, body, want, call string
		code                    int
	}{
		{"read", "{}", `{"settings":"{\"theme\":\"dark\"}","revision":"v1"}`, "read webmail", 200},
		{"save", `{"settings":"{}","revision":"v1"}`, `{"revision":"v2"}`, "save webmail {} v1", 200},
		{"delete", "{}", `{"deleted":true}`, "delete webmail", 200},
		{"tasks/read", "{}", `"revision":"v1"}`, "read tasks", 200},
		{"tasks/save", `{"settings":"{}","revision":"v1"}`, `{"revision":"v2"}`, "save tasks {} v1", 200},
		{"tasks/delete", "{}", `{"deleted":true}`, "delete tasks", 200},
		{"other/read", "{}", "not_found", "", 404},
		{"/read", "{}", "not_found", "", 404},
		{"tasks/old/read", "{}", "not_found", "", 404},
		{"read", `{"did":"other"}`, "invalid_request", "", 400},
		{"save", `{"settings":{}}`, "invalid_request", "", 400},
		{"save", `{"settings":"` + strings.Repeat("a", maxBodyBytes) + `"}`, "too_large", "", 413},
		{"list", "{}", "not_found", "", 404},
	} {
		store.calls = nil
		response := send(t, h, key, test.route, test.body, Audience)
		if response.Code != test.code || !strings.Contains(response.Body.String(), test.want) || strings.Join(store.calls, ",") != test.call || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(test.route, response.Code, response.Body.String(), store.calls)
		}
	}
	store.calls = nil
	if response := send(t, h, key, "read", "{}", "comail-space-host-files"); response.Code != 401 || len(store.calls) != 0 {
		t.Fatal("a Files request read settings", response.Code)
	}
	store.err = settings.ErrNotFound
	if response := send(t, h, key, "read", "{}", Audience); response.Code != 200 || response.Body.String() != "{\"settings\":\"\",\"revision\":\"\"}\n" {
		t.Fatal("nothing saved yet", response.Code, response.Body.String())
	}
	for err, want := range map[error]string{
		settings.ErrNotConnected: "409 authorization_required", settings.ErrConflict: "409 conflict",
		settings.ErrTooLarge: "413 too_large", settings.ErrInvalid: "400 invalid_request", settings.ErrUnavailable: "503 settings_unavailable",
		context.DeadlineExceeded: "503 settings_unavailable", repository.NewRateLimitError(http.Header{"Retry-After": {"7"}}): "429 rate_limited",
	} {
		store.err = err
		status, code, _ := strings.Cut(want, " ")
		response := send(t, h, key, "save", `{"settings":"{}"}`, Audience)
		if http.StatusText(response.Code) == "" || status != response.Result().Status[:3] || response.Body.String() != `{"error":"`+code+"\"}\n" || code == "rate_limited" && response.Header().Get("Retry-After") == "" {
			t.Fatal(want, response.Code, response.Body.String())
		}
	}
}
