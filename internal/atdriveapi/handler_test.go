package atdriveapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/atdrive"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

type driveStub struct {
	err   error
	calls []string
}

func (d *driveStub) List(context.Context) (atdrive.Inventory, error) {
	d.calls = append(d.calls, "list")
	return atdrive.Inventory{ActorDID: actor, Connected: true, Entries: []atdrive.Entry{{Kind: atdrive.KindDocument, Key: "a", Title: "Plan", Access: atdrive.AccessPrivate}}}, d.err
}

func (d *driveStub) Access(_ context.Context, kind, key string) (string, error) {
	d.calls = append(d.calls, kind+" "+key)
	return atdrive.AccessLink, d.err
}

func (d *driveStub) Authorize(context.Context) (string, error) {
	d.calls = append(d.calls, "authorize")
	return "ticket", d.err
}

func (d *driveStub) Disconnect(context.Context) error {
	d.calls = append(d.calls, "disconnect")
	return d.err
}

func TestRoutes(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	drive := new(driveStub)
	h := Handler{Key: public, Drive: drive, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: "https://inbox.example", ActorDID: actor, SpaceURI: atdrive.SpaceURI(actor), ProfileID: "profile", Epoch: Epoch}}
	send := func(route, body string, mutate func(*fileapi.ActorClaims)) *httptest.ResponseRecorder {
		digest, now := sha256.Sum256([]byte(body)), time.Now()
		claims := fileapi.ActorClaims{SpaceURI: atdrive.SpaceURI(actor), OwnerDID: actor, Epoch: Epoch, ProfileID: "profile", Method: "POST", RequestTarget: Prefix + route, BodySHA256: hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "https://inbox.example", Subject: actor, Audience: jwt.ClaimStrings{Audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-atdrive-0001"}}
		if mutate != nil {
			mutate(&claims)
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(key)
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
	for _, test := range []struct{ route, body, want, call string }{
		{"documents", "{}", `"kind":"document","key":"a","title":"Plan","access":"private"`, "list"},
		{"access", `{"kind":"document","key":"a"}`, `{"access":"link"}`, "document a"},
		{"authorization", "{}", `"ticket":"ticket"`, "authorize"},
		{"disconnect", "{}", `"disconnected":true`, "disconnect"},
	} {
		drive.calls = nil
		if response := send(test.route, test.body, nil); response.Code != 200 || !strings.Contains(response.Body.String(), test.want) || response.Header().Get("Cache-Control") != "no-store" || strings.Join(drive.calls, ",") != test.call {
			t.Fatal(test, response.Code, response.Body.String(), drive.calls)
		}
	}
	drive.calls = nil
	for _, test := range []struct {
		route, body string
		want        int
	}{{"share", "{}", 404}, {"", "{}", 404}, {"documents", "", 400}, {"documents", `{"key":"a"}`, 400}, {"access", "{}", 400}, {"access", `{"kind":"document"}`, 400}, {"access", `{"kind":"document","key":"a","did":"b"}`, 400}, {"documents", strings.Repeat(" ", maxRequestBytes+1), 413}} {
		if response := send(test.route, test.body, nil); response.Code != test.want {
			t.Fatal(test.route, len(test.body), response.Code)
		}
	}
	for name, mutate := range map[string]func(*fileapi.ActorClaims){
		"dropb.at audience": func(c *fileapi.ActorClaims) { c.Audience = jwt.ClaimStrings{"comail-space-host-dropbat"} },
		"other member":      func(c *fileapi.ActorClaims) { c.Subject = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb" },
		"other profile":     func(c *fileapi.ActorClaims) { c.ProfileID = "other" },
		"other route":       func(c *fileapi.ActorClaims) { c.RequestTarget = Prefix + "disconnect" },
	} {
		if response := send("documents", "{}", mutate); response.Code != http.StatusUnauthorized {
			t.Fatal(name, response.Code)
		}
	}
	if len(drive.calls) != 0 {
		t.Fatal("a rejected request reached the documents", drive.calls)
	}
	for _, test := range []struct {
		err  error
		code int
		body string
	}{{atdrive.ErrNotConnected, 409, "authorization_required"}, {atdrive.ErrNotFound, 404, "not_found"}, {repository.NewRateLimitError(http.Header{"Retry-After": {"7"}}), 429, "rate_limited"}, {errors.New("secret detail"), 503, "documents_unavailable"}} {
		drive.err = test.err
		if response := send("documents", "{}", nil); response.Code != test.code || strings.TrimSpace(response.Body.String()) != `{"error":"`+test.body+`"}` || (test.code == 429) != (response.Header().Get("Retry-After") != "") {
			t.Fatal(test, response.Code, response.Body.String())
		}
	}
}
