package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"github.com/comail-atproto/space-host/internal/atmailapi"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAtmailConfigDefaultAndValidation(t *testing.T) {
	c := validTestConfig()
	if c.Atmail != nil || validateAtmailConfig(c) != nil {
		t.Fatal("Atmail enabled by default")
	}
	c.AuthorityEnabled = true
	c.InboxLoginEnabled = true
	c.Atmail = &atmailConfig{Enabled: true, PerAccount: true, InboxIssuer: "https://inbox.example", InboxAssertionKeyFile: "/run/credentials/atmail-assertion"}
	if err := validateAtmailConfig(c); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*config){func(c *config) { c.Atmail.Enabled = false }, func(c *config) { c.Atmail.PerAccount = false }, func(c *config) { c.AuthorityEnabled = false }, func(c *config) { c.InboxLoginEnabled = false }, func(c *config) { c.Atmail.InboxIssuer = "http://inbox.example" }, func(c *config) { c.Atmail.InboxAssertionKeyFile = "relative" }, func(c *config) { c.Atmail.InboxAssertionKeyFile = c.VaultKeyFile }} {
		changed := c
		copy := *c.Atmail
		changed.Atmail = &copy
		change(&changed)
		if validateAtmailConfig(changed) == nil {
			t.Fatal("accepted invalid Atmail configuration")
		}
	}
}
func TestAtmailRoutesAreOptIn(t *testing.T) {
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	atmail := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	for _, enabled := range []bool{false, true} {
		var optional []http.Handler
		if enabled {
			optional = append(optional, atmail)
		}
		root := newRootHandler(fallback, nil, nil, nil, nil, nil, optional...)
		w := httptest.NewRecorder()
		root.ServeHTTP(w, httptest.NewRequest("POST", "https://broker.example/atmail/api/v1/sync", nil))
		want := 404
		if enabled {
			want = 204
		}
		if w.Code != want {
			t.Fatal(w.Code)
		}
	}
}

func TestAtmailRuntimeUsesOnlySignedAdmittedMember(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "assertion.pub")
	if err := os.WriteFile(keyPath, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	other := "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{{DID: actor, PDSOrigin: "https://pds.example", SpaceKey: "primary"}})
	if err != nil {
		t.Fatal(err)
	}
	runtime := newAtmailAccountsRuntime("https://broker.example", atmailConfig{Enabled: true, PerAccount: true, InboxIssuer: "https://inbox.example", InboxAssertionKeyFile: keyPath}, directory, contactBuildOptions{inbox: &inboxLoginRuntime{directory: directory}})
	defer runtime.Close()
	for _, test := range []struct {
		subject, owner string
		wrongKey       bool
		want           int
	}{{actor, actor, false, 409}, {other, other, false, 404}, {actor, other, false, 401}, {actor, actor, true, 401}} {
		space := "at://" + test.subject + "/space/network.atmail.mailbox/atmail"
		now := time.Now()
		digest := sha256.Sum256([]byte(`{}`))
		claims := fileapi.ActorClaims{SpaceURI: space, OwnerDID: test.owner, Epoch: officialspaces.AtmailMailboxPinnedEpoch, ProfileID: groupwareAccountProfile("atmail", space), Method: "POST", RequestTarget: "/atmail/api/v1/sync", BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: "https://inbox.example", Subject: test.subject, Audience: jwt.ClaimStrings{atmailapi.Audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: "synthetic-request-123"}}
		signer := private
		if test.wrongKey {
			_, signer, err = ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(signer)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "https://broker.example/atmail/api/v1/sync", strings.NewReader(`{}`))
		r.RequestURI = "/atmail/api/v1/sync"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, r)
		if w.Code != test.want {
			t.Fatal(test.subject, w.Code, w.Body)
		}
	}
}
