package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
)

func TestAccountCalendarRoutesEveryAdmittedAccountAndRejectsSubstitution(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := calendarConfig{Enabled: true, PerAccount: true, Epoch: officialspaces.CalendarPinnedEpoch, InboxIssuer: "https://inbox.example", ReturnURL: "https://comail.at/en/calendar", InboxAssertionKeyFile: filepath.Join(dir, "inbox-key"), VaultFile: filepath.Join(dir, "calendar.vault"), VaultKeyFile: filepath.Join(dir, "calendar.key")}
	if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	accounts := []onboardingbroker.Account{}
	for _, letter := range []string{"a", "b", "c"} {
		accounts = append(accounts, onboardingbroker.Account{DID: "did:plc:" + strings.Repeat(letter, 24), PDSOrigin: "https://" + letter + ".example", SpaceKey: "primary"})
	}
	directory, err := onboardingbroker.NewAccountDirectory(accounts)
	if err != nil {
		t.Fatal(err)
	}
	builds := map[string]int{}
	runtime := newCalendarAccountsRuntime("https://spaces.example", c, directory, nil, func(_ context.Context, actor calendarConfig, _ *authvault.Store) (http.Handler, error) {
		builds[actor.OwnerDID]++
		if actor.MemberDID != "" || actor.OwnerPDSOrigin == "" {
			t.Fatal("account got a pilot member or no PDS")
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }), nil
	})
	defer runtime.Close()
	request := func(account onboardingbroker.Account, substitute bool, signingKey ed25519.PrivateKey) int {
		cfg := calendarAccountAssertion(calendarAccountConfig(c, account))
		if substitute {
			cfg.SpaceURI = calendarAccountAssertion(calendarAccountConfig(c, accounts[0])).SpaceURI
		}
		digest := sha256.Sum256(nil)
		now := time.Now().UTC()
		path := "/calendar/api/v1/calendars"
		claims := calendarapi.ActorClaims{CalendarID: cfg.CalendarID, SpaceURI: cfg.SpaceURI, OwnerDID: cfg.OwnerDID, Epoch: cfg.Epoch, ProfileID: cfg.OwnerProfileID, Method: http.MethodGet, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: cfg.Issuer, Subject: account.DID, Audience: jwt.ClaimStrings{cfg.Audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "request-0123456789abcdef"}}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(signingKey)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://spaces.example"+path, nil)
		r.RequestURI = path
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, r)
		return w.Code
	}
	for _, account := range accounts {
		if got := request(account, false, private); got != http.StatusNoContent {
			t.Fatal("admitted account denied", got)
		}
	}
	if got := request(accounts[2], true, private); got != http.StatusUnauthorized {
		t.Fatal("cross-account Space accepted", got)
	}
	_, foreign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := request(accounts[2], false, foreign); got != http.StatusUnauthorized {
		t.Fatal("unsigned admission accepted", got)
	}
	unknown := onboardingbroker.Account{DID: "did:plc:dddddddddddddddddddddddd", PDSOrigin: "https://d.example", SpaceKey: "primary"}
	if got := request(unknown, false, private); got != http.StatusNotFound {
		t.Fatal("account without Spaces setup admitted", got)
	}
	for _, account := range accounts {
		if builds[account.DID] != 1 {
			t.Fatal("invalid request rebuilt an account", builds)
		}
	}
}

func TestAccountCalendarConfigRequiresNoOperatorSelectedIdentities(t *testing.T) {
	c := validTestConfig()
	c.AuthorityEnabled = true
	c.AuthorityTokenFile = "/run/keys/authority"
	c.Calendar = &calendarConfig{Enabled: true, PerAccount: true, Epoch: officialspaces.CalendarPinnedEpoch, InboxIssuer: "https://inbox.example", ReturnURL: "https://comail.at/en/calendar", InboxAssertionKeyFile: "/run/keys/calendar-inbox", VaultFile: "/var/lib/comail/calendar.vault", VaultKeyFile: "/var/lib/comail/calendar.key"}
	if err := validateConfig(c); err != nil {
		t.Fatal(err)
	}
	c.Calendar.MemberDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	if validateConfig(c) == nil {
		t.Fatal("mixed account admission and pilot member accepted")
	}
}

func TestAccountCalendarDiscoveryPreservesTargetsThroughActivationAndRollback(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := calendarConfig{Enabled: true, PerAccount: true, Epoch: officialspaces.CalendarPinnedEpoch, InboxIssuer: "https://inbox.example", InboxAssertionKeyFile: filepath.Join(dir, "assertion.pub"), VaultFile: filepath.Join(dir, "calendar.vault"), VaultKeyFile: filepath.Join(dir, "calendar.key")}
	if err := os.WriteFile(cfg.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	old := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://a.example", SpaceKey: "primary"}
	fresh := onboardingbroker.Account{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", PDSOrigin: "https://b.example", SpaceKey: "primary"}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{old})
	if err != nil {
		t.Fatal(err)
	}
	builds := 0
	build := func(context.Context, calendarConfig, *authvault.Store) (http.Handler, error) {
		builds++
		return http.NotFoundHandler(), nil
	}
	first := newCalendarAccountsRuntime("https://spaces.example", cfg, directory, nil, build)
	if err := first.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	first.Close()
	if _, err := directory.Add(fresh); err != nil {
		t.Fatal(err)
	}
	cfg.PermanentNames = true
	active := newCalendarAccountsRuntime("https://spaces.example", cfg, directory, nil, build)
	defer active.Close()
	discover := func(runtime *calendarAccountsRuntime, actor, audience string) (int, string) {
		t.Helper()
		now := time.Now().UTC()
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{Issuer: cfg.InboxIssuer, Subject: actor, Audience: jwt.ClaimStrings{audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-discovery-0001"}).SignedString(private)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "https://spaces.example"+calendarapi.DiscoveryPath, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, req)
		return response.Code, response.Body.String()
	}
	if code, body := discover(active, fresh.DID, calendarapi.CalendarAudience); code != http.StatusUnauthorized {
		t.Fatalf("wrong purpose: %d %s", code, body)
	}
	if code, body := discover(active, old.DID, calendarapi.DiscoveryAudience); code != http.StatusOK || !strings.Contains(body, "calendarPrototype/primary") {
		t.Fatalf("old target moved: %d %s", code, body)
	}
	code, permanent := discover(active, fresh.DID, calendarapi.DiscoveryAudience)
	if code != http.StatusOK || !strings.Contains(permanent, "email.atmos.calendar/primary") || strings.Contains(permanent, "calendarPrototype") {
		t.Fatalf("new target: %d %s", code, permanent)
	}
	active.Close()
	cfg.PermanentNames = false
	rollback := newCalendarAccountsRuntime("https://spaces.example", cfg, directory, nil, build)
	defer rollback.Close()
	if code, body := discover(rollback, fresh.DID, calendarapi.DiscoveryAudience); code != http.StatusOK || body != permanent {
		t.Fatalf("rollback moved target: %d %s", code, body)
	}
	if builds != 0 {
		t.Fatal("discovery constructed provider runtime")
	}
}
