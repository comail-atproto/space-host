package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func opaqueCalendarID(value byte) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string(value), 32)))
}
func configuredCalendar() *calendarConfig {
	return &calendarConfig{Enabled: true, Epoch: officialspaces.CalendarPinnedEpoch, InboxIssuer: "https://inbox.example", InboxAssertionKeyFile: "/run/credentials/calendar-inbox-assertion-key", OwnerDID: testAccountDID, OwnerPDSOrigin: "https://owner.example", MemberDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", MemberPDSOrigin: "https://member.example", ReturnURL: "https://comail.at/en/calendar", SpaceKey: "shared", Role: "viewer", PolicyID: "policy-one", ExpiresAt: time.Now().UTC().Add(time.Hour), OwnerProfileID: opaqueCalendarID('a'), MembershipProfileID: opaqueCalendarID('b'), MemberProfileID: opaqueCalendarID('c'), OwnerTokenFile: "/run/credentials/calendar-owner-token", VaultFile: "/var/lib/comail/calendar.enc", VaultKeyFile: "/var/lib/comail/calendar.key", OwnerSessionIDFile: "/run/credentials/calendar-data-session", MembershipSessionIDFile: "/run/credentials/calendar-membership-session"}
}
func TestCalendarConfigAllowsOnlyExistingCalendarReturnURLs(t *testing.T) {
	for _, value := range []string{"https://comail.at/en/calendar", "https://comail.at/calendar", "https://inbox.comail.at/en/calendar", "https://inbox.comail.at/calendar"} {
		c := validTestConfig()
		c.Calendar = configuredCalendar()
		c.Calendar.ReturnURL = value
		if err := validateConfig(c); err != nil {
			t.Fatalf("configured calendar route rejected: %q: %v", value, err)
		}
	}
	for _, value := range []string{
		"https://attacker.example/en/calendar", "https://comail.at/en/calendar?next=x", "https://comail.at/calendar/other", "https://comail.at/other", "http://comail.at/en/calendar",
		"http://inbox.comail.at/en/calendar", "https://inbox.comail.at:443/en/calendar", "https://inbox.comail.at.attacker.example/en/calendar", "https://inbox.comail.at@attacker.example/en/calendar",
		"https://user@inbox.comail.at/en/calendar", "https://inbox.comail.at/en/calendar?", "https://inbox.comail.at/en/calendar#other", "https://inbox.comail.at/en/%63alendar", "https://inbox.comail.at//calendar",
	} {
		c := validTestConfig()
		c.Calendar = configuredCalendar()
		c.Calendar.ReturnURL = value
		if err := validateConfig(c); err == nil {
			t.Fatalf("unsafe return URL accepted: %q", value)
		}
	}
}
func TestCalendarConfigIsExplicitAndIsolatesEveryCredentialPath(t *testing.T) {
	c := validTestConfig()
	if c.Calendar != nil {
		t.Fatal("calendar default is enabled")
	}
	c.Calendar = configuredCalendar()
	if err := validateConfig(c); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"disabled", "epoch", "owner invitee", "role", "policy", "wildcard", "owner origin", "member origin", "inbox issuer", "reused profile", "short profile", "expiry", "mail vault", "mail key", "mail bearer", "duplicate calendar file", "relative path", "long Space", "long expiry"} {
		t.Run(mode, func(t *testing.T) {
			c := validTestConfig()
			c.Calendar = configuredCalendar()
			switch mode {
			case "disabled":
				c.Calendar.Enabled = false
			case "epoch":
				c.Calendar.Epoch = officialspaces.PinnedEpoch
			case "owner invitee":
				c.Calendar.MemberDID = c.Calendar.OwnerDID
			case "role":
				c.Calendar.Role = "owner"
			case "policy":
				c.Calendar.PolicyID = "*"
			case "wildcard":
				c.Calendar.SpaceKey = "*"
			case "owner origin":
				c.Calendar.OwnerPDSOrigin = "http://127.0.0.1:49153"
			case "member origin":
				c.Calendar.MemberPDSOrigin = "https://member.example/path"
			case "inbox issuer":
				c.Calendar.InboxIssuer = "https://inbox.example/path"
			case "reused profile":
				c.Calendar.MemberProfileID = c.Calendar.OwnerProfileID
			case "short profile":
				c.Calendar.MemberProfileID = "short"
			case "expiry":
				c.Calendar.ExpiresAt = time.Time{}
			case "mail vault":
				c.Calendar.VaultFile = c.VaultFile
			case "mail key":
				c.Calendar.VaultKeyFile = c.VaultKeyFile
			case "mail bearer":
				c.Calendar.OwnerTokenFile = c.RelayTokenFile
			case "duplicate calendar file":
				c.Calendar.OwnerSessionIDFile = c.Calendar.OwnerTokenFile
			case "relative path":
				c.Calendar.MembershipSessionIDFile = "relative"
			case "long Space":
				c.Calendar.SpaceKey = strings.Repeat("x", 512)
			case "long expiry":
				c.Calendar.ExpiresAt = time.Now().Add(8 * 24 * time.Hour)
			}
			if err := validateConfig(c); err == nil {
				t.Fatal("unsafe calendar config accepted")
			}
		})
	}
}

func TestCalendarRuntimeRecognizesCanonicalAPIRoutes(t *testing.T) {
	runtime := newCalendarRuntime("https://spaces.comail.at", configuredCalendar(), nil, nil)
	for _, path := range []string{
		"/calendar/api/v1/calendars",
		"/calendar/api/v1/events",
		"/calendar/api/v1/events/event_1",
		"/calendar/api/v1/events/event_1/rsvp",
		"/calendar/api/v1/rebuild",
	} {
		if !runtime.knownPath(path) || !calendarapi.KnownPath(path) {
			t.Fatalf("API route not recognized: %s", path)
		}
	}
	for _, path := range []string{
		"/calendar/api/v1/unknown",
		"/calendar/api/v1/events/event_1/other",
		"/calendar/api/v1/events/event_1/rsvp/extra",
	} {
		if runtime.knownPath(path) || calendarapi.KnownPath(path) {
			t.Fatalf("unknown API route recognized: %s", path)
		}
	}
}

func TestCalendarRuntimeServesMemberOAuthMetadataBeforeBuildingRuntime(t *testing.T) {
	config := configuredCalendar()
	builds := 0
	runtime := newCalendarRuntime("https://spaces.comail.at", config, nil, func(context.Context, string) (http.Handler, func(), error) {
		builds++
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), func() {}, nil
	})
	path := "/oauth/calendar/client/" + config.MemberProfileID + "/metadata.json"
	request := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at"+path, nil)
	request.Host = "spaces.comail.at"
	response := httptest.NewRecorder()
	runtime.ServeHTTP(response, request)
	if response.Code != http.StatusOK || builds != 0 {
		t.Fatalf("member client metadata status=%d builds=%d", response.Code, builds)
	}
	var metadata struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
		Scope        string   `json:"scope"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.ClientID != "https://spaces.comail.at"+path || len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != "https://spaces.comail.at/oauth/calendar/callback/"+config.MemberProfileID || oauthclient.ValidateCalendarGrant(strings.Fields(metadata.Scope), config.OwnerDID, config.SpaceKey, false) != nil {
		t.Fatalf("member OAuth metadata is not fixed to its callback/profile: %+v", metadata)
	}
}

func TestCalendarRuntimeRejectsUnverifiedAPICallBeforeBuild(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "inbox-key")
	if err := os.WriteFile(keyFile, []byte(base64.RawURLEncoding.EncodeToString(public)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config := configuredCalendar()
	config.InboxAssertionKeyFile = keyFile
	builds := 0
	runtime := newCalendarRuntime("https://spaces.comail.at", config, func() (string, error) { return strings.Repeat("t", 32), nil }, func(context.Context, string) (http.Handler, func(), error) {
		builds++
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }), func() {}, nil
	})
	for _, authorization := range []string{"", "Bearer invalid"} {
		r := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/calendar/api/v1/calendars", nil)
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || builds != 0 {
			t.Fatalf("unauthenticated API request initialized runtime: status=%d builds=%d", w.Code, builds)
		}
	}
}

func TestCalendarFailureAndCloseLeaveMailAndHealthAvailable(t *testing.T) {
	builds, closes := 0, 0
	build := func(context.Context, string) (http.Handler, func(), error) {
		builds++
		if builds == 1 {
			return nil, nil, errors.New("synthetic-private-calendar-vault-error")
		}
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }), func() { closes++ }, nil
	}
	runtime := newCalendarRuntime("https://spaces.comail.at", configuredCalendar(), func() (string, error) { return strings.Repeat("t", 32), nil }, build)
	root := newRootHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), nil, nil, runtime, nil, nil)
	request := func(method, path string, authorized bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://spaces.comail.at"+path, nil)
		if authorized {
			r.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 32))
		}
		w := httptest.NewRecorder()
		root.ServeHTTP(w, r)
		return w
	}
	if w := request(http.MethodGet, "/calendar/unknown", false); w.Code != http.StatusNotFound || builds != 0 {
		t.Fatal("unknown path initialized calendar")
	}
	if w := request(http.MethodPost, "/calendar/owner/invitation", false); w.Code != http.StatusUnauthorized || builds != 0 {
		t.Fatal("unauthorized request initialized calendar")
	}
	if w := request(http.MethodPost, "/calendar/owner/invitation", true); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "private-calendar") {
		t.Fatal("calendar failure leaked or acknowledged")
	}
	for _, path := range []string{"/mail", "/healthz"} {
		if w := request(http.MethodGet, path, false); w.Code >= 400 || builds != 1 {
			t.Fatal("calendar failure blocked mail/health")
		}
	}
	if w := request(http.MethodPost, "/calendar/owner/invitation", true); w.Code != http.StatusAccepted || builds != 2 {
		t.Fatal("calendar failed to recover on explicit request")
	}
	if w := request(http.MethodPost, "/calendar/owner/invitation", true); w.Code != http.StatusAccepted || builds != 2 {
		t.Fatal("calendar runtime was rebuilt")
	}
	runtime.Close()
	runtime.Close()
	if closes != 1 {
		t.Fatal("calendar cleanup not once")
	}
	if w := request(http.MethodPost, "/calendar/owner/invitation", true); w.Code != http.StatusServiceUnavailable || builds != 2 {
		t.Fatal("closed calendar rebuilt")
	}
	if w := request(http.MethodGet, "/mail", false); w.Code != http.StatusNoContent {
		t.Fatal("closed calendar blocked mail")
	}
}

type calendarSessionFake struct{ closed int }

func (s *calendarSessionFake) Close() { s.closed++ }
func (s *calendarSessionFake) Do(context.Context, *http.Request, string) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}
func (*calendarSessionFake) WithDelegation(ctx context.Context, use func(string) error) error {
	return use("synthetic-private-delegation")
}
func TestCalendarSourcesLeaseOwnerDataAndMembershipSeparately(t *testing.T) {
	target := officialspaces.Target{Origin: "https://owner.example", RepoDID: testAccountDID, SpaceURI: "at://" + testAccountDID + "/space/email.atmos.calendarPrototype/shared", Epoch: officialspaces.CalendarPinnedEpoch}
	data := &calendarSessionFake{}
	reader := &calendarSessionFake{}
	exchanges := 0
	source := &calendarOwnerSource{target: target, acquire: func(context.Context) (calendarOwnerSession, error) { return data, nil }, exchange: func(_ context.Context, member spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		exchanges++
		if err := member.WithDelegation(t.Context(), func(token string) error {
			if token != "synthetic-private-delegation" {
				t.Fatal("wrong delegation source")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return reader, nil
	}}
	if source.SnapshotReaderDID() != testAccountDID {
		t.Fatal("owner reads did not opt into the verified snapshot cache")
	}
	wrong := target
	wrong.RepoDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := source.AcquireReader(t.Context(), wrong); !errors.Is(err, repository.ErrTarget) || exchanges != 0 {
		t.Fatal("foreign source admitted")
	}
	got, err := source.AcquireReader(t.Context(), target)
	if err != nil || got != reader || data.closed != 1 || reader.closed != 0 || exchanges != 1 {
		t.Fatal("reader did not exchange/release owner OAuth")
	}
	got.Close()
	got, err = source.AcquireWriter(t.Context(), target)
	if err != nil || got != data || data.closed != 1 {
		t.Fatal("writer lease was not held")
	}
	got.Close()
	management := &calendarSessionFake{}
	doer := calendarMembershipDoer{acquire: func(context.Context) (officialspaces.ScopedDoer, error) { return management, nil }}
	if _, err := doer.Do(t.Context(), httptest.NewRequest(http.MethodGet, "https://owner.example/xrpc/com.atproto.space.getSpace", nil), "com.atproto.space.getSpace"); err != nil || management.closed != 1 || data.closed != 2 {
		t.Fatal("membership reused data session or leaked lease")
	}
	got, err = source.AcquireReader(t.Context(), target)
	if err != nil || exchanges != 2 {
		t.Fatal("later read did not acquire a fresh credential")
	}
	got.Close()
}

type calendarKeys struct {
	origin string
	public atcrypto.PublicKey
}

func (k calendarKeys) ResolveCredentialKey(context.Context, syntax.DID, string, bool) (atcrypto.PublicKey, error) {
	return k.public, nil
}
func (k calendarKeys) ResolveSpaceHost(context.Context, syntax.DID, bool) (string, error) {
	return k.origin, nil
}
func (k calendarKeys) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return k.origin, k.public, nil
}
func calendarBuildFixture(t *testing.T) (calendarConfig, *authvault.Store, calendarBuildOptions, *atomic.Int32, string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := *configuredCalendar()
	c.VaultFile, c.VaultKeyFile = filepath.Join(dir, "calendar.enc"), filepath.Join(dir, "calendar.key")
	c.OwnerSessionIDFile, c.MembershipSessionIDFile = filepath.Join(dir, "data-session"), filepath.Join(dir, "membership-session")
	c.InboxAssertionKeyFile = filepath.Join(dir, "inbox-assertion-key")
	publicAssertionKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedAssertionKey := base64.RawURLEncoding.EncodeToString(publicAssertionKey)
	if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(encodedAssertionKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(c.VaultFile, c.VaultKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	calls := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/oauth/revoke" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	c.OwnerPDSOrigin, c.MemberPDSOrigin = server.URL, server.URL
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := key.PublicKey()
	keys := calendarKeys{origin: server.URL, public: public}
	opts := calendarBuildOptions{allowHTTP: true, signingKeys: keys, repoKeys: keys}
	ownerID := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("o", 16)))
	membershipID := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("m", 16)))
	for _, ref := range []struct {
		path, id   string
		membership bool
	}{{c.OwnerSessionIDFile, ownerID, false}, {c.MembershipSessionIDFile, membershipID, true}} {
		if err := os.WriteFile(ref.path, []byte(ref.id+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		scopes, _ := oauthclient.CalendarScopes(c.OwnerDID, c.SpaceKey, true)
		if ref.membership {
			scopes, _ = oauthclient.CalendarMembershipScopes(c.OwnerDID, c.SpaceKey)
		}
		data := oauth.ClientSessionData{AccountDID: syntax.DID(c.OwnerDID), SessionID: ref.id, HostURL: server.URL, AuthServerURL: server.URL, AuthServerTokenEndpoint: server.URL + "/oauth/token", AuthServerRevocationEndpoint: server.URL + "/oauth/revoke", AccessToken: "synthetic-private-access", RefreshToken: "synthetic-private-refresh", Scopes: scopes, DPoPPrivateKeyMultibase: key.Multibase()}
		if err := vault.SaveSession(t.Context(), data); err != nil {
			t.Fatal(err)
		}
	}
	return c, vault, opts, calls, ownerID, membershipID
}
func TestCalendarBuilderUsesRealManagersAndKeepsMisconfiguredReferencesIntact(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			c, vault, opts, calls, ownerID, membershipID := calendarBuildFixture(t)
			if !legacy {
				for _, ref := range []struct{ profile, id, path string }{
					{c.OwnerProfileID, ownerID, c.OwnerSessionIDFile}, {c.MembershipProfileID, membershipID, c.MembershipSessionIDFile},
				} {
					if err := calendarprofile.Promote(t.Context(), vault, ref.profile, ref.id); err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(ref.path); err != nil {
						t.Fatal(err)
					}
				}
				c.OwnerSessionIDFile, c.MembershipSessionIDFile = "", ""
			}
			token := strings.Repeat("t", 32)
			h, close, err := buildCalendarHandler(t.Context(), "https://spaces.comail.at", c, token, nil, opts)
			if err != nil || h == nil || close == nil || calls.Load() != 0 {
				t.Fatal("real calendar runtime did not build without network operations")
			}
			defer close()
			// Grant replacement must fail before Manager's rejected-session revocation.
			data, err := vault.GetSession(t.Context(), syntax.DID(c.OwnerDID), ownerID)
			if err != nil {
				t.Fatal(err)
			}
			data.Scopes, _ = oauthclient.CalendarMembershipScopes(c.OwnerDID, c.SpaceKey)
			if err := vault.SaveSession(t.Context(), *data); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "https://spaces.comail.at/calendar/owner/invitation", strings.NewReader("{}"))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
				t.Fatal("misconfigured grant was sent or revoked")
			}
			for _, id := range []string{ownerID, membershipID} {
				if _, err := vault.GetSession(t.Context(), syntax.DID(c.OwnerDID), id); err != nil {
					t.Fatal("owner cleanup handle erased")
				}
			}
			misconfigured, closeMisconfigured, err := buildCalendarHandler(t.Context(), "https://spaces.comail.at", c, token, nil, opts)
			if err != nil || misconfigured == nil || closeMisconfigured == nil || calls.Load() != 0 {
				t.Fatal("runtime could not build before request-time grant validation")
			}
			defer closeMisconfigured()
			r = httptest.NewRequest(http.MethodPost, "https://spaces.comail.at/calendar/owner/invitation", strings.NewReader("{}"))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Content-Type", "application/json")
			w = httptest.NewRecorder()
			misconfigured.ServeHTTP(w, r)
			if w.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
				t.Fatal("swapped stored grant was used")
			}
		})
	}
}
func TestCalendarOwnerMetadataDoesNotRequireSecretsOrMutateOwnerSessions(t *testing.T) {
	c := configuredCalendar()
	runtime := newCalendarRuntime("https://spaces.comail.at", c, func() (string, error) { t.Fatal("metadata read a bearer"); return "", nil }, func(context.Context, string) (http.Handler, func(), error) {
		t.Fatal("metadata opened calendar vault")
		return nil, nil, nil
	})
	defer runtime.Close()
	for _, profile := range []string{c.OwnerProfileID, c.MembershipProfileID} {
		r := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/oauth/calendar/owner/client/"+profile+"/metadata.json", nil)
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, r)
		var metadata oauth.ClientMetadata
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &metadata) != nil || metadata.ClientID != r.URL.String() || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("owner metadata unavailable")
		}
		var err error
		if profile == c.OwnerProfileID {
			err = oauthclient.ValidateCalendarGrant(strings.Fields(metadata.Scope), c.OwnerDID, c.SpaceKey, true)
		} else {
			err = oauthclient.ValidateCalendarMembershipGrant(strings.Fields(metadata.Scope), c.OwnerDID, c.SpaceKey)
		}
		if err != nil || len(metadata.RedirectURIs) != 1 || strings.Contains(w.Body.String(), c.MemberDID) {
			t.Fatal("owner metadata broadened scope or exposed invitee")
		}
	}
}

func TestCalendarFailedInitializationCanReadCorrectedBearerOnNextRequest(t *testing.T) {
	token := strings.Repeat("a", 32)
	runtime := newCalendarRuntime("https://spaces.comail.at", configuredCalendar(), func() (string, error) { return token, nil }, func(_ context.Context, token string) (http.Handler, func(), error) {
		if token == strings.Repeat("a", 32) {
			return nil, nil, errors.New("misconfigured calendar bearer")
		}
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }), nil, nil
	})
	defer runtime.Close()
	request := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://spaces.comail.at/calendar/owner/invitation", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, r)
		return w
	}
	if w := request(); w.Code != http.StatusServiceUnavailable {
		t.Fatal("bad bearer configuration acknowledged")
	}
	token = strings.Repeat("b", 32)
	if w := request(); w.Code != http.StatusOK {
		t.Fatal("failed initialization retained invalid bearer")
	}
}

func TestCalendarInitializingRequestDoesNotBlockMailAndReleasesFailedBuild(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	var closes atomic.Int32
	runtime := newCalendarRuntime("https://spaces.comail.at", configuredCalendar(),
		func() (string, error) { return strings.Repeat("t", 32), nil },
		func(ctx context.Context, _ string) (http.Handler, func(), error) {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, func() { closes.Add(1) }, errors.New("synthetic failed initialization")
		})
	t.Cleanup(func() { unblock.Do(func() { close(release) }); runtime.Close() })
	root := newRootHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), nil, nil, runtime, nil, nil)
	done := make(chan int, 1)
	go func() {
		r := httptest.NewRequest(http.MethodPost, "https://spaces.comail.at/calendar/owner/invitation", nil)
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 32))
		w := httptest.NewRecorder()
		root.ServeHTTP(w, r)
		done <- w.Code
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("calendar did not begin initialization")
	}
	for _, path := range []string{"/mail", "/healthz"} {
		w := httptest.NewRecorder()
		root.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://spaces.comail.at"+path, nil))
		if w.Code >= 400 {
			t.Fatal("initializing calendar blocked mail or health")
		}
	}
	unblock.Do(func() { close(release) })
	select {
	case status := <-done:
		if status != http.StatusServiceUnavailable || closes.Load() != 1 {
			t.Fatal("failed runtime leaked resources or acknowledged success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("calendar initialization did not finish")
	}
}

func TestCalendarConfigAllowsVaultManagedReferencesAndValidatesLegacyPaths(t *testing.T) {
	for _, refs := range []struct{ owner, membership string }{
		{}, {owner: "/run/keys/legacy-owner"}, {membership: "/run/keys/legacy-membership"},
	} {
		c := validTestConfig()
		c.Calendar = configuredCalendar()
		c.Calendar.OwnerSessionIDFile, c.Calendar.MembershipSessionIDFile = refs.owner, refs.membership
		if err := validateConfig(c); err != nil {
			t.Errorf("optional legacy references rejected: %v", err)
		}
	}
	for _, mode := range []string{"relative owner", "relative membership", "duplicate references", "owner reuses bearer", "membership reuses mail vault", "missing bearer", "missing vault", "missing key", "missing assertion"} {
		t.Run(mode, func(t *testing.T) {
			c := validTestConfig()
			c.Calendar = configuredCalendar()
			c.Calendar.OwnerSessionIDFile, c.Calendar.MembershipSessionIDFile = "", ""
			switch mode {
			case "relative owner":
				c.Calendar.OwnerSessionIDFile = "legacy-owner"
			case "relative membership":
				c.Calendar.MembershipSessionIDFile = "legacy-member"
			case "duplicate references":
				c.Calendar.OwnerSessionIDFile, c.Calendar.MembershipSessionIDFile = "/run/keys/legacy", "/run/keys/legacy"
			case "owner reuses bearer":
				c.Calendar.OwnerSessionIDFile = c.Calendar.OwnerTokenFile
			case "membership reuses mail vault":
				c.Calendar.MembershipSessionIDFile = c.VaultFile
			case "missing bearer":
				c.Calendar.OwnerTokenFile = ""
			case "missing vault":
				c.Calendar.VaultFile = ""
			case "missing key":
				c.Calendar.VaultKeyFile = ""
			case "missing assertion":
				c.Calendar.InboxAssertionKeyFile = ""
			}
			if err := validateConfig(c); err == nil {
				t.Fatal("invalid credential/reference path accepted")
			}
		})
	}
}

func TestCalendarOAuthMetadataHasInboxIdentity(t *testing.T) {
	const origin = "https://spaces.comail.at"
	c := configuredPersonalCalendar()
	c.Personal.OwnerSourcesProfileID = opaqueCalendarID('f')
	c.Personal.MemberSourcesProfileID = opaqueCalendarID('g')
	for path, body := range calendarOAuthMetadata(origin, *c) {
		var doc oauth.ClientMetadata
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.ClientName == nil || *doc.ClientName != "Comail Inbox" || doc.ClientURI == nil || *doc.ClientURI != origin || doc.LogoURI == nil || *doc.LogoURI != "https://comail.at/cammie-favicon.png" || doc.TosURI == nil || *doc.TosURI != "https://comail.at/terms" || doc.PolicyURI == nil || *doc.PolicyURI != "https://comail.at/privacy" {
			t.Errorf("missing product identity at %s", path)
		}
	}
}
