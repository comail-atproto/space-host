package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/golang-jwt/jwt/v5"
)

func TestInboxLoginIncludesAllResourcesForEveryAdmittedAccount(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "mail.vault"), filepath.Join(dir, "mail.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	accounts := []onboardingbroker.Account{
		{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"},
		{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", PDSOrigin: "https://other-pds.example", SpaceKey: "primary"},
	}
	directory, err := onboardingbroker.NewAccountDirectory(accounts)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &inboxLoginRuntime{vault: vault, directory: directory, grants: map[string]inboxLoginGrant{}}
	for n, account := range accounts {
		cfg := oauthclient.Config{DID: account.DID, Origin: account.PDSOrigin, SpaceKey: account.SpaceKey, ClientID: "https://inbox.example/oauth/client/opaque" + string(rune('a'+n)) + "/steady.json", CallbackURL: "https://inbox.example/oauth/steady/callback", Resolver: testIPResolver{}}
		manager, err := runtime.manager(t.Context(), account, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if oauthclient.ValidateInboxLoginGrant(strings.Fields(manager.ClientMetadata().Scope), account.DID, account.SpaceKey) != nil {
			t.Fatal("an admitted Inbox account did not get all groupware permissions")
		}
		again, err := runtime.manager(t.Context(), account, cfg)
		if err != nil || again != manager {
			t.Fatal("resources did not share one refresh manager")
		}
	}
}

func TestInboxLoginConsumesBootstrappedAccountKey(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "mail.vault"), filepath.Join(dir, "mail.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	legacyID := "https://inbox.example/oauth/client/synthetic/steady.json"
	clientID, err := inboxClientID(legacyID)
	if err != nil {
		t.Fatal(err)
	}
	key, keyID, err := loadInboxClientKey(t.Context(), vault, clientID)
	if err != nil || key == nil || keyID == "" {
		t.Fatalf("create account-bound key: key=%v keyID=%q err=%v", key, keyID, err)
	}
	runtime := &inboxLoginRuntime{vault: vault, grants: map[string]inboxLoginGrant{}}
	name := inboxClientKeyRecordName(clientID)
	if err := runtime.prefetchClientKeys(t.Context(), []string{name}); err != nil {
		t.Fatal(err)
	}
	manager, err := runtime.manager(t.Context(), account, oauthclient.Config{
		DID: account.DID, Origin: account.PDSOrigin, SpaceKey: account.SpaceKey,
		ClientID: legacyID, CallbackURL: "https://inbox.example/oauth/steady/callback", Resolver: testIPResolver{},
	})
	if err != nil {
		t.Fatalf("manager did not use prefetched account key: %v", err)
	}
	if manager.ClientMetadata().ClientID != clientID {
		t.Fatal("manager did not use the account-bound Inbox client identity")
	}
	if len(runtime.bootstrapKeys) != 0 {
		t.Fatal("consumed bootstrap key remained in memory")
	}
	encoded, err := vault.GetRecord(t.Context(), name)
	if err != nil {
		t.Fatalf("bootstrap consumed durable key: %v", err)
	}
	clear(encoded)

	// A sign-in that never finished leaves nothing behind, so the member can start again.
	if err := runtime.release(account, "https://inbox.example/oauth/client/other/steady.json"); err != nil || len(runtime.grants) != 1 {
		t.Fatalf("released another sign-in: %v", err)
	}
	if err := runtime.release(account, legacyID); err != nil || len(runtime.grants) != 0 {
		t.Fatalf("release: %v", err)
	}
	if _, err := vault.GetRecord(t.Context(), name); !errors.Is(err, authvault.ErrNotFound) {
		t.Fatalf("unused key kept: %v", err)
	}
}

func TestInboxLoginGrantResumesAfterRestart(t *testing.T) {
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	t.Run("original", func(t *testing.T) { testInboxResume(t, account) })
	account.SpaceKey = "primary"
	account.PreviousPDSOrigin = "https://old.example"
	account.MailboxReplacementID = strings.Repeat("a", 32)
	account.PersonalMove = true
	t.Run("after move", func(t *testing.T) { testInboxResume(t, account) })
}

func testInboxResume(t *testing.T, account onboardingbroker.Account) {
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "mail.vault"), filepath.Join(dir, "mail.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	scopes, _ := oauthclient.InboxLoginScopes(account.DID, account.SpaceKey)
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	legacyScopes, _ := oauthclient.InboxLoginScopes(account.DID, account.SpaceKey)
	calScopes, _ := oauthclient.CalendarAccountScopes(account.DID, "primary", calendar.CanonicalSpaceType)
	contactScopes, _ := oauthclient.PersonalAccountScopes("contacts", account.DID, "personal")
	fileScopes, _ := oauthclient.PersonalAccountScopes("files", account.DID, "private")
	fullScopes := append(append([]string(nil), legacyScopes...), calScopes[1],
		"space:"+calendar.CanonicalPersonalSpaceType+"?authority="+account.DID+"&skey=personal&collection="+calendar.CanonicalPersonalSpaceType+".properties&collection="+calendar.CanonicalPersonalSpaceType+".sources&action=read&action=create&manage=create",
		contactScopes[1], fileScopes[1])
	_ = scopes
	data := oauth.ClientSessionData{AccountDID: syntax.DID(account.DID), SessionID: "ready-inbox", HostURL: account.PDSOrigin, Scopes: fullScopes, AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", DPoPPrivateKeyMultibase: key.Multibase()}
	if err := vault.SaveSession(t.Context(), data); err != nil {
		t.Fatal(err)
	}
	value := "comail-onboarding-account-v1\x00" + account.DID + "\x00" + account.PDSOrigin + "\x00" + account.SpaceKey
	if account.PersonalMove {
		value += "\x00" + account.MailboxReplacementID
	}
	fingerprint := sha256.Sum256([]byte(value))
	ready, _ := json.Marshal(map[string]any{"version": 1, "accountFingerprint": "sha256-" + hex.EncodeToString(fingerprint[:]), "sessionId": data.SessionID})
	subject := account.DID
	if account.PersonalMove {
		subject = "sha256-" + hex.EncodeToString(fingerprint[:])
	}
	name := sha256.Sum256([]byte("ready\x00" + subject))
	readyName := "ready:" + hex.EncodeToString(name[:])
	if err := vault.SetRecord(t.Context(), readyName, ready, time.Time{}); err != nil {
		t.Fatal(err)
	}
	resolver, err := spacecredential.NewDIDSigningKeyResolverWithResolver("https://plc.directory", false, testIPResolver{})
	if err != nil {
		t.Fatal(err)
	}
	for restart := 0; restart < 2; restart++ {
		runtime := &inboxLoginRuntime{vault: vault, directory: directory, grants: map[string]inboxLoginGrant{}}
		preparer := &brokerAdmissionPreparer{inbox: runtime, vault: vault, brokerOrigin: "https://spaces.example", resolver: resolver, network: testIPResolver{}}
		admission := onboardingbroker.Admission{Account: account, ProvisioningMetadataPath: "/oauth/client/synthetic/provision.json", SteadyMetadataPath: "/oauth/client/synthetic/steady.json"}
		prepared, _, _, err := preparer.prepareOAuth(t.Context(), admission)
		if err != nil || oauthclient.ValidateInboxLoginGrant(strings.Fields(prepared.Steady.ClientMetadata().Scope), account.DID, account.SpaceKey) != nil {
			t.Fatalf("normal login did not use the shared Inbox profile: %v", err)
		}
		driver, err := onboardingbroker.NewExactOAuthDriver(preparer.brokerOrigin, []onboardingbroker.OAuthRuntime{prepared})
		if err != nil {
			t.Fatalf("authenticated metadata was not registered: %v", err)
		}
		if legacy, ok := driver.ClientMetadata(admission.SteadyMetadataPath); !ok || legacy.TokenEndpointAuthMethod != "none" || legacy.JWKS != nil || len(strings.Fields(legacy.Scope)) != 3 {
			t.Fatal("the old mail client metadata changed")
		}
		runtime.driver = driver
		for _, resource := range []oauthclient.InboxResource{oauthclient.InboxMail, oauthclient.InboxCalendar, oauthclient.InboxCalendarProperties, oauthclient.InboxCalendarSources, oauthclient.InboxContacts, oauthclient.InboxFiles} {
			view, err := runtime.acquire(t.Context(), account.DID, account.PDSOrigin, resource)
			if err != nil {
				t.Fatalf("%s grant did not resume after restart: %v", resource, err)
			}
			view.Close()
		}
		if _, err := runtime.acquire(t.Context(), account.DID, "https://foreign.example", oauthclient.InboxFiles); err == nil {
			t.Fatal("a different provider reused the login grant")
		}
		if restart == 1 {
			if err := vault.DeleteRecord(t.Context(), readyName); err != nil {
				t.Fatal(err)
			}
			if _, err := runtime.acquire(t.Context(), account.DID, account.PDSOrigin, oauthclient.InboxFiles); !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
				t.Fatal("withdrawn ready login retained Files authority", err)
			}
		}
	}
}

func TestInboxPrivateCalendarRequestDoesNotOpenPublicConsentVault(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(dir, "public-consent-storage-disabled")
	if err := os.WriteFile(blocked, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	c := calendarConfig{
		Enabled: true, PerAccount: true, Epoch: officialspaces.CalendarPinnedEpoch,
		InboxIssuer: "https://inbox.example", InboxAssertionKeyFile: filepath.Join(dir, "inbox-key"),
		VaultFile: filepath.Join(blocked, "calendar.vault"), VaultKeyFile: filepath.Join(blocked, "calendar.key"),
	}
	if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	builds := 0
	runtime := newCalendarAccountsRuntime("https://spaces.example", c, directory, nil, func(_ context.Context, selected calendarConfig, vault *authvault.Store) (http.Handler, error) {
		builds++
		if vault != nil {
			t.Fatal("private Inbox request received the public-consent vault")
		}
		if selected.Epoch != officialspaces.CalendarCanonicalEpoch || selected.OwnerDID != account.DID || selected.SpaceKey != "primary" {
			t.Fatalf("Inbox calendar did not use the consented canonical target: %+v", selected)
		}
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), nil
	})
	runtime.inboxLogin = true
	defer runtime.Close()

	selected := c
	selected.Epoch = officialspaces.CalendarCanonicalEpoch
	selected = calendarAccountConfig(selected, account)
	assertion := calendarAccountAssertion(selected)
	now := time.Now().UTC()
	request := func(method, path string, body []byte, id string) *httptest.ResponseRecorder {
		digest := sha256.Sum256(body)
		claims := calendarapi.ActorClaims{
			CalendarID: assertion.CalendarID, SpaceURI: assertion.SpaceURI, OwnerDID: assertion.OwnerDID,
			Epoch: assertion.Epoch, ProfileID: assertion.OwnerProfileID, Method: method,
			RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: assertion.Issuer, Subject: account.DID, Audience: jwt.ClaimStrings{assertion.Audience},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: id,
			},
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := calendarapi.VerifyActorAssertion(token, public, assertion, method, path, body, now); err != nil {
			t.Fatal("test assertion is invalid:", err)
		}
		r := httptest.NewRequest(method, "https://spaces.example"+path, bytes.NewReader(body))
		r.RequestURI = path
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, r)
		return w
	}
	response := request(http.MethodGet, "/calendar/api/v1/calendars", nil, "private-inbox-calendar-request-1")
	if response.Code != http.StatusNoContent || builds != 1 {
		t.Fatalf("private Inbox calendar request = %d builds=%d", response.Code, builds)
	}
	publicBody := []byte("{\"requestId\":\"public-consent-request-1\"}")
	response = request(http.MethodPost, "/calendar/api/v1/public/start", publicBody, "public-inbox-calendar-request-1")
	if response.Code != http.StatusServiceUnavailable || builds != 1 {
		t.Fatalf("unavailable public storage = %d builds=%d", response.Code, builds)
	}
	response = request(http.MethodGet, "/calendar/api/v1/calendars", nil, "private-inbox-calendar-request-2")
	if response.Code != http.StatusNoContent || builds != 1 {
		t.Fatalf("public storage failure blocked cached private calendar: %d builds=%d", response.Code, builds)
	}
	if _, err := os.Stat(c.VaultFile); err == nil {
		t.Fatal("private Inbox request opened the public-consent vault")
	}
}

func TestReplacementCalendarAsksForItsOwnConsent(t *testing.T) {
	c, vault, options, providerRequests, _, _ := calendarBuildFixture(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	const broker = "https://spaces.example"
	account := onboardingbroker.Account{
		DID: c.OwnerDID, SpaceKey: "primary", PDSOrigin: "https://new.example", PreviousPDSOrigin: c.OwnerPDSOrigin,
		MailboxReplacementID: "0123456789abcdef0123456789abcdef", ReplaceCalendar: true,
	}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	options.inbox = &inboxLoginRuntime{}
	options.network = testIPResolver{}
	keys := options.signingKeys.(calendarKeys)
	keys.origin = account.PDSOrigin
	options.signingKeys, options.repoKeys = &keys, &keys
	runtime := newCalendarAccountsRuntime(broker, c, directory, vault, func(ctx context.Context, selected calendarConfig, store *authvault.Store) (http.Handler, error) {
		if selected.OwnerPDSOrigin != account.PDSOrigin || store != vault {
			t.Fatal("expected the new server and the independent Calendar vault")
		}
		handler, err := buildCalendarAccountHandler(ctx, broker, selected, store, options)
		if err != nil {
			t.Fatal(err)
		}
		return handler, nil
	})
	runtime.inboxLogin = true
	defer runtime.Close()
	c.Epoch = officialspaces.CalendarCanonicalEpoch
	selected := calendarAccountConfig(c, account)
	assertion := calendarAccountAssertion(selected)
	request := func(method, path, body string, signed bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, broker+path, strings.NewReader(body))
		r.RequestURI = path
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if signed {
			digest := sha256.Sum256([]byte(body))
			now := time.Now().UTC()
			claims := calendarapi.ActorClaims{
				CalendarID: assertion.CalendarID, SpaceURI: assertion.SpaceURI, OwnerDID: assertion.OwnerDID,
				Epoch: assertion.Epoch, ProfileID: assertion.OwnerProfileID, Method: method,
				RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
				RegisteredClaims: jwt.RegisteredClaims{Issuer: assertion.Issuer, Subject: account.DID,
					Audience: jwt.ClaimStrings{assertion.Audience}, IssuedAt: jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "test-calendar-recovery-request"},
			}
			token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, r)
		return response
	}
	now := time.Now().UTC()
	discoveryToken, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{
		Issuer: c.InboxIssuer, Subject: account.DID, Audience: jwt.ClaimStrings{calendarapi.DiscoveryAudience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)),
		ID: "test-calendar-recovery-discovery",
	}).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	discoveryRequest := httptest.NewRequest(http.MethodGet, broker+calendarapi.DiscoveryPath, nil)
	discoveryRequest.Header.Set("Authorization", "Bearer "+discoveryToken)
	discovery := httptest.NewRecorder()
	runtime.ServeHTTP(discovery, discoveryRequest)
	var target struct {
		ProfileID     string `json:"profileId"`
		ReplacementID string `json:"replacementId"`
	}
	if discovery.Code != http.StatusOK || json.Unmarshal(discovery.Body.Bytes(), &target) != nil ||
		target.ProfileID != assertion.OwnerProfileID || target.ReplacementID != account.MailboxReplacementID {
		t.Fatalf("wrong recovery discovery target: %d %s", discovery.Code, discovery.Body)
	}
	response := request(http.MethodGet, "/calendar/api/v1/calendars", "", true)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"authorizationProfile":"owner-data"`) {
		t.Fatalf("Calendar opened without fresh consent or returned the wrong error: %d %s", response.Code, response.Body)
	}
	metadataPath := "/oauth/calendar/owner/client/" + selected.OwnerProfileID + "/metadata.json"
	response = request(http.MethodGet, metadataPath, "", false)
	var metadata oauth.ClientMetadata
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &metadata) != nil ||
		!strings.Contains(metadata.Scope, "email.atmos.calendar") || strings.Contains(metadata.Scope, "email.atmos.mailbox") {
		t.Fatalf("wrong OAuth metadata: %d %s", response.Code, response.Body)
	}
	response = request(http.MethodPost, "/calendar/api/v1/owner/data/start", `{"requestId":"calendar-recovery-test-1"}`, true)
	var consent calendarapi.AuthorizationResult
	if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &consent) != nil || consent.Ticket == "" {
		t.Fatalf("Calendar did not issue a browser ticket: %d %s", response.Code, response.Body)
	}
	keys.origin = account.PreviousPDSOrigin
	response = request(http.MethodGet, "/oauth/calendar/tickets/"+consent.Ticket, "", false)
	if response.Code != http.StatusServiceUnavailable || providerRequests.Load() != 0 {
		t.Fatal("attempted consent after the DID stopped resolving to the approved server")
	}
}

func TestInboxPrivateCalendarHandlerBuildsWithoutPublicConsentVault(t *testing.T) {
	c, _, options, _, _, _ := calendarBuildFixture(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	options.inbox = &inboxLoginRuntime{}
	h, err := buildCalendarAccountHandler(t.Context(), "https://spaces.comail.at", c, nil, options)
	if err != nil || h == nil {
		t.Fatal("private Inbox handler required public-consent storage", err)
	}
	assertion := calendarAccountAssertion(c)
	path := "/calendar/api/v1/calendars"
	digest := sha256.Sum256(nil)
	now := time.Now().UTC()
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, calendarapi.ActorClaims{
		CalendarID: assertion.CalendarID, SpaceURI: assertion.SpaceURI, OwnerDID: assertion.OwnerDID,
		Epoch: assertion.Epoch, ProfileID: assertion.OwnerProfileID, Method: http.MethodGet,
		RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: assertion.Issuer, Subject: c.OwnerDID, Audience: jwt.ClaimStrings{assertion.Audience},
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)),
			ID: "private-inbox-handler-request-1",
		},
	}).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at"+path, nil)
	request.RequestURI = path
	request.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || response.Body.String() != "{\"error\":\"authorization_required\",\"authorizationProfile\":\"owner-data\"}\n" {
		t.Fatal("private handler did not reach the existing shared-grant boundary", response.Code, response.Body.String())
	}
}

func TestInboxCalendarExposesOnlyTheSeparatePublicConsentProfile(t *testing.T) {
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := calendarConfig{Enabled: true, PerAccount: true, Epoch: officialspaces.CalendarCanonicalEpoch, VaultFile: filepath.Join(dir, "calendar.vault"), VaultKeyFile: filepath.Join(dir, "calendar.key")}
	builds := 0
	runtime := newCalendarAccountsRuntime("https://spaces.example", c, directory, nil, func(_ context.Context, _ calendarConfig, vault *authvault.Store) (http.Handler, error) {
		builds++
		if vault == nil {
			t.Fatal("public consent did not receive its encrypted vault")
		}
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), nil
	})
	runtime.inboxLogin = true
	defer runtime.Close()
	selected := calendarAccountConfig(c, account)
	publicProfile := calendarAccountProfile(selected, "owner-public")
	publicPath := "/oauth/calendar/owner/client/" + publicProfile + "/metadata.json"
	response := httptest.NewRecorder()
	runtime.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example"+publicPath, nil))
	if response.Code != http.StatusNoContent || builds != 1 {
		t.Fatalf("public consent route = %d builds=%d", response.Code, builds)
	}
	privatePath := "/oauth/calendar/owner/client/" + selected.OwnerProfileID + "/metadata.json"
	response = httptest.NewRecorder()
	runtime.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://spaces.example"+privatePath, nil))
	if response.Code != http.StatusNoContent || builds != 1 {
		t.Fatalf("Inbox did not expose incremental private Calendar consent: status=%d builds=%d", response.Code, builds)
	}
}

func TestInboxResourcesOfferIncrementalOAuthConsent(t *testing.T) {
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	contacts, files := *configuredContacts(), *configuredFiles()
	contacts.ReturnURL = "https://inbox.comail.at/en/contacts"
	contacts.VaultFile, contacts.VaultKeyFile = filepath.Join(dir, "contacts.vault"), filepath.Join(dir, "contacts.key")
	files.VaultFile, files.VaultKeyFile = filepath.Join(dir, "files.vault"), filepath.Join(dir, "files.key")
	options := contactBuildOptions{inbox: &inboxLoginRuntime{directory: directory}}
	contactRuntime := newContactsAccountsRuntime("https://spaces.example", contacts, directory, options)
	fileRuntime := newFilesAccountsRuntime("https://spaces.example", files, directory, options)
	defer contactRuntime.Close()
	defer fileRuntime.Close()
	wantIncludes := map[string]string{
		"contacts": oauthclient.PermissionContactsScope,
		"files":    oauthclient.PermissionFilesScope,
	}
	for _, runtime := range []*groupwareAccountsRuntime{contactRuntime, fileRuntime} {
		path := "/oauth/" + runtime.kind + "/client/" + runtime.profile(account) + "/metadata.json"
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, httptest.NewRequest("GET", "https://spaces.example"+path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), wantIncludes[runtime.kind]) {
			t.Fatalf("%s did not expose incremental permission-set metadata: HTTP %d %s", runtime.kind, response.Code, response.Body.String())
		}
	}
}

func TestInboxFilesPromptIncrementalConsentWithoutBlockingStart(t *testing.T) {
	_, _, fixture, calls, _, _ := calendarBuildFixture(t)
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	options := contactBuildOptions{inbox: &inboxLoginRuntime{directory: directory}, network: testIPResolver{}, signingKeys: fixture.signingKeys, repoKeys: fixture.repoKeys}
	c := filesAccountConfig(*configuredFiles(), account)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c.VaultFile, c.VaultKeyFile = filepath.Join(dir, "files.vault"), filepath.Join(dir, "files.key")
	services, err := buildFilesServices(t.Context(), "https://spaces.example", c, options)
	if err != nil {
		t.Fatal(err)
	}
	defer services.cleanup()
	if services.browser == nil {
		t.Fatal("Files did not expose an incremental consent flow")
	}
	if !errors.Is(services.access.Verify(t.Context()), fileapi.ErrAuthorizationRequired) {
		t.Fatal("Files did not require authorization when Inbox has no Files grant")
	}
	if services.authority != nil {
		t.Fatal("Inbox consent bypassed private-byte qualification")
	}
	if calls.Load() != 0 {
		t.Fatal("Files contacted the PDS without consent")
	}
}

func TestInboxLoginRequiresAllAccountResources(t *testing.T) {
	if runtime, err := newInboxLoginRuntime(config{}, nil, false); err != nil || runtime != nil {
		t.Fatal("combined login must be explicitly activated after qualification")
	}
	complete := config{InboxLoginEnabled: true, AuthorityEnabled: true,
		Calendar: &calendarConfig{Enabled: true, PerAccount: true},
		Contacts: &contactsConfig{Enabled: true, PerAccount: true},
		Files:    &filesConfig{Enabled: true, PerAccount: true}}
	if err := validateInboxLogin(complete); err != nil {
		t.Fatal(err)
	}
	for _, missing := range []string{"mail", "calendar", "contacts", "files"} {
		c := complete
		switch missing {
		case "mail":
			c.AuthorityEnabled = false
		case "calendar":
			c.Calendar = nil
		case "contacts":
			c.Contacts = nil
		case "files":
			c.Files = nil
		}
		if validateInboxLogin(c) == nil {
			t.Fatalf("combined login accepted missing %s", missing)
		}
	}
	if _, err := newInboxLoginRuntime(complete, nil, false); err == nil {
		t.Fatal("combined login accepted an absent encrypted vault")
	}
}

func TestInboxLoginAuthenticatesTheServerAndKeepsItsKeyAfterRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "auth.vault"), filepath.Join(dir, "auth.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	account := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://pds.example", SpaceKey: "mail"}
	cfg := oauthclient.Config{DID: account.DID, Origin: account.PDSOrigin, SpaceKey: account.SpaceKey, ClientID: "https://spaces.example/oauth/client/opaque1/steady.json", CallbackURL: "https://spaces.example/oauth/steady/callback", Resolver: testIPResolver{}}
	var first []byte
	for restart := 0; restart < 2; restart++ {
		runtime := &inboxLoginRuntime{vault: vault, grants: map[string]inboxLoginGrant{}}
		manager, err := runtime.manager(t.Context(), account, cfg)
		if err != nil {
			t.Fatal(err)
		}
		metadata := manager.ClientMetadata()
		if metadata.TokenEndpointAuthMethod != "private_key_jwt" || metadata.JWKS == nil || len(metadata.JWKS.Keys) != 1 {
			t.Fatal("public OAuth would force consent at every login")
		}
		if metadata.ClientID == cfg.ClientID || metadata.Validate(metadata.ClientID) != nil {
			t.Fatal("authenticated client metadata reused the cached public profile")
		}
		encoded, _ := json.Marshal(metadata)
		if restart == 0 {
			first = encoded
		} else if string(first) != string(encoded) {
			t.Fatal("restart changed the client identity or public key")
		}
		var fields map[string]any
		keyJSON, _ := json.Marshal(metadata.JWKS.Keys[0])
		_ = json.Unmarshal(keyJSON, &fields)
		if _, ok := fields["d"]; ok || metadata.JWKS.Keys[0].Use != "sig" {
			t.Fatal("metadata exposed a private key or omitted its signing use")
		}
	}
}

func TestInboxClientKeyIsIsolatedAndCorruptionDoesNotReplaceIt(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "auth.vault"), filepath.Join(dir, "auth.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	firstID := "https://spaces.example/oauth/client/account1/steady.json"
	secondID := "https://spaces.example/oauth/client/account2/steady.json"
	_, firstKeyID, err := loadInboxClientKey(t.Context(), vault, firstID)
	if err != nil {
		t.Fatal(err)
	}
	_, secondKeyID, err := loadInboxClientKey(t.Context(), vault, secondID)
	if err != nil || secondKeyID == firstKeyID {
		t.Fatal("accounts shared a client key", err)
	}
	digest := sha256.Sum256([]byte(firstID))
	name := "inbox-client-key-v1:" + hex.EncodeToString(digest[:])
	corrupt := []byte(`{"version":1,"clientId":"wrong-client","privateKey":"synthetic-private-key"}`)
	if err := vault.SetRecord(t.Context(), name, corrupt, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadInboxClientKey(t.Context(), vault, firstID); err == nil || strings.Contains(err.Error(), "synthetic-private-key") {
		t.Fatal("corrupt client identity was accepted or disclosed")
	}
	retained, err := vault.GetRecord(t.Context(), name)
	if err != nil || string(retained) != string(corrupt) {
		t.Fatal("corrupt key was silently replaced")
	}
	_, retainedID, err := loadInboxClientKey(t.Context(), vault, secondID)
	if err != nil || retainedID != secondKeyID {
		t.Fatal("another account's key changed")
	}
}

func TestCalendarChangesProviderWithoutRestart(t *testing.T) {
	var origins []string
	c := &calendarAccountsRuntime{inboxLogin: true, handlers: map[string]http.Handler{},
		build: func(_ context.Context, selected calendarConfig, _ *authvault.Store) (http.Handler, error) {
			origins = append(origins, selected.OwnerPDSOrigin)
			return http.NotFoundHandler(), nil
		}}
	a := onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: "https://old.example", SpaceKey: "primary"}
	if _, err := c.handler(t.Context(), a, false); err != nil {
		t.Fatal(err)
	}
	a.PDSOrigin = "https://new.example"
	if _, err := c.handler(t.Context(), a, false); err != nil {
		t.Fatal(err)
	}
	if len(origins) != 2 || origins[1] != a.PDSOrigin {
		t.Fatalf("Calendar kept the old handler: %v", origins)
	}
}
