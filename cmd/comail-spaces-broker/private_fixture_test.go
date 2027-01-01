package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/golang-jwt/jwt/v5"
)

func testPrivateFixtureConfig() config {
	configured := validTestConfig()
	configured.BrokerOrigin = "https://broker.fixture.example"
	configured.ReturnURL = "https://broker.fixture.example/webmail/login"
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/tmp/staging-authority"
	configured.PLCOrigin = "https://plc.fixture.example"
	configured.Accounts[0].Handle = "alice.fixture.example"
	configured.Accounts[0].PDSOrigin = "https://alpha.fixture.example"
	configured.Accounts[0].SpaceHostOrigin = configured.Accounts[0].PDSOrigin
	configured.PrivateFixture = &oauthclient.PrivateFixture{
		PDSOrigin:      configured.Accounts[0].PDSOrigin,
		PLCOrigin:      configured.PLCOrigin,
		MetadataOrigin: "https://meta.app.fixture.example",
		SocketPath:     "/run/space-host-fixture.sock",
		CAFile:         "/run/space-host-fixture/ca.crt",
	}
	return configured
}

func secondFixtureAccount(configured config) accountConfig {
	account := configured.Accounts[0]
	account.DID = "did:plc:cccccccccccccccccccccccc"
	account.Handle = "carol.fixture.example"
	account.ProvisioningMetadataPath = "/oauth/client/tX3aQ6/provision.json"
	account.SteadyMetadataPath = "/oauth/client/tX3aQ6/steady.json"
	return account
}

func TestPrivateFixtureConfigAllowsOnlyItsSyntheticMailboxes(t *testing.T) {
	configured := testPrivateFixtureConfig()
	if err := validateConfig(configured); err != nil {
		t.Fatal(err)
	}
	wrong := configured
	wrong.PLCOrigin = "https://plc.directory"
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed public PLC in fixture mode")
	}
	wrong = configured
	wrong.BrokerOrigin = "https://atmos-relay-staging.foreign.example"
	wrong.ReturnURL = wrong.BrokerOrigin + "/webmail/login"
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed another staging origin in fixture mode")
	}
	wrong = configured
	wrong.InboxSharedOAuthKeyFile = "/run/keys/shared"
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed shared Inbox OAuth in fixture mode")
	}
	carol := secondFixtureAccount(configured)
	configured.Accounts = append(configured.Accounts, carol)
	if err := validateConfig(configured); err != nil {
		t.Fatalf("rejected two configured fixture mailboxes: %v", err)
	}
	third := carol
	third.DID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	third.Handle = "bob.fixture.example"
	third.ProvisioningMetadataPath = "/oauth/client/b34Hnz/provision.json"
	third.SteadyMetadataPath = "/oauth/client/b34Hnz/steady.json"
	wrong = configured
	wrong.Accounts = append(configured.Accounts, third)
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed three configured fixture mailboxes")
	}
	for name, change := range map[string]func(*accountConfig){
		"duplicate DID":      func(account *accountConfig) { account.DID = configured.Accounts[0].DID },
		"duplicate handle":   func(account *accountConfig) { account.Handle = configured.Accounts[0].Handle },
		"duplicate metadata": func(account *accountConfig) { account.SteadyMetadataPath = configured.Accounts[0].SteadyMetadataPath },
		"different handle":   func(account *accountConfig) { account.Handle = "carol.example.test" },
		"case variant":       func(account *accountConfig) { account.Handle = "Alice.fixture.example" },
		"different PDS": func(account *accountConfig) {
			account.PDSOrigin = "https://pds.example.test"
			account.SpaceHostOrigin = account.PDSOrigin
		},
	} {
		t.Run(name, func(t *testing.T) {
			second := carol
			change(&second)
			wrong := configured
			wrong.Accounts = []accountConfig{configured.Accounts[0], second}
			if err := validateConfig(wrong); err == nil {
				t.Fatalf("allowed %s in the private fixture", name)
			}
		})
	}
}

func TestPrivateFixtureUsesOperatorConfiguredOrigins(t *testing.T) {
	const domain = "isolated.example"
	const brokerOrigin = "https://broker.staging.example"
	t.Setenv("COMAIL_SPACES_FIXTURE_DOMAIN", domain)
	t.Setenv("COMAIL_SPACES_FIXTURE_BROKER_ORIGIN", brokerOrigin)

	configured := testPrivateFixtureConfig()
	configured.BrokerOrigin = brokerOrigin
	configured.ReturnURL = brokerOrigin + "/webmail/login"
	configured.PLCOrigin = "https://plc." + domain
	configured.PrivateFixture.PDSOrigin = "https://alpha." + domain
	configured.PrivateFixture.PLCOrigin = configured.PLCOrigin
	configured.PrivateFixture.MetadataOrigin = "https://meta.app." + domain
	configured.Accounts[0].Handle = "alice." + domain
	configured.Accounts[0].PDSOrigin = configured.PrivateFixture.PDSOrigin
	configured.Accounts[0].SpaceHostOrigin = configured.PrivateFixture.PDSOrigin
	second := secondFixtureAccount(configured)
	second.Handle = "carol." + domain
	configured.Accounts = append(configured.Accounts, second)
	if err := validateConfig(configured); err != nil {
		t.Fatalf("configured fixture was refused: %v", err)
	}

	wrong := configured
	wrong.BrokerOrigin = "https://other.staging.example"
	wrong.ReturnURL = wrong.BrokerOrigin + "/webmail/login"
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed a broker origin outside the operator policy")
	}

	wrong = configured
	fixture := *configured.PrivateFixture
	fixture.MetadataOrigin = "https://meta.other.example"
	wrong.PrivateFixture = &fixture
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed a metadata origin outside the operator policy")
	}

	t.Setenv("COMAIL_SPACES_FIXTURE_BROKER_ORIGIN", "")
	if err := validateConfig(configured); err == nil {
		t.Fatal("allowed an incomplete operator policy")
	}
}

func TestPrivateFixtureBrokerServesMetadataAndDeniesUnconfiguredAccount(t *testing.T) {
	configured := testPrivateFixtureConfig()
	configured.Accounts = append(configured.Accounts, secondFixtureAccount(configured))
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	configured.PrivateFixture.CAFile = filepath.Join(dir, "ca.pem")
	configured.PrivateFixture.SocketPath = startTestFixturePDS(t, configured)
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := spacecredential.NewPrivateFixtureSigningKeyResolver(configured.PrivateFixture)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("r", 32)
	authorityToken := strings.Repeat("a", 32)
	singleMailbox := configured
	singleMailbox.Accounts = configured.Accounts[:1]
	options := durableAuthorityOptions{loadEvidence: loadAuthorityEvidence}
	if _, _, count, err := configureDurableAuthorityWithOptions(t.Context(), singleMailbox, token, authorityToken, vault, resolver, options); err != nil || count != 1 {
		t.Fatalf("starting the single-mailbox fixture = %d, %v", count, err)
	}
	broker, authority, count, err := configureDurableAuthorityWithOptions(t.Context(), configured, token, authorityToken, vault, resolver, options)
	if err != nil || broker == nil || authority == nil || count != 2 {
		t.Fatalf("adding a configured mailbox = %d, %v", count, err)
	}
	reordered := configured
	reordered.Accounts = []accountConfig{configured.Accounts[1], configured.Accounts[0]}
	if _, _, count, err := configureDurableAuthorityWithOptions(t.Context(), reordered, token, authorityToken, vault, resolver, options); err != nil || count != 2 {
		t.Fatalf("reopening the fixture broker = %d, %v", count, err)
	}
	if _, _, _, err := configureDurableAuthorityWithOptions(t.Context(), singleMailbox, token, authorityToken, vault, resolver, options); err == nil {
		t.Fatal("started with an extra saved admission")
	}
	startOnboarding := func(did string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, configured.BrokerOrigin+"/v1/onboarding/start", strings.NewReader(fmt.Sprintf(
			`{"version":2,"did":%q,"pdsOrigin":%q,"loginChallenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, did, configured.PrivateFixture.PDSOrigin,
		)))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		broker.ServeHTTP(response, request)
		return response
	}
	for _, account := range configured.Accounts {
		for path, callback := range map[string]string{
			account.ProvisioningMetadataPath: "/oauth/provision/callback",
			account.SteadyMetadataPath:       "/oauth/steady/callback",
		} {
			response := httptest.NewRecorder()
			broker.ServeHTTP(response, httptest.NewRequest(http.MethodGet, configured.BrokerOrigin+path, nil))
			var metadata oauth.ClientMetadata
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &metadata) != nil ||
				metadata.ClientID != configured.PrivateFixture.MetadataOrigin+path ||
				len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != configured.BrokerOrigin+callback {
				t.Fatalf("metadata %s = %d %s", path, response.Code, response.Body.String())
			}
		}
		response := startOnboarding(account.DID)
		var start struct{ AuthorizationURL string }
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &start) != nil || start.AuthorizationURL == "" {
			t.Fatalf("owner start = %d %s", response.Code, response.Body.String())
		}
		response = httptest.NewRecorder()
		broker.ServeHTTP(response, httptest.NewRequest(http.MethodGet, start.AuthorizationURL, nil))
		location, err := response.Result().Location()
		if response.Code != http.StatusSeeOther || err != nil ||
			!strings.HasPrefix(location.String(), account.PDSOrigin+"/authorize?") ||
			location.Query().Get("client_id") != configured.PrivateFixture.MetadataOrigin+account.SteadyMetadataPath {
			t.Fatalf("owner did not reach the provider with its own client ID: %d %v", response.Code, location)
		}
	}
	const otherDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	response := startOnboarding(otherDID)
	if response.Code != http.StatusForbidden {
		t.Fatalf("Bob's onboarding start = %d %s", response.Code, response.Body.String())
	}
	target := authorityv3.Target{
		ProviderID:                     "official-spaces-transport@" + officialspaces.PinnedEpoch,
		Origin:                         configured.PrivateFixture.PDSOrigin,
		SpaceURI:                       "at://" + otherDID + "/space/email.atmos.mailbox/primary",
		RepoDID:                        otherDID,
		Epoch:                          officialspaces.PinnedEpoch,
		AuthorityCertificateGeneration: authorityv3.AuthorityGeneration,
	}
	payload, err := json.Marshal(map[string]any{"version": authorityv3.ProtocolVersion, "target": target})
	if err != nil {
		t.Fatal(err)
	}
	read := httptest.NewRequest(http.MethodPost, "/v3/snapshot", bytes.NewReader(payload))
	read.Header.Set("Authorization", "Bearer "+authorityToken)
	read.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	authority.ServeHTTP(response, read)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "InvalidTarget") {
		t.Fatalf("Bob's mailbox read = %d %s", response.Code, response.Body.String())
	}
}

func testPrivateFixtureFiles(brokerOrigin, assertionKeyFile, dir string) *filesConfig {
	files := configuredFiles()
	files.PerAccount = true
	files.PrivateByteTransportQualified = true
	files.HierarchyWrites = true
	files.ActorDID, files.PDSOrigin, files.SpaceKey, files.ProfileID = "", "", "", ""
	files.InboxIssuer = brokerOrigin
	files.ReturnURL = "https://webmail.fixture.example/en/files"
	files.InboxAssertionKeyFile = assertionKeyFile
	files.VaultFile = filepath.Join(dir, "files.vault")
	files.VaultKeyFile = filepath.Join(dir, "files-vault.key")
	return files
}

func TestPrivateFixtureConfigAllowsPerAccountFiles(t *testing.T) {
	configured := testPrivateFixtureConfig()
	configured.Files = testPrivateFixtureFiles(configured.BrokerOrigin, "/run/credentials/files-assertion-key", "/var/lib/comail-spaces-broker")
	if err := validateConfig(configured); err != nil {
		t.Fatalf("rejected per-account files in private fixture: %v", err)
	}

	wrong := configured
	fixed := *configured.Files
	fixed.PerAccount = false
	fixed.ActorDID = configured.Accounts[0].DID
	fixed.PDSOrigin = configured.Accounts[0].PDSOrigin
	fixed.SpaceKey = "private"
	fixed.ProfileID = opaqueContactsID('f')
	wrong.Files = &fixed
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed fixed-actor files in private fixture")
	}

	wrong = configured
	badIssuer := *configured.Files
	badIssuer.InboxIssuer = "https://other.fixture.example"
	wrong.Files = &badIssuer
	if err := validateConfig(wrong); err == nil {
		t.Fatal("allowed mismatched files inboxIssuer in private fixture")
	}

	nonFixture := validTestConfig()
	nonFixture.AuthorityEnabled = true
	nonFixture.AuthorityTokenFile = "/run/credentials/authority"
	nonFixture.Files = testPrivateFixtureFiles("https://inbox.example", "/run/credentials/files-assertion-key", "/var/lib/comail-spaces-broker")
	if err := validateConfig(nonFixture); err == nil {
		t.Fatal("allowed non-production files returnUrl outside private fixture")
	}
}

func TestPrivateFixtureBrokerServesFilesMetadataAndOAuthFlow(t *testing.T) {
	configured := testPrivateFixtureConfig()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "files-inbox-assertion.pub")
	if err := os.WriteFile(keyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	configured.Files = testPrivateFixtureFiles(configured.BrokerOrigin, keyFile, dir)
	configured.PrivateFixture.CAFile = filepath.Join(dir, "ca.pem")
	configured.PrivateFixture.SocketPath = startTestFixturePDS(t, configured)
	resolver, err := spacecredential.NewPrivateFixtureSigningKeyResolver(configured.PrivateFixture)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{{
		DID: configured.Accounts[0].DID, Handle: configured.Accounts[0].Handle, PDSOrigin: configured.Accounts[0].PDSOrigin, SpaceKey: "primary",
	}})
	if err != nil {
		t.Fatal(err)
	}
	runtime := newFilesAccountsRuntime(configured.BrokerOrigin, *configured.Files, directory, contactBuildOptions{
		signingKeys: resolver, repoKeys: resolver, privateFixture: configured.PrivateFixture,
	})
	defer runtime.Close()
	handler := newRootHandler(http.NotFoundHandler(), nil, nil, nil, nil, runtime)

	account := onboardingbroker.Account{DID: configured.Accounts[0].DID, PDSOrigin: configured.Accounts[0].PDSOrigin}
	selected := filesAccountConfig(*configured.Files, account)
	metadataPath := "/oauth/files/client/" + selected.ProfileID + "/metadata.json"
	metaRes := httptest.NewRecorder()
	handler.ServeHTTP(metaRes, httptest.NewRequest(http.MethodGet, configured.BrokerOrigin+metadataPath, nil))
	var metadata oauth.ClientMetadata
	if metaRes.Code != http.StatusOK || json.Unmarshal(metaRes.Body.Bytes(), &metadata) != nil ||
		metadata.ClientID != configured.PrivateFixture.MetadataOrigin+metadataPath ||
		len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != configured.BrokerOrigin+"/oauth/files/callback/"+selected.ProfileID {
		t.Fatalf("files metadata = %d %s", metaRes.Code, metaRes.Body.String())
	}

	sendFiles := func(c filesConfig, method, path, body string) *httptest.ResponseRecorder {
		digest := sha256.Sum256([]byte(body))
		now := time.Now()
		claims := fileapi.ActorClaims{
			SpaceURI: "at://" + c.ActorDID + "/space/email.atmos.filePersonal/" + c.SpaceKey, OwnerDID: c.ActorDID,
			Epoch: c.Epoch, ProfileID: c.ProfileID, Method: method, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: c.InboxIssuer, Subject: c.ActorDID, Audience: jwt.ClaimStrings{fileapi.FilesAudience},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-fixture-files-001",
			},
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, configured.BrokerOrigin+path, strings.NewReader(body))
		req.RequestURI = path
		req.Header.Set("Authorization", "Bearer "+token)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	inventoryRes := sendFiles(selected, http.MethodGet, "/files/api/v1/inventory", "")
	if inventoryRes.Code != http.StatusConflict || !strings.Contains(inventoryRes.Body.String(), `"authorization_required"`) {
		t.Fatalf("files inventory before consent = %d %s", inventoryRes.Code, inventoryRes.Body.String())
	}

	authRes := sendFiles(selected, http.MethodPost, "/files/api/v1/authorization", `{}`)
	var authBody struct {
		Status string `json:"status"`
		Ticket string `json:"ticket"`
	}
	if authRes.Code != http.StatusOK || json.Unmarshal(authRes.Body.Bytes(), &authBody) != nil || authBody.Status != "authorization_required" || authBody.Ticket == "" {
		t.Fatalf("files authorization = %d %s", authRes.Code, authRes.Body.String())
	}
	ticketRes := httptest.NewRecorder()
	handler.ServeHTTP(ticketRes, httptest.NewRequest(http.MethodGet, configured.BrokerOrigin+"/oauth/files/tickets/"+authBody.Ticket, nil))
	location, err := ticketRes.Result().Location()
	if ticketRes.Code != http.StatusSeeOther || err != nil ||
		!strings.HasPrefix(location.String(), configured.PrivateFixture.PDSOrigin+"/authorize?") ||
		location.Query().Get("client_id") != configured.PrivateFixture.MetadataOrigin+metadataPath {
		t.Fatalf("files OAuth redirect = %d %v %s", ticketRes.Code, location, ticketRes.Body.String())
	}

	other := selected
	other.ActorDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	otherRes := sendFiles(other, http.MethodPost, "/files/api/v1/authorization", `{}`)
	if otherRes.Code != http.StatusNotFound {
		t.Fatalf("unconfigured DID files authorization = %d %s", otherRes.Code, otherRes.Body.String())
	}
}

func testPrivateFixtureCalendar(brokerOrigin, assertionKeyFile, dir string) *calendarConfig {
	return &calendarConfig{
		Enabled:               true,
		PerAccount:            true,
		TimestampedWrites:     true,
		Epoch:                 officialspaces.CalendarPinnedEpoch,
		InboxIssuer:           brokerOrigin,
		InboxAssertionKeyFile: assertionKeyFile,
		ReturnURL:             "https://webmail.fixture.example/en/calendar",
		VaultFile:             filepath.Join(dir, "calendar.vault"),
		VaultKeyFile:          filepath.Join(dir, "calendar-vault.key"),
	}
}

func testPrivateFixtureContacts(brokerOrigin, assertionKeyFile, dir string) *contactsConfig {
	return &contactsConfig{
		Enabled:               true,
		PerAccount:            true,
		Epoch:                 contacts.PinnedEpoch,
		InboxIssuer:           brokerOrigin,
		InboxAssertionKeyFile: assertionKeyFile,
		ReturnURL:             "https://webmail.fixture.example/en/contacts",
		VaultFile:             filepath.Join(dir, "contacts.vault"),
		VaultKeyFile:          filepath.Join(dir, "contacts-vault.key"),
	}
}

func TestPrivateFixtureConfigAllowsPerAccountCalendarAndContacts(t *testing.T) {
	configured := testPrivateFixtureConfig()
	configured.Calendar = testPrivateFixtureCalendar(configured.BrokerOrigin, "/run/credentials/calendar-assertion-key", "/var/lib/comail-spaces-broker")
	configured.Contacts = testPrivateFixtureContacts(configured.BrokerOrigin, "/run/credentials/contacts-assertion-key", "/var/lib/comail-spaces-broker")
	if err := validateConfig(configured); err != nil {
		t.Fatalf("rejected per-account calendar and contacts in private fixture: %v", err)
	}

	permanent := configured
	permanentCalendar := *configured.Calendar
	permanentCalendar.PermanentNames = true
	permanent.Calendar = &permanentCalendar
	if err := validateConfig(permanent); err != nil {
		t.Fatalf("rejected per-account permanent-names calendar in private fixture: %v", err)
	}

	for name, mutate := range map[string]func(*config){
		"fixed calendar": func(c *config) {
			fixed := configuredCalendar()
			fixed.InboxIssuer = c.BrokerOrigin
			fixed.ReturnURL = "https://webmail.fixture.example/en/calendar"
			c.Calendar = fixed
		},
		"disabled calendar": func(c *config) {
			disabled := *c.Calendar
			disabled.Enabled = false
			c.Calendar = &disabled
		},
		"mismatched calendar issuer": func(c *config) {
			bad := *c.Calendar
			bad.InboxIssuer = "https://other.fixture.example"
			c.Calendar = &bad
		},
		"fixed contacts": func(c *config) {
			fixed := configuredContacts()
			fixed.InboxIssuer = c.BrokerOrigin
			fixed.ReturnURL = "https://webmail.fixture.example/en/contacts"
			c.Contacts = fixed
		},
		"disabled contacts": func(c *config) {
			disabled := *c.Contacts
			disabled.Enabled = false
			c.Contacts = &disabled
		},
		"mismatched contacts issuer": func(c *config) {
			bad := *c.Contacts
			bad.InboxIssuer = "https://other.fixture.example"
			c.Contacts = &bad
		},
	} {
		t.Run(name, func(t *testing.T) {
			wrong := configured
			mutate(&wrong)
			if err := validateConfig(wrong); err == nil {
				t.Fatalf("allowed %s in private fixture", name)
			}
		})
	}

	nonFixtureCalendar := validTestConfig()
	nonFixtureCalendar.AuthorityEnabled = true
	nonFixtureCalendar.AuthorityTokenFile = "/run/credentials/authority"
	nonFixtureCalendar.Calendar = testPrivateFixtureCalendar("https://inbox.example", "/run/credentials/calendar-assertion-key", "/var/lib/comail-spaces-broker")
	if err := validateConfig(nonFixtureCalendar); err == nil {
		t.Fatal("allowed non-production calendar returnUrl outside private fixture")
	}

	nonFixtureContacts := validTestConfig()
	nonFixtureContacts.AuthorityEnabled = true
	nonFixtureContacts.AuthorityTokenFile = "/run/credentials/authority"
	nonFixtureContacts.Contacts = testPrivateFixtureContacts("https://inbox.example", "/run/credentials/contacts-assertion-key", "/var/lib/comail-spaces-broker")
	if err := validateConfig(nonFixtureContacts); err == nil {
		t.Fatal("allowed non-production contacts returnUrl outside private fixture")
	}
}

func TestPrivateFixtureBrokerServesCalendarMetadataAndOAuthFlow(t *testing.T) {
	configured := testPrivateFixtureConfig()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "calendar-inbox-assertion.pub")
	if err := os.WriteFile(keyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	configured.Calendar = testPrivateFixtureCalendar(configured.BrokerOrigin, keyFile, dir)
	configured.PrivateFixture.CAFile = filepath.Join(dir, "ca.pem")
	configured.PrivateFixture.SocketPath = startTestFixturePDS(t, configured)
	resolver, err := spacecredential.NewPrivateFixtureSigningKeyResolver(configured.PrivateFixture)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{{
		DID: configured.Accounts[0].DID, Handle: configured.Accounts[0].Handle, PDSOrigin: configured.Accounts[0].PDSOrigin, SpaceKey: "primary",
	}})
	if err != nil {
		t.Fatal(err)
	}
	runtime := newCalendarAccountsRuntime(configured.BrokerOrigin, *configured.Calendar, directory, nil,
		func(ctx context.Context, account calendarConfig, calendarVault *authvault.Store) (http.Handler, error) {
			return buildCalendarAccountHandler(ctx, configured.BrokerOrigin, account, calendarVault, calendarBuildOptions{
				signingKeys: resolver, repoKeys: resolver, privateFixture: configured.PrivateFixture,
			})
		})
	defer runtime.Close()
	if err := runtime.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	handler := newRootHandler(http.NotFoundHandler(), nil, nil, runtime, nil, nil)

	account := onboardingbroker.Account{DID: configured.Accounts[0].DID, PDSOrigin: configured.Accounts[0].PDSOrigin}
	selected := calendarAccountConfig(*configured.Calendar, account)
	publicProfile := calendarAccountProfile(selected, "owner-public")
	// Verify permanent-name hash matches canonical space type (email.atmos.calendar).
	canonicalOffer := *configured.Calendar
	canonicalOffer.Epoch = officialspaces.CalendarCanonicalEpoch
	canonicalSelected := calendarAccountConfig(canonicalOffer, account)
	if got, want := canonicalSelected.OwnerProfileID, groupwareAccountProfile("calendar", "at://"+account.DID+"/space/email.atmos.calendar/primary"); got != want {
		t.Fatalf("canonical calendar owner-data profile = %q, want %q", got, want)
	}
	if canonicalPublic := calendarAccountProfile(canonicalSelected, "owner-public"); canonicalPublic == canonicalSelected.OwnerProfileID || canonicalPublic == "" {
		t.Fatalf("canonical calendar owner-public profile invalid: %q", canonicalPublic)
	}

	for _, profile := range []string{selected.OwnerProfileID, publicProfile} {
		metadataPath := "/oauth/calendar/owner/client/" + profile + "/metadata.json"
		metaRes := httptest.NewRecorder()
		handler.ServeHTTP(metaRes, httptest.NewRequest(http.MethodGet, configured.BrokerOrigin+metadataPath, nil))
		var metadata oauth.ClientMetadata
		if metaRes.Code != http.StatusOK || json.Unmarshal(metaRes.Body.Bytes(), &metadata) != nil ||
			metadata.ClientID != configured.PrivateFixture.MetadataOrigin+metadataPath ||
			len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != configured.BrokerOrigin+"/oauth/calendar/owner/callback/"+profile {
			t.Fatalf("calendar metadata %s = %d %s", profile, metaRes.Code, metaRes.Body.String())
		}
	}

	sendCalendar := func(c calendarConfig, method, path, body string) *httptest.ResponseRecorder {
		digest := sha256.Sum256([]byte(body))
		now := time.Now()
		assertion := calendarAccountAssertion(c)
		claims := calendarapi.ActorClaims{
			CalendarID: assertion.CalendarID, SpaceURI: assertion.SpaceURI, OwnerDID: assertion.OwnerDID,
			Epoch: assertion.Epoch, ProfileID: assertion.OwnerProfileID, Method: method, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: assertion.Issuer, Subject: assertion.OwnerDID, Audience: jwt.ClaimStrings{calendarapi.CalendarAudience},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-fixture-calendar-001",
			},
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, configured.BrokerOrigin+path, strings.NewReader(body))
		req.RequestURI = path
		req.Header.Set("Authorization", "Bearer "+token)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	for _, start := range []struct {
		path    string
		profile string
	}{
		{"/calendar/api/v1/owner/data/start", selected.OwnerProfileID},
		{"/calendar/api/v1/public/start", publicProfile},
	} {
		authRes := sendCalendar(selected, http.MethodPost, start.path, `{"requestId":"synthetic-calendar-start-001"}`)
		var authBody struct {
			Status string `json:"status"`
			Ticket string `json:"ticket"`
		}
		if authRes.Code != http.StatusAccepted || json.Unmarshal(authRes.Body.Bytes(), &authBody) != nil || authBody.Status != "authorization_required" || authBody.Ticket == "" {
			t.Fatalf("calendar authorization %s = %d %s", start.path, authRes.Code, authRes.Body.String())
		}
		metadataPath := "/oauth/calendar/owner/client/" + start.profile + "/metadata.json"
		ticketRes := httptest.NewRecorder()
		handler.ServeHTTP(ticketRes, httptest.NewRequest(http.MethodGet, configured.BrokerOrigin+"/oauth/calendar/tickets/"+authBody.Ticket, nil))
		location, err := ticketRes.Result().Location()
		if ticketRes.Code != http.StatusSeeOther || err != nil ||
			!strings.HasPrefix(location.String(), configured.PrivateFixture.PDSOrigin+"/authorize?") ||
			location.Query().Get("client_id") != configured.PrivateFixture.MetadataOrigin+metadataPath {
			t.Fatalf("calendar OAuth redirect %s = %d %v %s", start.path, ticketRes.Code, location, ticketRes.Body.String())
		}
	}

	other := selected
	other.OwnerDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	otherRes := sendCalendar(other, http.MethodPost, "/calendar/api/v1/owner/data/start", `{"requestId":"synthetic-calendar-start-002"}`)
	if otherRes.Code != http.StatusNotFound {
		t.Fatalf("unconfigured DID calendar authorization = %d %s", otherRes.Code, otherRes.Body.String())
	}
}

func TestPrivateFixtureBrokerServesContactsMetadataAndOAuthFlow(t *testing.T) {
	configured := testPrivateFixtureConfig()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "contacts-inbox-assertion.pub")
	if err := os.WriteFile(keyFile, []byte(base64.RawURLEncoding.EncodeToString(public)), 0600); err != nil {
		t.Fatal(err)
	}
	configured.Contacts = testPrivateFixtureContacts(configured.BrokerOrigin, keyFile, dir)
	configured.PrivateFixture.CAFile = filepath.Join(dir, "ca.pem")
	configured.PrivateFixture.SocketPath = startTestFixturePDS(t, configured)
	resolver, err := spacecredential.NewPrivateFixtureSigningKeyResolver(configured.PrivateFixture)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := onboardingbroker.NewAccountDirectory([]onboardingbroker.Account{{
		DID: configured.Accounts[0].DID, Handle: configured.Accounts[0].Handle, PDSOrigin: configured.Accounts[0].PDSOrigin, SpaceKey: "primary",
	}})
	if err != nil {
		t.Fatal(err)
	}
	runtime := newContactsAccountsRuntime(configured.BrokerOrigin, *configured.Contacts, directory, contactBuildOptions{
		signingKeys: resolver, repoKeys: resolver, privateFixture: configured.PrivateFixture,
	})
	defer runtime.Close()
	handler := newRootHandler(http.NotFoundHandler(), nil, nil, nil, runtime, nil)

	account := onboardingbroker.Account{DID: configured.Accounts[0].DID, PDSOrigin: configured.Accounts[0].PDSOrigin}
	selected := contactsAccountConfig(*configured.Contacts, account)
	if got := contactsAccountConfig(*configured.Contacts, onboardingbroker.Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", PDSOrigin: account.PDSOrigin}).ProfileID; got != "62KuNKsnMM29wM0hpvtaddkDiyYXJ6iRc_o8_y9RPPQ" {
		t.Fatalf("contacts profile contract changed: %q", got)
	}
	if selected.ProfileID != groupwareAccountProfile("contacts", contactsSpaceURI(selected)) {
		t.Fatalf("unexpected contacts profile for test account: %q", selected.ProfileID)
	}
	metadataPath := "/oauth/contacts/client/" + selected.ProfileID + "/metadata.json"
	metaRes := httptest.NewRecorder()
	handler.ServeHTTP(metaRes, httptest.NewRequest(http.MethodGet, configured.BrokerOrigin+metadataPath, nil))
	var metadata oauth.ClientMetadata
	if metaRes.Code != http.StatusOK || json.Unmarshal(metaRes.Body.Bytes(), &metadata) != nil ||
		metadata.ClientID != configured.PrivateFixture.MetadataOrigin+metadataPath ||
		len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != configured.BrokerOrigin+"/oauth/contacts/callback/"+selected.ProfileID {
		t.Fatalf("contacts metadata = %d %s", metaRes.Code, metaRes.Body.String())
	}

	sendContacts := func(c contactsConfig, method, path, body string) *httptest.ResponseRecorder {
		digest := sha256.Sum256([]byte(body))
		now := time.Now()
		claims := contactapi.ActorClaims{
			AddressBookID: c.AddressBookID, SpaceURI: contactsSpaceURI(c), OwnerDID: c.ActorDID,
			Epoch: c.Epoch, ProfileID: c.ProfileID, Method: method, RequestTarget: path, BodySHA256: hex.EncodeToString(digest[:]),
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: c.InboxIssuer, Subject: c.ActorDID, Audience: jwt.ClaimStrings{contactapi.ContactsAudience},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "synthetic-fixture-contacts-001",
			},
		}
		token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, configured.BrokerOrigin+path, strings.NewReader(body))
		req.RequestURI = path
		req.Header.Set("Authorization", "Bearer "+token)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	bookRes := sendContacts(selected, http.MethodGet, "/contacts/api/v1/book", "")
	if bookRes.Code != http.StatusConflict || !strings.Contains(bookRes.Body.String(), `"authorization_required"`) {
		t.Fatalf("contacts book before consent = %d %s", bookRes.Code, bookRes.Body.String())
	}

	authRes := sendContacts(selected, http.MethodPost, "/contacts/api/v1/authorization", `{}`)
	var authBody struct {
		Status string `json:"status"`
		Ticket string `json:"ticket"`
	}
	if authRes.Code != http.StatusOK || json.Unmarshal(authRes.Body.Bytes(), &authBody) != nil || authBody.Status != "authorization_required" || authBody.Ticket == "" {
		t.Fatalf("contacts authorization = %d %s", authRes.Code, authRes.Body.String())
	}
	ticketRes := httptest.NewRecorder()
	handler.ServeHTTP(ticketRes, httptest.NewRequest(http.MethodGet, configured.BrokerOrigin+"/oauth/contacts/tickets/"+authBody.Ticket, nil))
	location, err := ticketRes.Result().Location()
	if ticketRes.Code != http.StatusSeeOther || err != nil ||
		!strings.HasPrefix(location.String(), configured.PrivateFixture.PDSOrigin+"/authorize?") ||
		location.Query().Get("client_id") != configured.PrivateFixture.MetadataOrigin+metadataPath {
		t.Fatalf("contacts OAuth redirect = %d %v %s", ticketRes.Code, location, ticketRes.Body.String())
	}

	other := selected
	other.ActorDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	otherRes := sendContacts(other, http.MethodPost, "/contacts/api/v1/authorization", `{}`)
	if otherRes.Code != http.StatusNotFound {
		t.Fatalf("unconfigured DID contacts authorization = %d %s", otherRes.Code, otherRes.Body.String())
	}
}

func startTestFixturePDS(t *testing.T, cfg config) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "spaces-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "provider.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	provider := cfg.PrivateFixture.PDSOrigin
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.getSpace":
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, provider, provider)
		case "/.well-known/oauth-authorization-server":
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"pushed_authorization_request_endpoint":%q,"require_pushed_authorization_requests":true,"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none","private_key_jwt"],"token_endpoint_auth_signing_alg_values_supported":["ES256"],"scopes_supported":["atproto"],"authorization_response_iss_parameter_supported":true,"client_id_metadata_document_supported":true,"dpop_signing_alg_values_supported":["ES256"]}`,
				provider, provider+"/authorize", provider+"/token", provider+"/par")
		case "/par":
			clientID := r.FormValue("client_id")
			redirectURI := r.FormValue("redirect_uri")
			valid := slices.ContainsFunc(cfg.Accounts, func(account accountConfig) bool {
				return clientID == cfg.PrivateFixture.MetadataOrigin+account.SteadyMetadataPath &&
					redirectURI == cfg.BrokerOrigin+"/oauth/steady/callback"
			})
			if !valid && cfg.Files != nil {
				valid = slices.ContainsFunc(cfg.Accounts, func(account accountConfig) bool {
					profile := filesAccountConfig(*cfg.Files, onboardingbroker.Account{DID: account.DID, PDSOrigin: account.PDSOrigin}).ProfileID
					return clientID == cfg.PrivateFixture.MetadataOrigin+"/oauth/files/client/"+profile+"/metadata.json" &&
						redirectURI == cfg.BrokerOrigin+"/oauth/files/callback/"+profile
				})
			}
			if !valid && cfg.Calendar != nil {
				valid = slices.ContainsFunc(cfg.Accounts, func(account accountConfig) bool {
					selected := calendarAccountConfig(*cfg.Calendar, onboardingbroker.Account{DID: account.DID, PDSOrigin: account.PDSOrigin})
					for _, profile := range []string{selected.OwnerProfileID, calendarAccountProfile(selected, "owner-public")} {
						if clientID == cfg.PrivateFixture.MetadataOrigin+"/oauth/calendar/owner/client/"+profile+"/metadata.json" &&
							redirectURI == cfg.BrokerOrigin+"/oauth/calendar/owner/callback/"+profile {
							return true
						}
					}
					return false
				})
			}
			if !valid && cfg.Contacts != nil {
				valid = slices.ContainsFunc(cfg.Accounts, func(account accountConfig) bool {
					profile := contactsAccountConfig(*cfg.Contacts, onboardingbroker.Account{DID: account.DID, PDSOrigin: account.PDSOrigin}).ProfileID
					return clientID == cfg.PrivateFixture.MetadataOrigin+"/oauth/contacts/client/"+profile+"/metadata.json" &&
						redirectURI == cfg.BrokerOrigin+"/oauth/contacts/callback/"+profile
				})
			}
			if !valid {
				t.Error("PAR did not use a configured fixture client ID and callback")
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"request_uri":"urn:synthetic:mailbox","expires_in":300}`)
		default:
			http.NotFound(w, r)
		}
	}))
	server.Listener = listener
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{strings.TrimPrefix(provider, "https://")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.PrivateFixture.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return socket
}
