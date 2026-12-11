package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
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
			if !slices.ContainsFunc(cfg.Accounts, func(account accountConfig) bool {
				return clientID == cfg.PrivateFixture.MetadataOrigin+account.SteadyMetadataPath
			}) || r.FormValue("redirect_uri") != cfg.BrokerOrigin+"/oauth/steady/callback" {
				t.Error("PAR did not use the configured mailbox client ID and callback")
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
