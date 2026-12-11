package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthcallbackrelay"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

const testAccountDID = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"

type testIPResolver struct{}

func (testIPResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("93.184.215.10")}}, nil
}

func TestLoadConfigRequiresExplicitEnableAndStrictExactTargets(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "broker.json")
	configured := validTestConfig()
	data, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Enabled || len(loaded.Accounts) != 1 || loaded.Accounts[0].DID != configured.Accounts[0].DID {
		t.Fatalf("loaded config = %#v", loaded)
	}

	configured.Enabled = false
	if err := validateConfig(configured); err == nil {
		t.Fatal("default-off config was accepted without explicit enable")
	}
	configured = validTestConfig()
	configured.Listen = "0.0.0.0:39095"
	if err := validateConfig(configured); err == nil {
		t.Fatal("public listener was accepted")
	}
	configured = validTestConfig()
	configured.BrokerOrigin = "http://spaces.comail.at"
	if err := validateConfig(configured); err == nil {
		t.Fatal("non-HTTPS broker origin was accepted")
	}
	configured = validTestConfig()
	configured.Accounts[0].PDSOrigin = "https://other.example"
	if err := validateConfig(configured); err == nil {
		t.Fatal("PDS and space-host origin drift was accepted")
	}
}

func TestLoadConfigAcceptsTheFullAccountLimit(t *testing.T) {
	configured := validTestConfig()
	seed := configured.Accounts[0]
	configured.Accounts = make([]accountConfig, onboardingbroker.MaxExplicitAccounts)
	for index := range configured.Accounts {
		account := seed
		// Three base32 characters keep the synthetic PLC identifiers fixed length.
		suffix := string([]byte{"abcdefghijklmnopqrstuvwxyz234567"[(index>>10)&31], "abcdefghijklmnopqrstuvwxyz234567"[(index>>5)&31], "abcdefghijklmnopqrstuvwxyz234567"[index&31]})
		account.DID = seed.DID[:len(seed.DID)-3] + suffix
		account.Handle = "member" + suffix + ".spaces-alpha.bsky.network"
		account.ProvisioningMetadataPath = "/oauth/client/a8Kz" + suffix + "/provision.json"
		account.SteadyMetadataPath = "/oauth/client/a8Kz" + suffix + "/steady.json"
		configured.Accounts[index] = account
	}
	data, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "broker.json")
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(configPath)
	if err != nil {
		t.Fatalf("a config with %d accounts and %d bytes was rejected: %v", len(configured.Accounts), len(data), err)
	}
	if len(loaded.Accounts) != onboardingbroker.MaxExplicitAccounts {
		t.Fatalf("loaded %d accounts", len(loaded.Accounts))
	}
}

func TestLoadConfigRejectsUnknownFieldsAndRelativeSecretPaths(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "broker.json")
	data, _ := json.Marshal(validTestConfig())
	data = append(data[:len(data)-1], []byte(",\"surprise\":true}")...)
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(configPath); err == nil {
		t.Fatal("unknown config field was accepted")
	}
	configured := validTestConfig()
	configured.RelayTokenFile = "relative"
	if err := validateConfig(configured); err == nil {
		t.Fatal("relative secret path was accepted")
	}
}

func TestConfigKeepsOfficialAuthorityDefaultOffAndRequiresDistinctCredential(t *testing.T) {
	configured := validTestConfig()
	if configured.AuthorityEnabled {
		t.Fatal("official authority test fixture is not default-off")
	}
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	if err := validateConfig(configured); err == nil {
		t.Fatal("disabled authority accepted a dormant bearer path")
	}

	configured = validTestConfig()
	configured.AuthorityEnabled = true
	if err := validateConfig(configured); err == nil {
		t.Fatal("enabled authority accepted no bearer")
	}
	configured.AuthorityTokenFile = configured.RelayTokenFile
	configured.Accounts[0].AuthorityCertificateSHA256 = strings.Repeat("a", 64)
	configured.Accounts[0].AuthorityEvidenceFile = "/run/credentials/authority-evidence-0"
	if err := validateConfig(configured); err == nil {
		t.Fatal("authority reused the onboarding relay bearer")
	}
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	if err := validateConfig(configured); err != nil {
		t.Fatalf("valid explicit authority config rejected: %v", err)
	}
}

func TestConfigAllowsEnabledAuthorityWithoutSeedAccounts(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts = nil
	if err := validateConfig(configured); err != nil {
		t.Fatalf("authority requiring no provider seed rejected: %v", err)
	}
}

func TestConfigKeepsSubmissionRoleCredentialsPairedAndDistinct(t *testing.T) {
	configured := validTestConfig()
	configured.SubmissionInboxTokenFile = "/run/credentials/submission-inbox-token"
	if err := validateConfig(configured); err == nil {
		t.Fatal("disabled authority accepted a dormant submission credential")
	}
	configured = validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.SubmissionInboxTokenFile = "/run/credentials/submission-inbox-token"
	if err := validateConfig(configured); err == nil {
		t.Fatal("authority accepted only one submission role credential")
	}
	configured.SubmissionRelayTokenFile = "/run/credentials/submission-relay-token"
	if err := validateConfig(configured); err != nil {
		t.Fatalf("distinct role credentials rejected: %v", err)
	}
	configured.SubmissionRelayTokenFile = configured.SubmissionInboxTokenFile
	if err := validateConfig(configured); err == nil {
		t.Fatal("submission roles shared one credential file")
	}
	configured.SubmissionRelayTokenFile = configured.AuthorityTokenFile
	if err := validateConfig(configured); err == nil {
		t.Fatal("submission role reused the ordinary authority credential")
	}
}

func TestConfigKeepsCertificationRelayDefaultOffAndCredentialIsolated(t *testing.T) {
	configured := validTestConfig()
	if configured.CertificationRelayEnabled {
		t.Fatal("certification relay fixture is not default-off")
	}
	configured.CertificationRelayTokenFile = "/run/credentials/certification-relay-token"
	if err := validateConfig(configured); err == nil {
		t.Fatal("disabled certification relay accepted dormant configuration")
	}

	configured = validTestConfig()
	configured.CertificationRelayEnabled = true
	if err := validateConfig(configured); err == nil {
		t.Fatal("enabled certification relay accepted missing bounded configuration")
	}
	configured.CertificationRelayTokenFile = "/run/credentials/certification-relay-token"
	configured.CertificationRelayTTLSeconds = 600
	configured.CertificationRelayMaxPending = 8
	if err := validateConfig(configured); err != nil {
		t.Fatalf("valid certification relay rejected: %v", err)
	}
	configured.CertificationRelayTokenFile = configured.RelayTokenFile
	if err := validateConfig(configured); err == nil {
		t.Fatal("certification relay reused onboarding bearer")
	}
}

func TestConfigAcceptsHandlelessDIDWebAccount(t *testing.T) {
	configured := validTestConfig()
	configured.Accounts[0].DID = "did:web:mail.example.com"
	configured.Accounts[0].Handle = ""
	if err := validateConfig(configured); err != nil {
		t.Fatalf("handleless did:web account rejected: %v", err)
	}
}

func TestConfigAcceptsCertifiedProviderWithoutSeedAccount(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts = nil
	configured.CertifiedProviders = []certifiedProviderConfig{{
		Origin:                     "https://spaces.other.example",
		AuthorityCertificateSHA256: strings.Repeat("b", 64),
		AuthorityEvidenceFile:      "/run/credentials/authority-evidence-other",
	}}
	if err := validateConfig(configured); err != nil {
		t.Fatalf("provider-only authority config rejected: %v", err)
	}

	configured.CertifiedProviders[0].Origin = "https://spaces.other.example/path"
	if err := validateConfig(configured); err == nil {
		t.Fatal("pathful certified provider origin was accepted")
	}
}

func TestConfigRejectsConflictingProviderCertificates(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts[0].AuthorityCertificateSHA256 = strings.Repeat("a", 64)
	configured.Accounts[0].AuthorityEvidenceFile = "/run/credentials/authority-evidence-a"
	configured.CertifiedProviders = []certifiedProviderConfig{{
		Origin:                     configured.Accounts[0].PDSOrigin,
		AuthorityCertificateSHA256: strings.Repeat("b", 64),
		AuthorityEvidenceFile:      "/run/credentials/authority-evidence-b",
	}}
	if err := validateConfig(configured); err == nil {
		t.Fatal("one provider origin accepted conflicting authority certificates")
	}
}

func TestConfigAllowsMultipleAccountsAtOneCertifiedPDS(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts[0].AuthorityCertificateSHA256 = strings.Repeat("a", 64)
	configured.Accounts[0].AuthorityEvidenceFile = "/run/credentials/authority-evidence-a"
	second := configured.Accounts[0]
	second.DID = "did:web:mail.example.com"
	second.Handle = ""
	second.ProvisioningMetadataPath = "/oauth/client/b9LyQ3/provision.json"
	second.SteadyMetadataPath = "/oauth/client/b9LyQ3/steady.json"
	second.AuthorityEvidenceFile = "/run/credentials/authority-evidence-b"
	configured.Accounts = append(configured.Accounts, second)
	if err := validateConfig(configured); err != nil {
		t.Fatalf("same certified PDS multi-account config rejected: %v", err)
	}
}

func TestBuildAdmissionSeedsKeepsCertifiedPinsAndAddsLiveCheckSeeds(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts[0].DID = "did:web:mail.example.com"
	configured.Accounts[0].Handle = ""
	configured.Accounts[0].AuthorityCertificateSHA256 = strings.Repeat("a", 64)
	configured.Accounts[0].AuthorityEvidenceFile = "/run/credentials/authority-evidence-a"
	live := accountConfig{
		DID: "did:web:live.example.com", Handle: "", PDSOrigin: "https://live-pds.example.com",
		SpaceHostOrigin: "https://live-pds.example.com", SpaceKey: "primary",
		ProvisioningMetadataPath: "/oauth/client/b9LyQ3/provision.json",
		SteadyMetadataPath:       "/oauth/client/b9LyQ3/steady.json",
	}
	configured.Accounts = append(configured.Accounts, live)
	loads := 0
	seeds, err := buildAdmissionSeeds(context.Background(), configured, func(_ context.Context, path, providerID, epoch, origin string) (string, error) {
		loads++
		if providerID != "official-spaces-transport@"+officialspaces.PinnedEpoch || epoch != officialspaces.PinnedEpoch {
			t.Fatalf("evidence identity = %q %q", providerID, epoch)
		}
		return strings.Repeat("a", 64), nil
	})
	if err != nil || loads != 1 || len(seeds) != 2 {
		t.Fatalf("seeds=%#v loads=%d err=%v", seeds, loads, err)
	}
	certified := seeds[0]
	if certified.Account.DID != "did:web:mail.example.com" ||
		certified.Provider.AuthorityCertificateSHA256 != strings.Repeat("a", 64) ||
		certified.Provider.Origin != configured.Accounts[0].PDSOrigin ||
		certified.Provider.AuthorityGeneration != authorityv3.AuthorityGeneration {
		t.Fatalf("certified seed = %#v", certified)
	}
	if seeds[1].Provider != (onboardingbroker.ProviderCertification{}) || seeds[1].Account.DID != live.DID {
		t.Fatalf("live-check seed = %#v", seeds[1])
	}
}

func TestBuildAdmissionSeedsRejectsEvidenceDigestDrift(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts[0].AuthorityCertificateSHA256 = strings.Repeat("a", 64)
	configured.Accounts[0].AuthorityEvidenceFile = "/run/credentials/authority-evidence-a"
	_, err := buildAdmissionSeeds(context.Background(), configured, func(context.Context, string, string, string, string) (string, error) {
		return strings.Repeat("b", 64), nil
	})
	if err == nil {
		t.Fatal("evidence digest drift was accepted")
	}
}

func TestBuildAdmissionSeedsRejectsHalfConfiguredCertification(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts[0].AuthorityCertificateSHA256 = strings.Repeat("a", 64)
	if _, err := buildAdmissionSeeds(context.Background(), configured, func(context.Context, string, string, string, string) (string, error) {
		return strings.Repeat("a", 64), nil
	}); err == nil {
		t.Fatal("certificate without evidence file was accepted")
	}
}

func TestBuildAdmissionSeedsKeepsConfiguredAccountCoveredByCertifiedProvider(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	digest := strings.Repeat("a", 64)
	configured.CertifiedProviders = []certifiedProviderConfig{{
		Origin:                     configured.Accounts[0].PDSOrigin,
		AuthorityCertificateSHA256: digest,
		AuthorityEvidenceFile:      "/run/credentials/provider-evidence",
	}}
	loads := 0
	seeds, err := buildAdmissionSeeds(context.Background(), configured, func(_ context.Context, path, _, _, origin string) (string, error) {
		loads++
		if path != "/run/credentials/provider-evidence" || origin != configured.Accounts[0].PDSOrigin {
			t.Fatalf("unexpected evidence load path=%q origin=%q", path, origin)
		}
		return digest, nil
	})
	if err != nil || len(seeds) != 1 || loads != 1 {
		t.Fatalf("seeds=%#v loads=%d err=%v", seeds, loads, err)
	}
	if seeds[0].Provider.AuthorityCertificateSHA256 != digest || seeds[0].Provider.Origin != configured.Accounts[0].PDSOrigin {
		t.Fatalf("configured certified account lost its pin: %#v", seeds[0].Provider)
	}
}

func TestBuildAdmissionSeedsNeedsNoEvidenceLoaderForLiveCheckAccounts(t *testing.T) {
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	seeds, err := buildAdmissionSeeds(context.Background(), configured, nil)
	if err != nil || len(seeds) != 1 {
		t.Fatalf("live-check seeds=%#v err=%v", seeds, err)
	}
	if seeds[0].Provider != (onboardingbroker.ProviderCertification{}) {
		t.Fatalf("live-check account gained a certificate: %#v", seeds[0].Provider)
	}
}

func TestAdmissionPreparerBuildsLiveCheckAndCertifiedDIDWebRuntimes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	plc := httptest.NewServer(http.NotFoundHandler())
	defer plc.Close()
	resolver, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	providerOrigin := "https://spaces.other.example"
	admission := onboardingbroker.Admission{
		Account: onboardingbroker.Account{
			DID: "did:web:mail.example.com", Handle: "", PDSOrigin: providerOrigin, SpaceKey: "primary",
		},
		ProvisioningMetadataPath: "/oauth/client/a8KzP2/provision.json",
		SteadyMetadataPath:       "/oauth/client/a8KzP2/steady.json",
	}
	certifiedAdmission := admission
	certifiedAdmission.ProvisioningMetadataPath = "/oauth/client/b9LyQ3/provision.json"
	certifiedAdmission.SteadyMetadataPath = "/oauth/client/b9LyQ3/steady.json"
	certifiedAdmission.Provider = onboardingbroker.ProviderCertification{
		ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch,
		Origin:     providerOrigin, Epoch: officialspaces.PinnedEpoch,
		AuthorityCertificateSHA256: strings.Repeat("a", 64),
		AuthorityGeneration:        authorityv3.AuthorityGeneration,
	}
	preparer := &brokerAdmissionPreparer{
		brokerOrigin: "https://spaces.comail.at", vault: vault, resolver: resolver,
		proofTimeout: 30 * time.Second, network: testIPResolver{},
	}
	for _, candidate := range []onboardingbroker.Admission{admission, certifiedAdmission} {
		runtime, binding, err := preparer.PrepareAdmission(context.Background(), candidate)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.Account != candidate.Account || runtime.Provisioning == nil || runtime.Steady == nil ||
			runtime.ProveSteady == nil || runtime.InitializeReady == nil {
			t.Fatalf("runtime = %#v", runtime)
		}
		if runtime.EnsureMailbox == nil || oauthclient.ValidateMailboxLoginGrant(strings.Fields(runtime.Steady.ClientMetadata().Scope), candidate.Account.DID, candidate.Account.SpaceKey) != nil {
			t.Fatal("admission runtime does not offer the combined exact mailbox consent")
		}
		if binding.Target.ProviderID != "official-spaces-transport@"+officialspaces.PinnedEpoch ||
			binding.Target.Epoch != officialspaces.PinnedEpoch ||
			binding.Target.AuthorityCertificateGeneration != authorityv3.AuthorityGeneration ||
			binding.Target.Origin != providerOrigin || binding.Target.RepoDID != candidate.Account.DID ||
			binding.Target.AuthorityCertificateSHA256 != candidate.Provider.AuthorityCertificateSHA256 {
			t.Fatalf("binding target = %#v", binding.Target)
		}
	}
}

func TestDurableAuthorityRestartReactivatesLiveCheckSeed(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	plc := httptest.NewServer(http.NotFoundHandler())
	defer plc.Close()
	resolver, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts[0].DID = "did:web:mail.example.com"
	configured.Accounts[0].Handle = ""
	configured.Accounts[0].PDSOrigin = "https://spaces.other.example"
	configured.Accounts[0].SpaceHostOrigin = configured.Accounts[0].PDSOrigin
	if err := validateConfig(configured); err != nil {
		t.Fatal(err)
	}
	options := durableAuthorityOptions{
		network: testIPResolver{},
	}
	var broker *onboardingbroker.Handler
	var authority *authorityv3.Multiplexer
	var count int
	for restart := 0; restart < 2; restart++ {
		broker, authority, count, err = configureDurableAuthorityWithOptions(
			context.Background(), configured, strings.Repeat("r", 32), strings.Repeat("a", 32),
			vault, resolver, options,
		)
		if err != nil || broker == nil || authority == nil || count != 1 {
			t.Fatalf("restart=%d broker=%T authority=%T count=%d err=%v", restart, broker, authority, count, err)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", strings.NewReader(
		`{"version":1,"did":"did:web:dynamic.example.com","handle":"","pdsOrigin":"https://dynamic-pds.example"}`,
	))
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("r", 32))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	broker.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"authorization_required"`) {
		t.Fatalf("dynamic live-check admission status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestDurableAuthorityRestartReactivatesCertifiedSeed(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	plc := httptest.NewServer(http.NotFoundHandler())
	defer plc.Close()
	resolver, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	configured := validTestConfig()
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	configured.Accounts[0].DID = "did:web:mail.example.com"
	configured.Accounts[0].Handle = ""
	configured.Accounts[0].PDSOrigin = "https://spaces.other.example"
	configured.Accounts[0].SpaceHostOrigin = configured.Accounts[0].PDSOrigin
	configured.Accounts[0].AuthorityCertificateSHA256 = strings.Repeat("a", 64)
	configured.Accounts[0].AuthorityEvidenceFile = "/run/credentials/authority-evidence-a"
	if err := validateConfig(configured); err != nil {
		t.Fatal(err)
	}
	options := durableAuthorityOptions{
		loadEvidence: func(context.Context, string, string, string, string) (string, error) {
			return strings.Repeat("a", 64), nil
		},
		network: testIPResolver{},
	}
	for restart := 0; restart < 2; restart++ {
		broker, authority, count, err := configureDurableAuthorityWithOptions(
			context.Background(), configured, strings.Repeat("r", 32), strings.Repeat("a", 32),
			vault, resolver, options,
		)
		if err != nil || broker == nil || authority == nil || count != 1 {
			t.Fatalf("restart=%d broker=%T authority=%T count=%d err=%v", restart, broker, authority, count, err)
		}
	}
}

func TestRootHandlerExposesOnlyHealthAndBrokerRoutes(t *testing.T) {
	broker := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/onboarding/start" {
			response.WriteHeader(http.StatusTeapot)
			return
		}
		http.NotFound(response, request)
	})
	handler := newRootHandler(broker, nil, nil, nil, nil, nil)

	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK || health.Body.String() != "{\"ok\":true}" || health.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("health response: status=%d body=%q headers=%v", health.Code, health.Body.String(), health.Header())
	}
	postHealth := httptest.NewRecorder()
	handler.ServeHTTP(postHealth, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if postHealth.Code != http.StatusNotFound {
		t.Fatalf("POST health status = %d", postHealth.Code)
	}
	forwarded := httptest.NewRecorder()
	handler.ServeHTTP(forwarded, httptest.NewRequest(http.MethodPost, "/v1/onboarding/start", nil))
	if forwarded.Code != http.StatusTeapot {
		t.Fatalf("broker route status = %d", forwarded.Code)
	}
}

func TestBrokerHealthRetainsStartedRelease(t *testing.T) {
	identity := strings.Repeat("c", 40) + "-" + strings.Repeat("d", 16)
	t.Setenv("COMAIL_RELEASE_IDENTITY", identity)
	handler := newRootHandler(http.NotFoundHandler(), nil, nil, nil, nil, nil)
	t.Setenv("COMAIL_RELEASE_IDENTITY", "new-selection")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusOK || response.Header().Get("X-Comail-App-Release") != identity {
		t.Fatalf("health status=%d headers=%v", response.Code, response.Header())
	}
}

func TestRootHandlerMountsAuthorityUnderIsolatedPrefix(t *testing.T) {
	brokerCalls := 0
	broker := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		brokerCalls++
		response.WriteHeader(http.StatusNotFound)
	})
	authorityCalls := 0
	authority := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		authorityCalls++
		if request.URL.Path != "/v3/capabilities" {
			t.Fatalf("authority path = %q", request.URL.Path)
		}
		response.WriteHeader(http.StatusNoContent)
	})
	handler := newRootHandler(broker, authority, nil, nil, nil, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/authority/v3/capabilities", strings.NewReader("{}")))
	if response.Code != http.StatusNoContent || authorityCalls != 1 || brokerCalls != 0 {
		t.Fatalf("status=%d authority=%d broker=%d", response.Code, authorityCalls, brokerCalls)
	}
}

func TestRootHandlerMountsCertificationRelayWithoutBrokerFallback(t *testing.T) {
	brokerCalls := 0
	broker := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		brokerCalls++
		response.WriteHeader(http.StatusNotFound)
	})
	relayCalls := 0
	relay := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		relayCalls++
		if request.URL.Path != oauthcallbackrelay.ProvisioningMetadataPath {
			t.Fatalf("relay path=%q", request.URL.Path)
		}
		response.WriteHeader(http.StatusNoContent)
	})
	handler := newRootHandler(broker, nil, relay, nil, nil, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, oauthcallbackrelay.ProvisioningMetadataPath, nil))
	if response.Code != http.StatusNoContent || relayCalls != 1 || brokerCalls != 0 {
		t.Fatalf("status=%d relay=%d broker=%d", response.Code, relayCalls, brokerCalls)
	}
}

func TestReadOwnerSecretRejectsWhitespaceAndShortBearer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "relay-token")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret, err := readOwnerSecret(path)
	if err != nil || secret != strings.Repeat("a", 32) {
		t.Fatalf("secret=%q err=%v", secret, err)
	}
	if err := os.WriteFile(path, []byte("too-short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwnerSecret(path); err == nil {
		t.Fatal("short bearer was accepted")
	}
}

func TestOpenOrCreateVaultIsIdempotentAndRejectsPartialState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(dir, "oauth.vault")
	keyPath := filepath.Join(dir, "oauth.key")
	created, err := openOrCreateVault(vaultPath, keyPath)
	if err != nil || created == nil {
		t.Fatalf("create vault: store=%T err=%v", created, err)
	}
	reopened, err := openOrCreateVault(vaultPath, keyPath)
	if err != nil || reopened == nil {
		t.Fatalf("reopen vault: store=%T err=%v", reopened, err)
	}
	for _, path := range []string{vaultPath, keyPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("state file %s: mode=%v", path, info.Mode().Perm())
		}
	}

	partialDir := t.TempDir()
	if err := os.Chmod(partialDir, 0o700); err != nil {
		t.Fatal(err)
	}
	partialVault := filepath.Join(partialDir, "oauth.vault")
	if err := os.WriteFile(partialVault, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openOrCreateVault(partialVault, filepath.Join(partialDir, "missing.key")); err == nil {
		t.Fatal("partial vault state was accepted or overwritten")
	}
}

func validTestConfig() config {
	return config{
		Enabled:             true,
		Listen:              "127.0.0.1:39095",
		BrokerOrigin:        "https://spaces.comail.at",
		ReturnURL:           "https://comail.at/webmail/login",
		RelayTokenFile:      "/run/credentials/relay-token",
		VaultFile:           "/var/lib/comail-spaces-broker/oauth.vault",
		VaultKeyFile:        "/run/credentials/oauth-vault-key",
		PLCOrigin:           "https://plc.directory",
		ProofTimeoutSeconds: 30,
		ShutdownSeconds:     10,
		Accounts: []accountConfig{{
			DID: testAccountDID, Handle: "scott.spaces-alpha.bsky.network",
			PDSOrigin: "https://spaces-alpha.host.bsky.network", SpaceHostOrigin: "https://spaces-alpha.host.bsky.network",
			SpaceKey: "primary", ProvisioningMetadataPath: "/oauth/client/a8KzP2/provision.json",
			SteadyMetadataPath: "/oauth/client/a8KzP2/steady.json",
		}},
	}
}

func TestOnboardingReturnTarget(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		valid        bool
	}{
		{"production", "https://comail.at/webmail/login", true},
		{"broker", "https://spaces.comail.at/webmail/login", true},
		{"foreign", "https://other.example/webmail/login", false},
		{"query", "https://spaces.comail.at/webmail/login?x=1", false},
		{"fragment", "https://spaces.comail.at/webmail/login#x", false},
		{"credentials", "https://user@spaces.comail.at/webmail/login", false},
		{"http", "http://spaces.comail.at/webmail/login", false},
		{"path", "https://spaces.comail.at/webmail/other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.ReturnURL = tc.target
			if got := validateConfig(cfg) == nil; got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}

func TestEmptyAccountModeRequiresExplicitOptIn(t *testing.T) {
	configured := validTestConfig()
	configured.Accounts = nil
	if err := validateConfig(configured); err == nil {
		t.Fatal("empty default configuration was accepted")
	}
	configured.AllowEmptyAccounts = true
	data, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("explicit empty mode rejected: %v", err)
	}
	configured.Accounts = validTestConfig().Accounts
	if err := validateConfig(configured); err == nil {
		t.Fatal("empty mode accepted a configured account")
	}
	configured.Accounts = nil
	configured.AuthorityEnabled = true
	configured.AuthorityTokenFile = "/run/credentials/authority-token"
	if err := validateConfig(configured); err == nil {
		t.Fatal("empty mode accepted dynamic authority")
	}
}

func emptyBrokerConfig(t *testing.T) (config, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := validTestConfig()
	c.Accounts = nil
	c.AllowEmptyAccounts = true
	c.PLCOrigin = "https://unreachable.invalid"
	c.RelayTokenFile = filepath.Join(dir, "token")
	c.VaultFile = filepath.Join(dir, "vault")
	c.VaultKeyFile = filepath.Join(dir, "key")
	if err := os.WriteFile(c.RelayTokenFile, []byte("synthetic-relay-token-at-least-24-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	return c, dir
}

func writeBrokerTestConfig(t *testing.T, c config, dir string) string {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEmptyAccountBrokerServesHealthAndRejectsOnboarding(t *testing.T) {
	configured, dir := emptyBrokerConfig(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	configured.Listen = address
	path := writeBrokerTestConfig(t, configured, dir)
	identity := strings.Repeat("c", 40) + "-" + strings.Repeat("d", 16)
	t.Setenv("COMAIL_RELEASE_IDENTITY", identity)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, path) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("broker shutdown: %v", err)
		}
	}()
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := "http://" + address
	var health *http.Response
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		health, err = client.Get(origin + "/healthz")
		if err == nil {
			break
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("broker stopped: %v", err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = health.Body.Close()
	if health.StatusCode != http.StatusOK || health.Header.Get("X-Comail-App-Release") != identity {
		t.Fatalf("health status=%d identity=%q", health.StatusCode, health.Header.Get("X-Comail-App-Release"))
	}
	// Startup prepared the account locks and holds the marker for this vault.
	observer, err := authvault.Open(configured.VaultFile, configured.VaultKeyFile)
	if err != nil || !observer.LockAwareBrokerRunning() {
		t.Fatalf("running broker holds no account-lock marker for its vault: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost, origin+"/v1/onboarding/start", strings.NewReader(`{"version":1,"did":"`+testAccountDID+`","handle":""}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer synthetic-relay-token-at-least-24-bytes")
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("onboarding status=%d", response.StatusCode)
	}
	response, err = client.Get(origin + "/oauth/client/a8KzP2/provision.json")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("metadata status=%d", response.StatusCode)
	}
}

func TestActiveIdentityPathsRequirePLCResolver(t *testing.T) {
	for _, test := range []struct {
		name      string
		configure func(*config)
	}{
		{"account", func(c *config) { c.AllowEmptyAccounts = false; c.Accounts = validTestConfig().Accounts }},
		{"calendar", func(c *config) { c.Calendar = configuredCalendar() }},
		{"contacts", func(c *config) { c.Contacts = configuredContacts() }},
		{"files", func(c *config) { c.Files = configuredFiles() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, dir := emptyBrokerConfig(t)
			test.configure(&c)
			path := writeBrokerTestConfig(t, c, dir)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := run(ctx, path)
			if err == nil || !strings.Contains(err.Error(), "configure DID resolver") {
				t.Fatalf("resolver error = %v", err)
			}
		})
	}
}

func TestConfiguredAccountLimit(t *testing.T) {
	for _, limit := range []int{0, 1, 12000, 20000, 100000} {
		configured := validTestConfig()
		configured.AccountLimit = limit
		if err := validateConfig(configured); err != nil {
			t.Fatalf("limit %d: %v", limit, err)
		}
	}
	for _, limit := range []int{-1, 100001} {
		configured := validTestConfig()
		configured.AccountLimit = limit
		if err := validateConfig(configured); err == nil {
			t.Fatalf("invalid limit %d accepted", limit)
		}
	}
}
