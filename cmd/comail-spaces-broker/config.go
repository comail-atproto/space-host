package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	// A full list of explicit accounts takes about 230 bytes each.
	maxConfigBytes = 32 * 1024 * 1024
)

type config struct {
	AccountLimit   int                         `json:"accountLimit,omitempty"`
	PrivateFixture *oauthclient.PrivateFixture `json:"privateFixture,omitempty"`

	AllowEmptyAccounts           bool                      `json:"allowEmptyAccounts,omitempty"`
	Enabled                      bool                      `json:"enabled"`
	Listen                       string                    `json:"listen"`
	BrokerOrigin                 string                    `json:"brokerOrigin"`
	ReturnURL                    string                    `json:"returnUrl"`
	RelayTokenFile               string                    `json:"relayTokenFile"`
	AuthorityEnabled             bool                      `json:"authorityEnabled"`
	InboxLoginEnabled            bool                      `json:"inboxLoginEnabled,omitempty"`
	InboxSharedOAuthKeyFile      string                    `json:"inboxSharedOAuthKeyFile,omitempty"`
	InboxSharedOAuthProviders    []string                  `json:"inboxSharedOAuthProviders,omitempty"`
	AuthorityTokenFile           string                    `json:"authorityTokenFile"`
	SubmissionInboxTokenFile     string                    `json:"submissionInboxTokenFile,omitempty"`
	SubmissionRelayTokenFile     string                    `json:"submissionRelayTokenFile,omitempty"`
	CertificationRelayEnabled    bool                      `json:"certificationRelayEnabled"`
	CertificationRelayTokenFile  string                    `json:"certificationRelayTokenFile"`
	CertificationRelayTTLSeconds int                       `json:"certificationRelayTtlSeconds"`
	CertificationRelayMaxPending int                       `json:"certificationRelayMaxPending"`
	VaultFile                    string                    `json:"vaultFile"`
	VaultKeyFile                 string                    `json:"vaultKeyFile"`
	PLCOrigin                    string                    `json:"plcOrigin"`
	ProofTimeoutSeconds          int                       `json:"proofTimeoutSeconds"`
	ShutdownSeconds              int                       `json:"shutdownSeconds"`
	MailboxReplacements          []mailboxReplacement      `json:"-"`
	MailboxReplacementFile       string                    `json:"mailboxReplacementFile,omitempty"`
	Accounts                     []accountConfig           `json:"accounts"`
	CertifiedProviders           []certifiedProviderConfig `json:"certifiedProviders,omitempty"`
	Calendar                     *calendarConfig           `json:"calendar,omitempty"`
	Contacts                     *contactsConfig           `json:"contacts,omitempty"`
	Atmail                       *atmailConfig             `json:"atmail,omitempty"`
	Files                        *filesConfig              `json:"files,omitempty"`
}

type accountConfig struct {
	GroupMail                  bool   `json:"groupMail,omitempty"`
	DID                        string `json:"did"`
	Handle                     string `json:"handle"`
	PDSOrigin                  string `json:"pdsOrigin"`
	SpaceHostOrigin            string `json:"spaceHostOrigin"`
	SpaceKey                   string `json:"spaceKey"`
	ProvisioningMetadataPath   string `json:"provisioningMetadataPath"`
	SteadyMetadataPath         string `json:"steadyMetadataPath"`
	AuthorityCertificateSHA256 string `json:"authorityCertificateSha256"`
	AuthorityEvidenceFile      string `json:"authorityEvidenceFile"`
}

type certifiedProviderConfig struct {
	Origin                     string `json:"origin"`
	AuthorityCertificateSHA256 string `json:"authorityCertificateSha256"`
	AuthorityEvidenceFile      string `json:"authorityEvidenceFile"`
}

func loadConfig(path string) (config, error) {
	if !safeAbsolutePath(path) {
		return config{}, errors.New("config path must be an absolute file path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return config{}, err
	}
	if len(data) == 0 || len(data) > maxConfigBytes {
		return config{}, errors.New("config size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var configured config
	if err := decoder.Decode(&configured); err != nil {
		return config{}, errors.New("config JSON is invalid")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return config{}, errors.New("config contains trailing data")
	}
	if configured.MailboxReplacementFile != "" {
		configured.MailboxReplacements, err = readMailboxReplacementPlan(configured)
		if err != nil {
			fmt.Fprintln(os.Stderr, "comail-spaces-broker: ignored mailbox replacement plan:", err)
		}
	}
	if err := validateConfig(configured); err != nil {
		return config{}, err
	}
	return configured, nil
}

func validateConfig(configured config) error {
	if err := validatePrivateFixture(configured); err != nil {
		return err
	}
	if !configured.Enabled {
		return errors.New("broker is default-off; set enabled=true explicitly")
	}
	host, port, err := net.SplitHostPort(configured.Listen)
	if err != nil || host != "127.0.0.1" || port == "" {
		return errors.New("listener must use exact IPv4 loopback")
	}
	if !cleanPublicHTTPSOrigin(configured.BrokerOrigin) || !onboardingbroker.ValidReturnURL(configured.BrokerOrigin, configured.ReturnURL) || !cleanPublicHTTPSOrigin(configured.PLCOrigin) {
		return errors.New("broker, return, and PLC URLs are not exact HTTPS targets")
	}
	if !safeAbsolutePath(configured.RelayTokenFile) || !safeAbsolutePath(configured.VaultFile) || !safeAbsolutePath(configured.VaultKeyFile) ||
		configured.RelayTokenFile == configured.VaultFile || configured.RelayTokenFile == configured.VaultKeyFile || configured.VaultFile == configured.VaultKeyFile {
		return errors.New("separate absolute relay, vault, and vault-key paths are required")
	}
	if configured.AuthorityEnabled {
		if !safeAbsolutePath(configured.AuthorityTokenFile) || configured.AuthorityTokenFile == configured.RelayTokenFile ||
			configured.AuthorityTokenFile == configured.VaultFile || configured.AuthorityTokenFile == configured.VaultKeyFile {
			return errors.New("enabled authority requires a separate absolute bearer path")
		}
		inboxPath, relayPath := configured.SubmissionInboxTokenFile, configured.SubmissionRelayTokenFile
		if (inboxPath == "") != (relayPath == "") || (inboxPath != "" &&
			(!safeAbsolutePath(inboxPath) || !safeAbsolutePath(relayPath) || inboxPath == relayPath ||
				inboxPath == configured.AuthorityTokenFile || relayPath == configured.AuthorityTokenFile ||
				inboxPath == configured.RelayTokenFile || relayPath == configured.RelayTokenFile ||
				inboxPath == configured.VaultFile || relayPath == configured.VaultFile ||
				inboxPath == configured.VaultKeyFile || relayPath == configured.VaultKeyFile)) {
			return errors.New("submission role bearers require distinct absolute runtime files")
		}
	} else if configured.AuthorityTokenFile != "" || configured.SubmissionInboxTokenFile != "" || configured.SubmissionRelayTokenFile != "" {
		return errors.New("disabled authority must not configure authority or submission bearer paths")
	}
	if configured.CertificationRelayEnabled {
		if !safeAbsolutePath(configured.CertificationRelayTokenFile) || configured.CertificationRelayTokenFile == configured.RelayTokenFile ||
			configured.CertificationRelayTokenFile == configured.AuthorityTokenFile || configured.CertificationRelayTokenFile == configured.VaultFile ||
			configured.CertificationRelayTokenFile == configured.VaultKeyFile || configured.CertificationRelayTTLSeconds < 1 ||
			configured.CertificationRelayTTLSeconds > 3600 || configured.CertificationRelayMaxPending < 1 || configured.CertificationRelayMaxPending > 128 {
			return errors.New("enabled certification relay requires a distinct bearer and bounded runtime")
		}
	} else if configured.CertificationRelayTokenFile != "" || configured.CertificationRelayTTLSeconds != 0 || configured.CertificationRelayMaxPending != 0 {
		return errors.New("disabled certification relay must not configure runtime values")
	}
	if configured.ProofTimeoutSeconds < 1 || configured.ProofTimeoutSeconds > 60 || configured.ShutdownSeconds < 1 || configured.ShutdownSeconds > 60 {
		return errors.New("proof and shutdown timeouts must be between 1 and 60 seconds")
	}
	limit, err := onboardingbroker.AccountLimit(configured.AccountLimit)
	if err != nil {
		return err
	}
	if len(configured.Accounts) > limit || len(configured.CertifiedProviders) > limit {
		return errors.New("account or certified-provider directory exceeds safety bound")
	}
	if configured.AllowEmptyAccounts && (configured.AuthorityEnabled || len(configured.Accounts) != 0) {
		return errors.New("empty account mode requires disabled authority and no accounts")
	}
	if !configured.AuthorityEnabled {
		if len(configured.Accounts) == 0 && !configured.AllowEmptyAccounts {
			return errors.New("disabled authority requires explicit accounts within the account limit")
		}
		if len(configured.CertifiedProviders) != 0 {
			return errors.New("disabled authority must not configure certified providers")
		}
	}
	seenDIDs := make(map[string]struct{}, len(configured.Accounts))
	seenPaths := make(map[string]struct{}, len(configured.Accounts)*2)
	providerCertificates := make(map[string]certifiedProviderConfig, len(configured.Accounts)+len(configured.CertifiedProviders))
	evidenceOwners := make(map[string]string, len(configured.Accounts)+len(configured.CertifiedProviders))
	for _, account := range configured.Accounts {
		did, didErr := syntax.ParseDID(account.DID)
		key, keyErr := syntax.ParseRecordKey(account.SpaceKey)
		if didErr != nil || did.String() != account.DID || (did.Method() != "plc" && did.Method() != "web") || keyErr != nil || key.String() == "*" {
			return errors.New("account contains an invalid exact DID, handle, or space key")
		}
		if account.Handle != "" {
			handle, handleErr := syntax.ParseHandle(account.Handle)
			if handleErr != nil || handle.String() != account.Handle {
				return errors.New("account contains an invalid exact DID, handle, or space key")
			}
		}
		if !cleanPublicHTTPSOrigin(account.PDSOrigin) || account.SpaceHostOrigin != account.PDSOrigin {
			return errors.New("account PDS and space-host must be the same exact public HTTPS origin")
		}
		if configured.AuthorityEnabled && (account.AuthorityCertificateSHA256 != "" || account.AuthorityEvidenceFile != "") {
			provider := certifiedProviderConfig{
				Origin: account.PDSOrigin, AuthorityCertificateSHA256: account.AuthorityCertificateSHA256,
				AuthorityEvidenceFile: account.AuthorityEvidenceFile,
			}
			if err := validateCertifiedProvider(configured, provider, providerCertificates, evidenceOwners); err != nil {
				return err
			}
		} else if account.AuthorityCertificateSHA256 != "" || account.AuthorityEvidenceFile != "" {
			return errors.New("disabled authority account must not configure a certificate or evidence path")
		}
		if _, duplicate := seenDIDs[account.DID]; duplicate {
			return errors.New("duplicate account DID")
		}
		seenDIDs[account.DID] = struct{}{}
		paths := []struct {
			path, suffix string
		}{{account.ProvisioningMetadataPath, "/provision.json"}, {account.SteadyMetadataPath, "/steady.json"}}
		for _, candidate := range paths {
			identityDerived := strings.Contains(candidate.path, account.DID) ||
				(account.Handle != "" && strings.Contains(candidate.path, account.Handle))
			if !validOpaqueMetadataPath(candidate.path, candidate.suffix) || identityDerived {
				return errors.New("account OAuth metadata path is not an opaque fixed profile path")
			}
			if _, duplicate := seenPaths[candidate.path]; duplicate {
				return errors.New("duplicate OAuth metadata path")
			}
			seenPaths[candidate.path] = struct{}{}
		}
	}
	for _, provider := range configured.CertifiedProviders {
		if err := validateCertifiedProvider(configured, provider, providerCertificates, evidenceOwners); err != nil {
			return err
		}
	}
	if err := validateCalendarConfig(configured); err != nil {
		return err
	}
	if err := validateContactsConfig(configured); err != nil {
		return err
	}
	if err := validateInboxLogin(configured); err != nil {
		return err
	}
	if err := validateMailboxReplacements(configured); err != nil {
		return err
	}
	if err := validateAtmailConfig(configured); err != nil {
		return err
	}
	return validateFilesConfig(configured)
}

func validateCertifiedProvider(
	configured config,
	provider certifiedProviderConfig,
	providers map[string]certifiedProviderConfig,
	evidenceOwners map[string]string,
) error {
	decoded, digestErr := hex.DecodeString(provider.AuthorityCertificateSHA256)
	if !cleanPublicHTTPSOrigin(provider.Origin) || digestErr != nil || len(decoded) != 32 ||
		provider.AuthorityCertificateSHA256 != strings.ToLower(provider.AuthorityCertificateSHA256) {
		return errors.New("enabled authority provider requires an exact origin and lowercase certificate digest")
	}
	if !safeAbsolutePath(provider.AuthorityEvidenceFile) || provider.AuthorityEvidenceFile == configured.RelayTokenFile ||
		provider.AuthorityEvidenceFile == configured.AuthorityTokenFile || provider.AuthorityEvidenceFile == configured.VaultFile ||
		provider.AuthorityEvidenceFile == configured.VaultKeyFile || provider.AuthorityEvidenceFile == configured.CertificationRelayTokenFile {
		return errors.New("enabled authority provider requires a separate absolute evidence path")
	}
	if existing, duplicate := providers[provider.Origin]; duplicate {
		if existing.AuthorityCertificateSHA256 != provider.AuthorityCertificateSHA256 {
			return errors.New("certified provider origin has conflicting authority material")
		}
		if origin, reused := evidenceOwners[provider.AuthorityEvidenceFile]; reused && origin != provider.Origin {
			return errors.New("authority evidence path is reused across provider origins")
		}
		evidenceOwners[provider.AuthorityEvidenceFile] = provider.Origin
		return nil
	}
	if origin, reused := evidenceOwners[provider.AuthorityEvidenceFile]; reused && origin != provider.Origin {
		return errors.New("authority evidence path is reused across provider origins")
	}
	providers[provider.Origin] = provider
	evidenceOwners[provider.AuthorityEvidenceFile] = provider.Origin
	if len(providers) > onboardingbroker.MaxAccountLimit {
		return errors.New("certified-provider directory exceeds safety bound")
	}
	return nil
}

func safeAbsolutePath(path string) bool {
	return filepath.IsAbs(path) && path != string(filepath.Separator) && filepath.Clean(path) == path
}

func cleanPublicHTTPSOrigin(raw string) bool {
	target, err := url.Parse(raw)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Port() != "" || target.Path != "" || target.RawPath != "" || target.RawQuery != "" || target.Fragment != "" {
		return false
	}
	hostname := target.Hostname()
	return net.ParseIP(hostname) == nil && strings.Contains(hostname, ".") && !strings.HasSuffix(hostname, ".") &&
		hostname != "localhost" && !strings.HasSuffix(hostname, ".localhost") && strings.ToLower(hostname) == hostname
}

func validOpaqueMetadataPath(path, suffix string) bool {
	const prefix = "/oauth/client/"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return false
	}
	slug := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	if len(slug) < 6 || len(slug) > 64 || strings.Contains(slug, "/") {
		return false
	}
	for _, character := range slug {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func (c config) accountLimit() int {
	limit, _ := onboardingbroker.AccountLimit(c.AccountLimit)
	return limit
}
