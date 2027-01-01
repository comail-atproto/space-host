package main

import (
	"errors"
	"os"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

func validatePrivateFixture(cfg config) error {
	f := cfg.PrivateFixture
	if f == nil {
		return nil
	}
	domain := os.Getenv("COMAIL_SPACES_FIXTURE_DOMAIN")
	brokerOrigin := os.Getenv("COMAIL_SPACES_FIXTURE_BROKER_ORIGIN")
	if domain == "" && brokerOrigin == "" {
		domain = "fixture.example"
		brokerOrigin = "https://broker.fixture.example"
	}
	if _, err := syntax.ParseHandle(domain); err != nil || strings.ToLower(domain) != domain || !cleanPublicHTTPSOrigin(brokerOrigin) {
		return errors.New("private fixture needs a valid operator-configured domain and broker origin")
	}
	if f.PDSOrigin != "https://alpha."+domain || f.PLCOrigin != "https://plc."+domain ||
		f.MetadataOrigin != "https://meta.app."+domain || cfg.PLCOrigin != f.PLCOrigin ||
		cfg.BrokerOrigin != brokerOrigin ||
		cfg.ReturnURL != cfg.BrokerOrigin+"/webmail/login" {
		return errors.New("private fixture requires the exact staging PDS, PLC, metadata and return origins")
	}
	if cfg.AllowEmptyAccounts || !cfg.AuthorityEnabled || len(cfg.Accounts) == 0 || len(cfg.Accounts) > 2 || len(cfg.CertifiedProviders) != 0 ||
		cfg.InboxLoginEnabled || cfg.InboxSharedOAuthKeyFile != "" || len(cfg.InboxSharedOAuthProviders) != 0 ||
		cfg.CertificationRelayEnabled || cfg.SubmissionInboxTokenFile != "" || cfg.SubmissionRelayTokenFile != "" {
		return errors.New("private fixture requires one or two explicitly configured mailboxes and no extra authority profiles")
	}
	if cfg.Calendar != nil && (!cfg.Calendar.PerAccount || !cfg.Calendar.Enabled || cfg.Calendar.InboxIssuer != cfg.BrokerOrigin) {
		return errors.New("private fixture calendar requires per-account configuration with the fixture broker issuer")
	}
	if cfg.Contacts != nil && (!cfg.Contacts.PerAccount || !cfg.Contacts.Enabled || cfg.Contacts.InboxIssuer != cfg.BrokerOrigin) {
		return errors.New("private fixture contacts require per-account configuration with the fixture broker issuer")
	}
	if cfg.Files != nil && (!cfg.Files.PerAccount || !cfg.Files.Enabled || cfg.Files.InboxIssuer != cfg.BrokerOrigin) {
		return errors.New("private fixture files require per-account configuration with the fixture broker issuer")
	}
	for _, account := range cfg.Accounts {
		did, err := syntax.ParseDID(account.DID)
		if err != nil || did.Method() != "plc" || !strings.HasSuffix(account.Handle, "."+domain) ||
			account.PDSOrigin != f.PDSOrigin || account.SpaceHostOrigin != f.PDSOrigin || account.SpaceKey != "primary" ||
			account.AuthorityCertificateSHA256 != "" || account.AuthorityEvidenceFile != "" {
			return errors.New("private fixture requires synthetic primary mailboxes on its exact PDS")
		}
	}
	if len(cfg.Accounts) == 2 && strings.EqualFold(cfg.Accounts[0].Handle, cfg.Accounts[1].Handle) {
		return errors.New("private fixture mailboxes require distinct handles")
	}
	return nil
}
