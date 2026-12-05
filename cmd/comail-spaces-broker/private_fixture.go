package main

import (
	"errors"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

func validatePrivateFixture(cfg config) error {
	f := cfg.PrivateFixture
	if f == nil {
		return nil
	}
	const domain = "fixture.example"
	if f.PDSOrigin != "https://alpha."+domain || f.PLCOrigin != "https://plc."+domain ||
		f.MetadataOrigin != "https://meta.app."+domain || cfg.PLCOrigin != f.PLCOrigin ||
		cfg.BrokerOrigin != "https://broker.fixture.example" ||
		cfg.ReturnURL != cfg.BrokerOrigin+"/webmail/login" {
		return errors.New("private fixture requires the exact staging PDS, PLC, metadata and return origins")
	}
	if cfg.AllowEmptyAccounts || !cfg.AuthorityEnabled || len(cfg.Accounts) != 1 || len(cfg.CertifiedProviders) != 0 ||
		cfg.InboxLoginEnabled || cfg.InboxSharedOAuthKeyFile != "" || len(cfg.InboxSharedOAuthProviders) != 0 ||
		cfg.Calendar != nil || cfg.Contacts != nil || cfg.Files != nil ||
		cfg.CertificationRelayEnabled || cfg.SubmissionInboxTokenFile != "" || cfg.SubmissionRelayTokenFile != "" {
		return errors.New("private fixture requires one explicitly configured mailbox and no extra authority profiles")
	}
	account := cfg.Accounts[0]
	did, err := syntax.ParseDID(account.DID)
	if err != nil || did.Method() != "plc" || !strings.HasSuffix(account.Handle, "."+domain) ||
		account.PDSOrigin != f.PDSOrigin || account.SpaceHostOrigin != f.PDSOrigin || account.SpaceKey != "primary" ||
		account.AuthorityCertificateSHA256 != "" || account.AuthorityEvidenceFile != "" {
		return errors.New("private fixture requires one synthetic primary mailbox on its exact PDS")
	}
	return nil
}
