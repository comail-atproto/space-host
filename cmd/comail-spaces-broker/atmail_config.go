package main

import "errors"

type atmailConfig struct {
	Enabled               bool   `json:"enabled"`
	PerAccount            bool   `json:"perAccount"`
	InboxIssuer           string `json:"inboxIssuer"`
	InboxAssertionKeyFile string `json:"inboxAssertionPublicKeyFile"`
}

func validateAtmailConfig(c config) error {
	a := c.Atmail
	if a == nil {
		return nil
	}
	if !a.Enabled || !a.PerAccount || !c.AuthorityEnabled || !c.InboxLoginEnabled || !cleanPublicHTTPSOrigin(a.InboxIssuer) || !safeAbsolutePath(a.InboxAssertionKeyFile) {
		return errors.New("Atmail requires account Inbox login, an HTTPS issuer and an absolute assertion-key path")
	}
	paths := []string{c.RelayTokenFile, c.AuthorityTokenFile, c.CertificationRelayTokenFile, c.VaultFile, c.VaultKeyFile, c.InboxSharedOAuthKeyFile}
	for _, account := range c.Accounts {
		paths = append(paths, account.AuthorityEvidenceFile)
	}
	for _, provider := range c.CertifiedProviders {
		paths = append(paths, provider.AuthorityEvidenceFile)
	}
	if v := c.Files; v != nil {
		paths = append(paths, v.VaultFile, v.VaultKeyFile, v.InboxAssertionKeyFile)
	}
	if v := c.Contacts; v != nil {
		paths = append(paths, v.VaultFile, v.VaultKeyFile, v.InboxAssertionKeyFile, v.SessionIDFile)
	}
	if v := c.Calendar; v != nil {
		paths = append(paths, v.VaultFile, v.VaultKeyFile, v.InboxAssertionKeyFile, v.OwnerTokenFile, v.OwnerSessionIDFile, v.MembershipSessionIDFile)
	}
	for _, path := range paths {
		if path == a.InboxAssertionKeyFile {
			return errors.New("Atmail requires a separate assertion-key path")
		}
	}
	return nil
}
