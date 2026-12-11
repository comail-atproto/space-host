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
	reserved := reservedBrokerPaths(c, true, true, true, c.InboxSharedOAuthKeyFile)
	return requireDistinctPaths(reserved, "Atmail requires a separate assertion-key path", a.InboxAssertionKeyFile)
}
