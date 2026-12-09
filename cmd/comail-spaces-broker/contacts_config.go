package main

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/contacts"
)

// contactsConfig enables one explicitly provisioned actor-owned contacts Space.
// OAuth sessions live only in this source's separate encrypted vault.
type contactsConfig struct {
	PerAccount            bool   `json:"perAccount,omitempty"`
	ReturnURL             string `json:"returnUrl,omitempty"`
	Enabled               bool   `json:"enabled"`
	Epoch                 string `json:"epoch"`
	InboxIssuer           string `json:"inboxIssuer"`
	InboxAssertionKeyFile string `json:"inboxAssertionPublicKeyFile"`
	ActorDID              string `json:"actorDid"`
	PDSOrigin             string `json:"pdsOrigin"`
	SpaceKey              string `json:"spaceKey"`
	ProfileID             string `json:"profileId"`
	AddressBookID         string `json:"addressBookId"`
	VaultFile             string `json:"vaultFile"`
	VaultKeyFile          string `json:"vaultKeyFile"`
	SessionIDFile         string `json:"sessionIdFile"`
	replacementID         string
}

func validContactsProfile(raw string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == raw
}

func validateContactsConfig(configured config) error {
	c := configured.Contacts
	if c == nil {
		return nil
	}
	if c.PerAccount {
		if !configured.AuthorityEnabled || !c.Enabled || c.Epoch != contacts.PinnedEpoch || c.ActorDID != "" || c.PDSOrigin != "" || c.SpaceKey != "" || c.ProfileID != "" || c.AddressBookID != "" || c.SessionIDFile != "" || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validPersonalReturnURL(c.ReturnURL, "contacts") {
			return errors.New("account contacts require the admitted Spaces directory, separate browser consent and no fixed identities")
		}
	} else {
		actor, err := syntax.ParseDID(c.ActorDID)
		key, keyErr := syntax.ParseRecordKey(c.SpaceKey)
		space := "at://" + c.ActorDID + "/space/" + contacts.SpaceType + "/" + c.SpaceKey
		if !c.Enabled || !contacts.ValidProfile(space, c.Epoch) || err != nil || actor.String() != c.ActorDID || len(c.ActorDID) > 256 || (actor.Method() != "plc" && actor.Method() != "web") || keyErr != nil || key.String() == "*" || len(space) > 512 {
			return errors.New("contacts requires explicit enablement and one exact actor Space and epoch")
		}
		if !cleanPublicHTTPSOrigin(c.PDSOrigin) || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validContactsProfile(c.ProfileID) || len(c.AddressBookID) == 0 || len(c.AddressBookID) > 128 || strings.TrimSpace(c.AddressBookID) != c.AddressBookID || strings.ContainsAny(c.AddressBookID, " \t\r\n\x00") {
			return errors.New("contacts requires an exact actor PDS, Inbox issuer, and opaque profile and book IDs")
		}
	}
	seen := map[string]bool{}
	for _, path := range []string{configured.RelayTokenFile, configured.AuthorityTokenFile, configured.CertificationRelayTokenFile, configured.VaultFile, configured.VaultKeyFile} {
		if path != "" {
			seen[path] = true
		}
	}
	for _, account := range configured.Accounts {
		if account.AuthorityEvidenceFile != "" {
			seen[account.AuthorityEvidenceFile] = true
		}
	}
	for _, provider := range configured.CertifiedProviders {
		if provider.AuthorityEvidenceFile != "" {
			seen[provider.AuthorityEvidenceFile] = true
		}
	}
	if calendar := configured.Calendar; calendar != nil {
		for _, path := range []string{calendar.OwnerTokenFile, calendar.VaultFile, calendar.VaultKeyFile, calendar.InboxAssertionKeyFile, calendar.OwnerSessionIDFile, calendar.MembershipSessionIDFile} {
			if path != "" {
				seen[path] = true
			}
		}
	}
	if c.ReturnURL != "" && !validPersonalReturnURL(c.ReturnURL, "contacts") {
		return errors.New("contacts requires an exact Inbox contacts return URL")
	}
	if c.ReturnURL != "" && c.SessionIDFile != "" {
		return errors.New("browser contacts requires separate consent rather than a provisioned session")
	}
	if c.ReturnURL == "" && c.SessionIDFile == "" {
		return errors.New("contacts requires browser consent or a provisioned session")
	}
	paths := []string{c.VaultFile, c.VaultKeyFile, c.InboxAssertionKeyFile}
	if c.SessionIDFile != "" {
		paths = append(paths, c.SessionIDFile)
	}
	for _, path := range paths {
		if !safeAbsolutePath(path) || seen[path] {
			return errors.New("contacts requires separate absolute vault, key, session reference, and assertion-key paths")
		}
		seen[path] = true
	}
	return nil
}

func validPersonalReturnURL(raw, kind string) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 1024 || u.Scheme != "https" || (u.Host != "comail.at" && u.Host != "inbox.comail.at") || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return false
	}
	return (kind == "contacts" || kind == "files") && (u.Path == "/en/"+kind || u.Path == "/"+kind)
}
