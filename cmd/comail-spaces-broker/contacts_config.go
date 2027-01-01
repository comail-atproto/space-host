package main

import (
	"errors"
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

func validateContactsConfig(configured config) error {
	c := configured.Contacts
	if c == nil {
		return nil
	}
	if c.PerAccount {
		if !configured.AuthorityEnabled || !c.Enabled || c.Epoch != contacts.PinnedEpoch || c.ActorDID != "" || c.PDSOrigin != "" || c.SpaceKey != "" || c.ProfileID != "" || c.AddressBookID != "" || c.SessionIDFile != "" || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validInboxReturnURLForHost(c.ReturnURL, "contacts", configured.PrivateFixture != nil) {
			return errors.New("account contacts require the admitted Spaces directory, separate browser consent and no fixed identities")
		}
	} else {
		actor, err := syntax.ParseDID(c.ActorDID)
		key, keyErr := syntax.ParseRecordKey(c.SpaceKey)
		space := "at://" + c.ActorDID + "/space/" + contacts.SpaceType + "/" + c.SpaceKey
		if !c.Enabled || !contacts.ValidProfile(space, c.Epoch) || err != nil || actor.String() != c.ActorDID || len(c.ActorDID) > 256 || (actor.Method() != "plc" && actor.Method() != "web") || keyErr != nil || key.String() == "*" || len(space) > 512 {
			return errors.New("contacts requires explicit enablement and one exact actor Space and epoch")
		}
		if !cleanPublicHTTPSOrigin(c.PDSOrigin) || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validCalendarProfile(c.ProfileID) || len(c.AddressBookID) == 0 || len(c.AddressBookID) > 128 || strings.TrimSpace(c.AddressBookID) != c.AddressBookID || strings.ContainsAny(c.AddressBookID, " \t\r\n\x00") {
			return errors.New("contacts requires an exact actor PDS, Inbox issuer, and opaque profile and book IDs")
		}
	}
	if c.ReturnURL != "" && !validInboxReturnURLForHost(c.ReturnURL, "contacts", configured.PrivateFixture != nil) {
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
	reserved := reservedBrokerPaths(configured, true, false, false)
	return requireDistinctPaths(reserved, "contacts requires separate absolute vault, key, session reference, and assertion-key paths", paths...)
}
