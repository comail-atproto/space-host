package main

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// calendarConfig enables one experimental calendar source. OAuth tokens live
// in encrypted vaults; Inbox account calendars borrow the combined login session.
type calendarConfig struct {
	Enabled                 bool                    `json:"enabled"`
	PermanentNames          bool                    `json:"permanentNames,omitempty"`
	PerAccount              bool                    `json:"perAccount,omitempty"`
	TimestampedWrites       bool                    `json:"timestampedWrites,omitempty"`
	Epoch                   string                  `json:"epoch"`
	InboxIssuer             string                  `json:"inboxIssuer"`
	InboxAssertionKeyFile   string                  `json:"inboxAssertionPublicKeyFile"`
	OwnerDID                string                  `json:"ownerDid"`
	OwnerPDSOrigin          string                  `json:"ownerPdsOrigin"`
	MemberDID               string                  `json:"memberDid"`
	MemberPDSOrigin         string                  `json:"memberPdsOrigin"`
	ReturnURL               string                  `json:"returnUrl"`
	SpaceKey                string                  `json:"spaceKey"`
	Role                    string                  `json:"role"`
	PolicyID                string                  `json:"policyId"`
	ExpiresAt               time.Time               `json:"expiresAt"`
	OwnerProfileID          string                  `json:"ownerProfileId"`
	MembershipProfileID     string                  `json:"membershipProfileId"`
	MemberProfileID         string                  `json:"memberProfileId"`
	OwnerTokenFile          string                  `json:"ownerTokenFile"`
	VaultFile               string                  `json:"vaultFile"`
	VaultKeyFile            string                  `json:"vaultKeyFile"`
	OwnerSessionIDFile      string                  `json:"ownerSessionIdFile,omitempty"`
	MembershipSessionIDFile string                  `json:"membershipSessionIdFile,omitempty"`
	Personal                *calendarPersonalConfig `json:"personal,omitempty"`
	replacementID           string
}

type calendarPersonalConfig struct {
	Epoch                  string `json:"epoch"`
	SpaceKey               string `json:"spaceKey"`
	OwnerProfileID         string `json:"ownerProfileId"`
	MemberProfileID        string `json:"memberProfileId"`
	OwnerSourcesProfileID  string `json:"ownerSourcesProfileId,omitempty"`
	MemberSourcesProfileID string `json:"memberSourcesProfileId,omitempty"`
}

func validCalendarProfile(raw string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == raw
}
func validateCalendarConfig(configured config) error {
	c := configured.Calendar
	if c == nil {
		return nil
	}
	if !c.Enabled || (c.Epoch != officialspaces.CalendarPinnedEpoch && c.Epoch != officialspaces.CalendarCanonicalEpoch) {
		return errors.New("calendar requires explicit enablement and the exact experimental epoch")
	}
	if c.PermanentNames && !c.PerAccount {
		return errors.New("permanent account names require per-account calendars")
	}
	if c.PerAccount {
		if c.Epoch != officialspaces.CalendarPinnedEpoch {
			return errors.New("per-account calendars retain the compatibility epoch; permanentNames selects new targets")
		}
		if !configured.AuthorityEnabled || c.OwnerDID != "" || c.MemberDID != "" || c.OwnerPDSOrigin != "" || c.MemberPDSOrigin != "" || c.SpaceKey != "" || c.Role != "" || c.PolicyID != "" || !c.ExpiresAt.IsZero() || c.OwnerProfileID != "" || c.MembershipProfileID != "" || c.MemberProfileID != "" || c.OwnerSessionIDFile != "" || c.MembershipSessionIDFile != "" || c.Personal != nil || c.OwnerTokenFile != "" || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validInboxReturnURLForHost(c.ReturnURL, "calendar", configured.PrivateFixture != nil) {
			return errors.New("account calendars require the existing Spaces directory and no fixed identities or offers")
		}
		reserved := reservedBrokerPaths(configured, false, false, false)
		return requireDistinctPaths(reserved, "account calendar credentials must be separate from mail", c.VaultFile, c.VaultKeyFile, c.InboxAssertionKeyFile)
	}
	for _, raw := range []string{c.OwnerDID, c.MemberDID} {
		did, err := syntax.ParseDID(raw)
		if err != nil || len(raw) > 256 || (did.Method() != "plc" && did.Method() != "web") {
			return errors.New("calendar requires exact owner and member DIDs")
		}
	}
	key, err := syntax.ParseRecordKey(c.SpaceKey)
	var policyErr error
	if c.PolicyID != "" {
		var policy syntax.RecordKey
		policy, policyErr = syntax.ParseRecordKey(c.PolicyID)
		if policyErr == nil && policy.String() == "*" {
			policyErr = errors.New("wildcard calendar policy ID")
		}
	}
	space := "at://" + c.OwnerDID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(c.Epoch) + "/" + c.SpaceKey
	if err != nil || key.String() == "*" || policyErr != nil || len(c.PolicyID) > 128 || len(space) > 512 || c.OwnerDID == c.MemberDID || (c.Role != "editor" && c.Role != "viewer") || c.ExpiresAt.IsZero() || c.ExpiresAt.After(time.Now().Add(7*24*time.Hour)) {
		return errors.New("calendar requires an exact offer, policy and expiry")
	}
	if !cleanPublicHTTPSOrigin(c.OwnerPDSOrigin) || !cleanPublicHTTPSOrigin(c.MemberPDSOrigin) {
		return errors.New("calendar PDS origins must be exact public HTTPS origins")
	}
	if !cleanPublicHTTPSOrigin(c.InboxIssuer) {
		return errors.New("calendar requires the exact Inbox assertion issuer")
	}
	if !validInboxReturnURL(c.ReturnURL, "calendar") {
		return errors.New("calendar requires a fixed existing Bulwark calendar return URL")
	}
	seenProfiles := map[string]bool{}
	profiles := []string{c.OwnerProfileID, c.MembershipProfileID, c.MemberProfileID}
	if c.Personal != nil {
		key, err := syntax.ParseRecordKey(c.Personal.SpaceKey)
		if err != nil || key.String() == "*" || (c.Personal.Epoch != officialspaces.CalendarPersonalPinnedEpoch && c.Personal.Epoch != officialspaces.CalendarPersonalCanonicalEpoch) {
			return errors.New("personal calendar requires an exact actor Space key and epoch")
		}
		for _, actor := range []string{c.OwnerDID, c.MemberDID} {
			space := "at://" + actor + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(c.Personal.Epoch) + "/" + c.Personal.SpaceKey
			if _, err := calendar.ParsePersonalSpaceURI(space); err != nil || len(space) > 512 {
				return errors.New("personal calendar requires an exact actor Space")
			}
		}
		profiles = append(profiles, c.Personal.OwnerProfileID, c.Personal.MemberProfileID)
		if c.Personal.OwnerSourcesProfileID != "" || c.Personal.MemberSourcesProfileID != "" {
			if c.Personal.OwnerSourcesProfileID == "" || c.Personal.MemberSourcesProfileID == "" {
				return errors.New("personal source preferences require separate owner and member OAuth profiles")
			}
			profiles = append(profiles, c.Personal.OwnerSourcesProfileID, c.Personal.MemberSourcesProfileID)
		}
	}
	for _, profile := range profiles {
		if !validCalendarProfile(profile) || seenProfiles[profile] {
			return errors.New("calendar OAuth profiles must be distinct opaque 32-byte identifiers")
		}
		seenProfiles[profile] = true
	}
	paths := []string{c.OwnerTokenFile, c.VaultFile, c.VaultKeyFile, c.InboxAssertionKeyFile}
	for _, path := range []string{c.OwnerSessionIDFile, c.MembershipSessionIDFile} {
		if path != "" {
			paths = append(paths, path)
		}
	}
	reserved := reservedBrokerPaths(configured, false, false, false)
	return requireDistinctPaths(reserved, "calendar requires distinct absolute credential and vault paths", paths...)
}

func reservedBrokerPaths(c config, includeCalendar, includeContacts, includeFiles bool, extras ...string) map[string]bool {
	seen := map[string]bool{}
	add := func(paths ...string) {
		for _, path := range paths {
			if path != "" {
				seen[path] = true
			}
		}
	}
	add(c.RelayTokenFile, c.AuthorityTokenFile, c.CertificationRelayTokenFile, c.VaultFile, c.VaultKeyFile)
	add(extras...)
	for _, account := range c.Accounts {
		add(account.AuthorityEvidenceFile)
	}
	for _, provider := range c.CertifiedProviders {
		add(provider.AuthorityEvidenceFile)
	}
	if includeCalendar && c.Calendar != nil {
		add(c.Calendar.OwnerTokenFile, c.Calendar.VaultFile, c.Calendar.VaultKeyFile, c.Calendar.InboxAssertionKeyFile, c.Calendar.OwnerSessionIDFile, c.Calendar.MembershipSessionIDFile)
	}
	if includeContacts && c.Contacts != nil {
		add(c.Contacts.VaultFile, c.Contacts.VaultKeyFile, c.Contacts.InboxAssertionKeyFile, c.Contacts.SessionIDFile)
	}
	if includeFiles && c.Files != nil {
		add(c.Files.VaultFile, c.Files.VaultKeyFile, c.Files.InboxAssertionKeyFile)
	}
	return seen
}

func requireDistinctPaths(seen map[string]bool, errMsg string, required ...string) error {
	for _, path := range required {
		if !safeAbsolutePath(path) || seen[path] {
			return errors.New(errMsg)
		}
		seen[path] = true
	}
	return nil
}

func validInboxReturnURL(raw, kind string) bool {
	return validInboxReturnURLForHost(raw, kind, false)
}

func validInboxReturnURLForHost(raw, kind string, allowFixtureHost bool) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 1024 || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || strings.Contains(u.Path, "//") {
		return false
	}
	if u.Host != "comail.at" && u.Host != "inbox.comail.at" && (!allowFixtureHost || !cleanPublicHTTPSOrigin("https://"+u.Host)) {
		return false
	}
	return (kind == "calendar" || kind == "contacts" || kind == "files") && (u.Path == "/en/"+kind || u.Path == "/"+kind)
}
