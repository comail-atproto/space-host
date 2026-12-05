package main

import (
	"errors"
	"strings"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

type filesProviderQualification struct {
	Origin string `json:"origin"`
	Epoch  string `json:"epoch"`
}

type filesConfig struct {
	PerAccount                    bool   `json:"perAccount,omitempty"`
	Enabled                       bool   `json:"enabled"`
	PrivateByteTransportQualified bool   `json:"privateByteTransportQualified"`
	HierarchyWrites               bool   `json:"hierarchyWrites"`
	ActorDID                      string `json:"actorDid"`
	PDSOrigin                     string `json:"pdsOrigin"`
	SpaceKey                      string `json:"spaceKey"`
	Epoch                         string `json:"epoch"`
	ProfileID                     string `json:"profileId"`
	InboxIssuer                   string `json:"inboxIssuer"`
	InboxAssertionKeyFile         string `json:"inboxAssertionPublicKeyFile"`
	ReturnURL                     string `json:"returnUrl"`
	VaultFile                     string `json:"vaultFile"`
	VaultKeyFile                  string `json:"vaultKeyFile"`

	PrivateByteQualifications []filesProviderQualification `json:"privateByteQualifications,omitempty"`
}

func filesSpaceURI(c filesConfig) string {
	return "at://" + c.ActorDID + "/space/" + fileauthority.PersonalSpaceType + "/" + c.SpaceKey
}

func validateFilesConfig(configured config) error {
	c := configured.Files
	if c == nil {
		return nil
	}
	if len(c.PrivateByteQualifications) > 128 || !c.PerAccount && len(c.PrivateByteQualifications) != 0 {
		return errors.New("file provider qualifications require bounded per-account configuration")
	}
	seenOrigins := make(map[string]bool, len(c.PrivateByteQualifications))
	for _, qualification := range c.PrivateByteQualifications {
		if !cleanPublicHTTPSOrigin(qualification.Origin) || qualification.Epoch != c.Epoch || seenOrigins[qualification.Origin] {
			return errors.New("file provider qualifications must bind unique HTTPS origins to the configured epoch")
		}
		seenOrigins[qualification.Origin] = true
	}
	if c.PerAccount {
		if c.PrivateByteTransportQualified && len(c.PrivateByteQualifications) == 0 {
			return errors.New("account file activation requires exact qualified PDS origins and epochs")
		}
		if !configured.AuthorityEnabled || !c.Enabled || c.Epoch != officialspaces.FilePersonalPinnedEpoch || c.ActorDID != "" || c.PDSOrigin != "" || c.SpaceKey != "" || c.ProfileID != "" || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validPersonalReturnURL(c.ReturnURL, "files") {
			return errors.New("account files require the admitted Spaces directory, separate browser consent and no fixed identities")
		}
	} else {
		target, err := fileauthority.NewTarget(c.PDSOrigin, c.ActorDID, c.SpaceKey)
		if !c.Enabled || err != nil || !cleanPublicHTTPSOrigin(c.PDSOrigin) || len(c.ActorDID) > 256 || (!strings.HasPrefix(c.ActorDID, "did:plc:") && !strings.HasPrefix(c.ActorDID, "did:web:")) || len(target.SpaceURI) > 512 || !officialspaces.ValidFilePersonalTarget(target.SpaceURI, c.Epoch) || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validContactsProfile(c.ProfileID) || !validPersonalReturnURL(c.ReturnURL, "files") {
			return errors.New("files requires an exact actor, private Space, epoch, profile, issuer and browser return URL")
		}
	}
	paths := []string{configured.RelayTokenFile, configured.AuthorityTokenFile, configured.CertificationRelayTokenFile, configured.VaultFile, configured.VaultKeyFile}
	for _, account := range configured.Accounts {
		paths = append(paths, account.AuthorityEvidenceFile)
	}
	for _, provider := range configured.CertifiedProviders {
		paths = append(paths, provider.AuthorityEvidenceFile)
	}
	if calendar := configured.Calendar; calendar != nil {
		paths = append(paths, calendar.OwnerTokenFile, calendar.VaultFile, calendar.VaultKeyFile, calendar.InboxAssertionKeyFile, calendar.OwnerSessionIDFile, calendar.MembershipSessionIDFile)
	}
	if contacts := configured.Contacts; contacts != nil {
		paths = append(paths, contacts.VaultFile, contacts.VaultKeyFile, contacts.InboxAssertionKeyFile, contacts.SessionIDFile)
	}
	seen := map[string]bool{}
	for _, path := range paths {
		if path != "" {
			seen[path] = true
		}
	}
	for _, path := range []string{c.VaultFile, c.VaultKeyFile, c.InboxAssertionKeyFile} {
		if !safeAbsolutePath(path) || seen[path] {
			return errors.New("files requires separate absolute vault, key and assertion-key paths")
		}
		seen[path] = true
	}
	return nil
}
