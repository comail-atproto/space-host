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
	// BlobWrites needs a separate blob privacy check of this provider.
	BlobWrites bool `json:"blobWrites,omitempty"`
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
	// CleanupLedgerFile turns on the report of old bytes. Nothing deletes them.
	CleanupLedgerFile string `json:"cleanupLedgerFile,omitempty"`

	blobWrites bool

	PrivateByteQualifications []filesProviderQualification `json:"privateByteQualifications,omitempty"`
}

// fileBlobOrigins lists the providers where new files may use blobs.
func fileBlobOrigins(c *filesConfig) []string {
	var origins []string
	if c == nil || !c.PerAccount || !c.PrivateByteTransportQualified {
		return nil
	}
	for _, qualification := range c.PrivateByteQualifications {
		if qualification.BlobWrites && qualification.Epoch == c.Epoch {
			origins = append(origins, qualification.Origin)
		}
	}
	return origins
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
	if c.CleanupLedgerFile != "" && !c.PerAccount {
		return errors.New("the files cleanup report requires per-account configuration")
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
		if !configured.AuthorityEnabled || !c.Enabled || c.Epoch != officialspaces.FilePersonalPinnedEpoch || c.ActorDID != "" || c.PDSOrigin != "" || c.SpaceKey != "" || c.ProfileID != "" || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validInboxReturnURL(c.ReturnURL, "files") {
			return errors.New("account files require the admitted Spaces directory, separate browser consent and no fixed identities")
		}
	} else {
		target, err := fileauthority.NewTarget(c.PDSOrigin, c.ActorDID, c.SpaceKey)
		if !c.Enabled || err != nil || !cleanPublicHTTPSOrigin(c.PDSOrigin) || len(c.ActorDID) > 256 || (!strings.HasPrefix(c.ActorDID, "did:plc:") && !strings.HasPrefix(c.ActorDID, "did:web:")) || len(target.SpaceURI) > 512 || !officialspaces.ValidFilePersonalTarget(target.SpaceURI, c.Epoch) || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validCalendarProfile(c.ProfileID) || !validInboxReturnURL(c.ReturnURL, "files") {
			return errors.New("files requires an exact actor, private Space, epoch, profile, issuer and browser return URL")
		}
	}
	reserved := reservedBrokerPaths(configured, true, true, false)
	paths := []string{c.VaultFile, c.VaultKeyFile, c.InboxAssertionKeyFile}
	if c.CleanupLedgerFile != "" {
		paths = append(paths, c.CleanupLedgerFile)
	}
	return requireDistinctPaths(reserved, "files requires separate absolute vault, key, assertion-key and cleanup ledger paths", paths...)
}
