package main

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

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

	// Older settings list PDSs here. Files works on every PDS now, so the list
	// is accepted and not used.
	UnusedQualifications json.RawMessage `json:"privateByteQualifications,omitempty"`
}

func filesSpaceURI(c filesConfig) string {
	return "at://" + c.ActorDID + "/space/" + fileauthority.PersonalSpaceType + "/" + c.SpaceKey
}

func validateFilesConfig(configured config) error {
	c := configured.Files
	if c == nil {
		return nil
	}
	if c.CleanupLedgerFile != "" && !c.PerAccount {
		return errors.New("the files cleanup report requires per-account configuration")
	}
	if c.PerAccount {
		if !configured.AuthorityEnabled || !c.Enabled || c.Epoch != officialspaces.FilePersonalPinnedEpoch || c.ActorDID != "" || c.PDSOrigin != "" || c.SpaceKey != "" || c.ProfileID != "" || !cleanPublicHTTPSOrigin(c.InboxIssuer) || !validInboxReturnURLForHost(c.ReturnURL, "files", configured.PrivateFixture != nil) {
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
