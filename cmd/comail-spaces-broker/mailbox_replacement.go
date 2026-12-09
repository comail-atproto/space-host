package main

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/securefile"
)

type mailboxReplacement struct {
	ID              string `json:"id"`
	DID             string `json:"did"`
	SpaceKey        string `json:"spaceKey"`
	OldOrigin       string `json:"oldOrigin"`
	NewOrigin       string `json:"newOrigin"`
	ReplaceCalendar bool   `json:"replaceCalendar,omitempty"`
	ReplaceContacts bool   `json:"replaceContacts,omitempty"`
}

type spaceHostResolver interface {
	ResolveSpaceHost(context.Context, syntax.DID, bool) (string, error)
}

func readMailboxReplacementPlan(c config) ([]mailboxReplacement, error) {
	if !safeAbsolutePath(c.MailboxReplacementFile) {
		return nil, errors.New("mailbox replacement file must be an absolute path")
	}
	plan, err := securefile.Read(c.MailboxReplacementFile, maxConfigBytes)
	if err != nil {
		return nil, errors.New("mailbox replacement file is unavailable")
	}
	if err := decodeTransitionJSON(plan, &c.MailboxReplacements); err != nil || len(c.MailboxReplacements) == 0 {
		return nil, errors.New("mailbox replacement file must list approved replacements")
	}
	if err := validateMailboxReplacements(c); err != nil {
		return nil, err
	}
	return c.MailboxReplacements, nil
}

func validateMailboxReplacements(c config) error {
	if len(c.MailboxReplacements) == 0 {
		return nil
	}
	if len(c.MailboxReplacements) > maxMovedAccounts || !c.AuthorityEnabled || !c.InboxLoginEnabled || c.PrivateFixture != nil {
		return errors.New("mailbox replacements require Inbox authority and valid production settings")
	}
	dids, ids := map[string]bool{}, map[string]bool{}
	for _, replacement := range c.MailboxReplacements {
		did, didErr := syntax.ParseDID(replacement.DID)
		rkey, keyErr := syntax.ParseRecordKey(replacement.SpaceKey)
		id, idErr := hex.DecodeString(replacement.ID)
		if didErr != nil || (did.Method() != "plc" && did.Method() != "web") ||
			keyErr != nil || rkey == "*" || idErr != nil || len(id) != 16 || replacement.ID != strings.ToLower(replacement.ID) ||
			replacement.OldOrigin == replacement.NewOrigin || !movedCanonicalOrigin(replacement.OldOrigin, false) ||
			!movedCanonicalOrigin(replacement.NewOrigin, false) || dids[replacement.DID] || ids[replacement.ID] {
			return errors.New("mailbox replacement requires a unique ID and an exact DID, Space and pair of distinct PDS origins")
		}
		if replacement.ReplaceCalendar && (c.Calendar == nil || !c.Calendar.Enabled || !c.Calendar.PerAccount) {
			return errors.New("Calendar replacement requires enabled account calendars")
		}
		if replacement.ReplaceContacts && (c.Contacts == nil || !c.Contacts.Enabled || !c.Contacts.PerAccount) {
			return errors.New("Contacts replacement requires enabled account contacts")
		}
		dids[replacement.DID], ids[replacement.ID] = true, true
	}
	return nil
}

func mailboxReplacementAdmissions(c config, admissions []onboardingbroker.Admission) (map[string]onboardingbroker.Admission, error) {
	if err := validateMailboxReplacements(c); err != nil || len(c.MailboxReplacements) == 0 {
		return nil, err
	}
	saved := make(map[string]onboardingbroker.Admission, len(admissions))
	for _, admission := range admissions {
		saved[admission.Account.DID] = admission
	}
	next := make(map[string]onboardingbroker.Admission, len(c.MailboxReplacements))
	for _, replacement := range c.MailboxReplacements {
		admission, found := saved[replacement.DID]
		if !found || admission.Account.PDSOrigin != replacement.OldOrigin || admission.Account.SpaceKey != replacement.SpaceKey ||
			admission.Provider != (onboardingbroker.ProviderCertification{}) {
			return nil, errors.New("mailbox replacement must match the saved live-check mailbox")
		}
		admission.Account.PDSOrigin = replacement.NewOrigin
		admission.Account.PreviousPDSOrigin = replacement.OldOrigin
		admission.Account.MailboxReplacementID = replacement.ID
		admission.Account.ReplaceCalendar = replacement.ReplaceCalendar
		admission.Account.ReplaceContacts = replacement.ReplaceContacts
		prefix := "/oauth/client/" + replacement.ID
		admission.ProvisioningMetadataPath = prefix + "/provision.json"
		admission.SteadyMetadataPath = prefix + "/steady.json"
		next[replacement.DID] = admission
	}
	return next, nil
}

func verifyMailboxReplacementPDS(ctx context.Context, account onboardingbroker.Account, resolver spaceHostResolver) error {
	proof, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	origin, err := resolver.ResolveSpaceHost(proof, syntax.DID(account.DID), true)
	if err != nil || origin != account.PDSOrigin {
		return errors.New("mailbox replacement PDS does not match the member's current DID document")
	}
	return nil
}
