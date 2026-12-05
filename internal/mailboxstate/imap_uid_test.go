package mailboxstate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/imapuid"
)

func TestOfficialCreateValidatesIMAPIdentity(t *testing.T) {
	record, err := imapuid.NewFolderRecord(testRepoDID, testFolder, 1)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record.Value)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateOfficialCreate(testRepoDID, imapuid.Collection, record.RKey, encoded); err != nil {
		t.Fatalf("valid IMAP identity rejected: %v", err)
	}
	for _, invalid := range []string{
		strings.Replace(string(encoded), `"sequence":1`, `"sequence":0`, 1),
		strings.Replace(string(encoded), `"uidValidity":1`, `"uidValidity":0`, 1),
		strings.TrimSuffix(string(encoded), "}") + `,"uid":0}`,
		strings.TrimSuffix(string(encoded), "}") + `,"unknown":true}`,
	} {
		if err := ValidateOfficialCreate(testRepoDID, imapuid.Collection, record.RKey, []byte(invalid)); err == nil {
			t.Fatalf("invalid IMAP identity accepted: %s", invalid)
		}
	}
}

func TestOfficialRecoveryAcceptsIMAPIdentity(t *testing.T) {
	inventory := validOfficialInventory(t)
	initial, err := reduceOfficialSpacesInventory(context.Background(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	record, err := imapuid.NewFolderRecord(inventory.target.RepoDID, initial.MessageStates()[0].MailboxIDs[0], 1)
	if err != nil {
		t.Fatal(err)
	}
	inventory.records = append(inventory.records, sourceRecord(t, imapuid.Collection, record.RKey, record.Value))
	if _, err := reduceOfficialSpacesInventory(context.Background(), inventory); err != nil {
		t.Fatalf("valid IMAP identity prevented mailbox recovery: %v", err)
	}
}

func TestRecoveredIMAPMembershipIsSealedAndCopied(t *testing.T) {
	for _, accessor := range []bool{true, false} {
		t.Run(map[bool]string{true: "accessor copy", false: "source seal"}[accessor], func(t *testing.T) {
			reduced, err := reduceOfficialSpacesInventory(context.Background(), validOfficialInventory(t))
			if err != nil {
				t.Fatal(err)
			}
			states := reduced.MessageStates()
			if len(states) != 1 || len(states[0].MembershipEpochs) == 0 {
				t.Fatal("fixture must contain recovered folder membership")
			}
			folder := states[0].MailboxIDs[0]
			original := states[0].MembershipEpochs[folder]
			if accessor {
				states[0].MembershipEpochs[folder] = "tampered"
				if got := reduced.MessageStates()[0].MembershipEpochs[folder]; got != original {
					t.Fatal("accessor exposed mutable IMAP membership")
				}
			} else {
				reduced.messageStates[0].MembershipEpochs[folder] = "tampered"
				if !errors.Is(reduced.ValidateSeal(), ErrSourceReduction) || reduced.MessageStates() != nil {
					t.Fatal("IMAP membership was not covered by the source seal")
				}
			}
		})
	}
}

func TestReduceKeepsIMAPMembershipEpochAcrossFlagChanges(t *testing.T) {
	root := testRevision(t, "imap-root", nil, 1)
	root.Record.Version = testVersion
	root.Record.MailboxIDs = []string{testFolder}
	root = sealRevision(t, root)

	flag := testRevision(t, "imap-flag", []string{root.RKey}, 2)
	flag.Record.Keywords = []KeywordAssignment{{Name: "$seen", Present: true}}
	flag = sealRevision(t, flag)
	inventory := testInventory(root, flag)

	state, err := Reduce(testRepoDID, testLogicalID, []StateRevision{root, flag}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if got := state.MembershipEpochs[testFolder]; got != root.RKey {
		t.Fatalf("folder membership epoch after flag change = %q, want original revision %q", got, root.RKey)
	}
}

func TestReduceStartsNewIMAPMembershipEpochAfterRemoveAndReadd(t *testing.T) {
	root := testRevision(t, "imap-root", nil, 1)
	root.Record.Version = testVersion
	root.Record.MailboxIDs = []string{testFolder, testFolderB}
	root = sealRevision(t, root)

	removed := testRevision(t, "imap-remove", []string{root.RKey}, 2)
	removed.Record.MailboxIDs = []string{testFolderB}
	removed = sealRevision(t, removed)

	readded := testRevision(t, "imap-readd", []string{removed.RKey}, 3)
	readded.Record.MailboxIDs = []string{testFolder, testFolderB}
	readded = sealRevision(t, readded)
	inventory := testInventory(root, removed, readded)
	inventory.folders[testFolderB] = verifiedFolderReference{stateDigest: "sha256-" + strings.Repeat("e", 64)}
	inventory.seal = inventory.snapshotSeal()

	state, err := Reduce(testRepoDID, testLogicalID, []StateRevision{root, removed, readded}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if got := state.MembershipEpochs[testFolder]; got != readded.RKey {
		t.Fatalf("re-added folder epoch = %q, want new revision %q", got, readded.RKey)
	}
	if got := state.MembershipEpochs[testFolderB]; got != root.RKey {
		t.Fatalf("unchanged folder epoch = %q, want original revision %q", got, root.RKey)
	}
}

func TestReduceStartsNewIMAPMembershipEpochWhenMessageVersionChanges(t *testing.T) {
	root := testRevision(t, "imap-root", nil, 1)
	root.Record.Version = testVersion
	root.Record.MailboxIDs = []string{testFolder}
	root = sealRevision(t, root)

	replaced := testRevision(t, "imap-version-replaced", []string{root.RKey}, 2)
	replaced.Record.Version = "sha256-" + strings.Repeat("f", 64)
	replaced = sealRevision(t, replaced)
	inventory := testInventory(root, replaced)
	inventory.versions[replaced.Record.Version] = testLogicalID
	inventory.seal = inventory.snapshotSeal()

	state, err := Reduce(testRepoDID, testLogicalID, []StateRevision{root, replaced}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if got := state.MembershipEpochs[testFolder]; got != replaced.RKey {
		t.Fatalf("replaced message epoch = %q, want new revision %q", got, replaced.RKey)
	}
}

func TestIMAPMembershipEpochIsStableAcrossRepeatedRecovery(t *testing.T) {
	root := testRevision(t, "imap-root", nil, 1)
	root.Record.Version = testVersion
	root.Record.MailboxIDs = []string{testFolder}
	root = sealRevision(t, root)
	flag := testRevision(t, "imap-flag", []string{root.RKey}, 2)
	flag.Record.Keywords = []KeywordAssignment{{Name: "$seen", Present: true}}
	flag.Record.CreatedAt = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	flag = sealRevision(t, flag)
	inventory := testInventory(root, flag)

	first, err := Reduce(testRepoDID, testLogicalID, []StateRevision{flag, root}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Reduce(testRepoDID, testLogicalID, []StateRevision{root, flag}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if first.MembershipEpochs[testFolder] != second.MembershipEpochs[testFolder] || first.MembershipEpochs[testFolder] != root.RKey {
		t.Fatalf("recovered membership epochs differ: first=%v second=%v", first.MembershipEpochs, second.MembershipEpochs)
	}
}

func TestOfficialRecoveryKeepsStoredSubscriptionsReadable(t *testing.T) {
	for _, unsubscribe := range []bool{false, true} {
		t.Run(map[bool]string{false: "subscribed", true: "unsubscribed"}[unsubscribe], func(t *testing.T) {
			inventory := validOfficialInventory(t)
			record, err := imapuid.NewSubscriptionRecord(inventory.target.RepoDID, 1, "stored-subscribe", "Projects", true)
			if err != nil {
				t.Fatal(err)
			}
			inventory.records = append(inventory.records, sourceRecord(t, imapuid.Collection, record.RKey, record.Value))
			if unsubscribe {
				record, err = imapuid.NewSubscriptionRecord(inventory.target.RepoDID, 2, "stored-unsubscribe", "Projects", false)
				if err != nil {
					t.Fatal(err)
				}
				inventory.records = append(inventory.records, sourceRecord(t, imapuid.Collection, record.RKey, record.Value))
			}
			reduced, err := reduceOfficialSpacesInventory(t.Context(), inventory)
			if err != nil {
				t.Fatalf("stored subscription prevented recovery: %v", err)
			}
			identities, err := imapuid.ReduceInventory(inventory.target.RepoDID, reduced.IMAPIdentities())
			if err != nil {
				t.Fatal(err)
			}
			names := identities.Subscriptions()
			if (!unsubscribe && (len(names) != 1 || names[0].MailboxName != "Projects")) || (unsubscribe && len(names) != 0) {
				t.Fatalf("stored subscription state changed: %+v", names)
			}
		})
	}
}
