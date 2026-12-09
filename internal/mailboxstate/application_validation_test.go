package mailboxstate

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

func TestOfficialApplicationValidationContractDigestIsPinned(t *testing.T) {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(OfficialApplicationValidationContract)))
	if digest != OfficialApplicationValidationSHA256 {
		t.Fatalf("application validation contract digest=%q; want %q", digest, OfficialApplicationValidationSHA256)
	}
}

func TestValidateOfficialCreateAcceptsExactFiveSchemaRecords(t *testing.T) {
	inventory := validOfficialInventory(t)
	seen := make(map[string]bool)
	for _, source := range inventory.records {
		encoded, _, err := officialRecordJSON(source.Value)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateOfficialCreate(inventory.target.RepoDID, source.Collection, source.RKey, encoded); err != nil {
			t.Fatalf("collection=%s rkey=%s: %v", source.Collection, source.RKey, err)
		}
		seen[source.Collection] = true
	}
	for _, collection := range []string{
		mailbox.MessageCollection,
		MessageStateRevisionCollection,
		MessageStateOperationCollection,
		FolderRevisionCollection,
		FolderOperationCollection,
	} {
		if !seen[collection] {
			t.Fatalf("fixture did not exercise %s", collection)
		}
	}
}

func TestValidateOfficialCreateAcceptsOnlyExactIMAPSubscriptionShapes(t *testing.T) {
	const actor = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"
	record, err := imapuid.NewSubscriptionRecord(actor, 1, "subscribe-01", "Receipts", true)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record.Value)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateOfficialCreate(actor, imapuid.Collection, record.RKey, encoded); err != nil {
		t.Fatalf("valid subscription record rejected: %v (%s)", err, encoded)
	}
	for _, extra := range []string{`"folderId":"folder-` + strings.Repeat("a", 64) + `"`, `"uid":1`} {
		mutated := strings.TrimSuffix(string(encoded), "}") + "," + extra + "}"
		if err := ValidateOfficialCreate(actor, imapuid.Collection, record.RKey, json.RawMessage(mutated)); err == nil {
			t.Fatalf("subscription record with inapplicable field accepted: %s", mutated)
		}
	}
	folder, err := imapuid.NewFolderRecord(actor, "folder-"+strings.Repeat("c", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(folder.Value)
	if err != nil {
		t.Fatal(err)
	}
	if string(legacy) != `{"$type":"email.atmos.imapIdentity","sequence":1,"kind":"folder","folderId":"folder-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","uidValidity":1}` {
		t.Fatalf("folder record encoding changed: %s", legacy)
	}
	if err := ValidateOfficialCreate(actor, imapuid.Collection, folder.RKey, legacy); err != nil {
		t.Fatalf("legacy folder record rejected: %v", err)
	}
	message, err := imapuid.NewMessageRecord(actor, 2, imapuid.MessageBinding{
		FolderID: folder.Value.FolderID, LogicalMessageID: "sha256-" + strings.Repeat("a", 64),
		Version: "sha256-" + strings.Repeat("b", 64), MembershipEpoch: "state-" + strings.Repeat("c", 64),
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	messageJSON, err := json.Marshal(message.Value)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(messageJSON), "mailboxName") || strings.Contains(string(messageJSON), "clientOperationId") || !strings.Contains(string(messageJSON), `"folderId":"`+folder.Value.FolderID+`"`) {
		t.Fatalf("legacy message record encoding changed: %s", messageJSON)
	}
}

func TestValidateOfficialCreateAcceptsAndChecksSubmissionRecords(t *testing.T) {
	const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	intent, err := submissionstate.NewIntent(submissionstate.IntentInput{
		ActorDID: actor, OperationID: "webmail-send-01H00000000000000000000000",
		LogicalMessageID: "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Fingerprint:      "sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Sender:           "alice@example.test", Recipients: []string{"bob@example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	claimToken := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	attempt, err := submissionstate.NewAttempt(actor, intent.Record.OperationID, submissionstate.AttemptInput{
		Attempt: 1, RequestDigest: intent.Record.RequestDigest, Decision: submissionstate.DecisionSend,
		ClaimToken: claimToken, Recipients: []string{"bob@example.test"}, ClaimedAt: "2026-11-10T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := submissionstate.NewResult(actor, intent.Record.OperationID, submissionstate.ResultInput{
		Attempt: 1, RequestDigest: intent.Record.RequestDigest, ClaimToken: claimToken,
		ClaimedAt: attempt.Record.ClaimedAt, CompletedAt: "2026-11-10T12:00:30Z",
		Outcomes: []submissionstate.RecipientOutcome{{Recipient: "bob@example.test", Status: submissionstate.OutcomeAccepted, SMTPCode: 250}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A local delivery is accepted on a verified receipt and has no SMTP code.
	localResult := result
	localResult.Record.Outcomes = []submissionstate.RecipientOutcome{{Recipient: "bob@example.test", Status: submissionstate.OutcomeAccepted, Receipt: "sha256-" + strings.Repeat("c", 64)}}
	for _, record := range []struct {
		collection, key string
		value           any
	}{
		{mailbox.SubmissionIntentCollection, intent.RKey, intent.Record},
		{mailbox.SubmissionAttemptCollection, attempt.RKey, attempt.Record},
		{mailbox.SubmissionResultCollection, result.RKey, result.Record},
		{mailbox.SubmissionResultCollection, localResult.RKey, localResult.Record},
	} {
		encoded, err := json.Marshal(record.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateOfficialCreate(actor, record.collection, record.key, encoded); err != nil {
			t.Fatalf("collection=%s: %v", record.collection, err)
		}
		var fields map[string]any
		if err := json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		fields["unexpected"] = "must be rejected"
		unknown, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateOfficialCreate(actor, record.collection, record.key, unknown); err == nil {
			t.Fatalf("collection=%s accepted unknown field", record.collection)
		}
	}
}

func TestValidateOfficialCreateRejectsUnknownFieldsAndSemanticDrift(t *testing.T) {
	inventory := validOfficialInventory(t)
	seen := make(map[string]bool)
	for _, source := range inventory.records {
		if seen[source.Collection] {
			continue
		}
		seen[source.Collection] = true
		encoded, _, err := officialRecordJSON(source.Value)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		fields["unexpected"] = true
		unknown, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		delete(fields, "unexpected")
		delete(fields, "$type")
		missingRequired, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		for name, input := range map[string]struct {
			rkey  string
			value []byte
		}{
			"unknown field":    {rkey: source.RKey, value: unknown},
			"missing required": {rkey: source.RKey, value: missingRequired},
			"wrong record key": {rkey: "wrong-record-key", value: encoded},
			"malformed json":   {rkey: source.RKey, value: []byte("{")},
		} {
			t.Run(source.Collection+"/"+name, func(t *testing.T) {
				if err := ValidateOfficialCreate(inventory.target.RepoDID, source.Collection, input.rkey, input.value); err == nil {
					t.Fatal("accepted an application-invalid hosted record")
				}
			})
		}
	}
	if len(seen) != 5 {
		t.Fatalf("negative fixtures covered %d collections; want 5", len(seen))
	}
	message := firstOfficialSource(t, inventory, mailbox.MessageCollection)
	if err := ValidateOfficialCreate(inventory.target.RepoDID, "email.atmos.unknown", message.RKey, officialSourceJSON(t, message)); err == nil {
		t.Fatal("accepted unknown collection")
	}

	for _, test := range []struct {
		name       string
		collection string
		field      string
	}{
		{name: "empty deliveredAt", collection: mailbox.MessageCollection, field: "deliveredAt"},
		{name: "empty messageDate", collection: mailbox.MessageCollection, field: "messageDate"},
		{name: "empty version", collection: MessageStateRevisionCollection, field: "version"},
		{name: "empty folder name", collection: FolderRevisionCollection, field: "name"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := firstOfficialSource(t, inventory, test.collection)
			var fields map[string]any
			if err := json.Unmarshal(officialSourceJSON(t, source), &fields); err != nil {
				t.Fatal(err)
			}
			fields[test.field] = ""
			encoded, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateOfficialCreate(inventory.target.RepoDID, source.Collection, source.RKey, encoded); err == nil {
				t.Fatal("accepted explicitly empty Lexicon-constrained field")
			}
		})
	}

	for _, test := range []struct {
		name       string
		collection string
		field      string
	}{
		{name: "null references", collection: mailbox.MessageCollection, field: "references"},
		{name: "null keywords", collection: MessageStateRevisionCollection, field: "keywords"},
		{name: "null deletePending", collection: MessageStateRevisionCollection, field: "deletePending"},
		{name: "null merge", collection: FolderRevisionCollection, field: "merge"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := firstOfficialSource(t, inventory, test.collection)
			var fields map[string]any
			if err := json.Unmarshal(officialSourceJSON(t, source), &fields); err != nil {
				t.Fatal(err)
			}
			fields[test.field] = nil
			encoded, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateOfficialCreate(inventory.target.RepoDID, source.Collection, source.RKey, encoded); err == nil {
				t.Fatal("accepted null that no mailbox Lexicon admits")
			}
		})
	}
}

func TestValidateOfficialCreateRejectsCaseFoldedAndDuplicateJSONFields(t *testing.T) {
	inventory := validOfficialInventory(t)
	tests := []struct {
		collection string
		exact      string
		caseFolded string
	}{
		{collection: mailbox.MessageCollection, exact: `"raw":`, caseFolded: `"Raw":`},
		{collection: MessageStateRevisionCollection, exact: `"logicalMessageId":`, caseFolded: `"LogicalMessageId":`},
		{collection: MessageStateOperationCollection, exact: `"requestDigest":`, caseFolded: `"RequestDigest":`},
		{collection: FolderRevisionCollection, exact: `"folderId":`, caseFolded: `"FolderId":`},
		{collection: FolderOperationCollection, exact: `"revisionRkey":`, caseFolded: `"RevisionRkey":`},
	}
	for _, test := range tests {
		source := firstOfficialSource(t, inventory, test.collection)
		exact := string(officialSourceJSON(t, source))
		caseFolded := []byte(strings.Replace(exact, test.exact, test.caseFolded, 1))
		if string(caseFolded) == exact {
			t.Fatalf("fixture for %s lacks %s", test.collection, test.exact)
		}
		t.Run(test.collection+"/case-folded", func(t *testing.T) {
			if err := ValidateOfficialCreate(inventory.target.RepoDID, source.Collection, source.RKey, caseFolded); err == nil {
				t.Fatal("accepted a case-folded JSON field")
			}
		})

		duplicate := []byte(strings.Replace(exact, `"$type":`, `"$type":"`+test.collection+`","$type":`, 1))
		if string(duplicate) == exact {
			t.Fatalf("fixture for %s lacks $type", test.collection)
		}
		t.Run(test.collection+"/duplicate", func(t *testing.T) {
			if err := ValidateOfficialCreate(inventory.target.RepoDID, source.Collection, source.RKey, duplicate); err == nil {
				t.Fatal("accepted a duplicate JSON field")
			}
		})
	}
}

func TestValidateOfficialCreateRejectsCaseFoldedAndDuplicateNestedJSONFields(t *testing.T) {
	inventory := validOfficialInventory(t)
	message := firstOfficialSource(t, inventory, mailbox.MessageCollection)
	messageJSON := string(officialSourceJSON(t, message))
	revision := firstOfficialSource(t, inventory, MessageStateRevisionCollection)
	var revisionFields map[string]any
	if err := json.Unmarshal(officialSourceJSON(t, revision), &revisionFields); err != nil {
		t.Fatal(err)
	}
	revisionFields["keywords"] = []map[string]any{{"name": "$seen", "present": true}}
	encodedRevision, err := json.Marshal(revisionFields)
	if err != nil {
		t.Fatal(err)
	}
	revisionJSON := string(encodedRevision)

	tests := []struct {
		name        string
		source      officialspaces.SourceRecord
		exactJSON   string
		exact       string
		replacement string
	}{
		{name: "blob field casing", source: message, exactJSON: messageJSON, exact: `"mimeType":`, replacement: `"MimeType":`},
		{name: "CID link casing", source: message, exactJSON: messageJSON, exact: `"$link":`, replacement: `"$Link":`},
		{name: "blob duplicate", source: message, exactJSON: messageJSON, exact: `"size":`, replacement: `"size":1,"size":`},
		{name: "keyword assignment casing", source: revision, exactJSON: revisionJSON, exact: `"present":`, replacement: `"Present":`},
		{name: "keyword assignment duplicate", source: revision, exactJSON: revisionJSON, exact: `"present":`, replacement: `"present":true,"present":`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mutated := []byte(strings.Replace(test.exactJSON, test.exact, test.replacement, 1))
			if string(mutated) == test.exactJSON {
				t.Fatalf("fixture lacks %s", test.exact)
			}
			if err := ValidateOfficialCreate(inventory.target.RepoDID, test.source.Collection, test.source.RKey, mutated); err == nil {
				t.Fatal("accepted an inexact nested JSON field")
			}
		})
	}
}

func firstOfficialSource(t *testing.T, inventory officialSpacesInventory, collection string) officialspaces.SourceRecord {
	t.Helper()
	for _, source := range inventory.records {
		if source.Collection == collection {
			return source
		}
	}
	t.Fatalf("missing %s fixture", collection)
	return officialspaces.SourceRecord{}
}

func officialSourceJSON(t *testing.T, source officialspaces.SourceRecord) []byte {
	t.Helper()
	encoded, _, err := officialRecordJSON(source.Value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
