package mailboxstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

const (
	OfficialApplicationValidationContract = "comail-official-application-validation-v10|strict-exact-case-json|no-duplicate-fields|no-unknown-fields|no-null|nine-schema-record-local-semantics|deterministic-rkeys|complete-source-authenticated-stable-latest-car-latest-cross-record-validation|submission-dsn-never-exclusive|submission-attempt-hash-only|imap-membership-identities|folder-name-generation-claims|imap-subscriptions"
	OfficialApplicationValidationSHA256   = "47029191e8bab4edb4aa8f877161d359fe9c9c89e1c27d40c72cf0305d82efeb"
)

// ValidateOfficialCreate performs Comail's exact application-side validation
// before a mailbox record is sent to a hosted Spaces PDS with provider Lexicon
// validation explicitly disabled. Recovery independently repeats stricter,
// repository-complete validation over a source-authenticated stable
// latest/CAR/latest read from the trusted PDS and its referenced blobs.
func ValidateOfficialCreate(repoDID, collection, rkey string, value json.RawMessage) error {
	fields, err := decodeOfficialFields(value)
	if err != nil || validateOfficialJSONShape(collection, fields) != nil {
		return mailbox.ErrInvalidRecord
	}
	switch collection {
	case mailbox.MessageCollection:
		var record mailbox.MessageRecord
		if err := decodeOfficialStrictJSON(value, &record); err != nil {
			return mailbox.ErrInvalidRecord
		}
		if (fields.has("deliveredAt") && record.DeliveredAt == "") ||
			(fields.has("messageDate") && record.MessageDate == "") {
			return mailbox.ErrInvalidRecord
		}
		if err := validateOfficialMessage(repoDID, rkey, record); err != nil {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case MessageStateRevisionCollection:
		record, err := DecodeRevisionRecord(value)
		if err != nil {
			return mailbox.ErrInvalidRecord
		}
		if fields.has("version") && record.Version == "" {
			return mailbox.ErrInvalidRecord
		}
		// Cross-record existence is intentionally deferred to the complete,
		// signature-checked recovery snapshot. These placeholders let the exact
		// record-local validator reuse the reducer's shape/rkey checks without
		// treating caller-supplied partial inventory as authoritative.
		inventory := VerifiedSnapshot{
			versions: make(map[string]string),
			folders:  make(map[string]verifiedFolderReference),
		}
		if record.Version != "" {
			inventory.versions[record.Version] = record.LogicalMessageID
		}
		for _, folderID := range record.MailboxIDs {
			inventory.folders[folderID] = verifiedFolderReference{stateDigest: "sha256-0000000000000000000000000000000000000000000000000000000000000000"}
		}
		if err := validateRevision(repoDID, record.LogicalMessageID, StateRevision{RKey: rkey, Record: record}, inventory); err != nil {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case MessageStateOperationCollection:
		record, err := DecodeOperationClaimRecord(value)
		if err != nil || record.Type != MessageStateOperationCollection || !validSHA256Identifier(record.RequestDigest) || !validStateRKey(record.RevisionRKey) {
			return mailbox.ErrInvalidRecord
		}
		expected, err := OperationClaimRKey(repoDID, record.LogicalMessageID, record.OperationID)
		if err != nil || expected != rkey {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case FolderRevisionCollection:
		record, err := DecodeFolderRevisionRecord(value)
		if err != nil || (fields.has("name") && record.Name == "") ||
			validateFolderRevision(repoDID, record.FolderID, FolderStateRevision{RKey: rkey, Record: record}) != nil {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case FolderOperationCollection:
		record, err := DecodeFolderOperationClaimRecord(value)
		if err != nil || record.Type != FolderOperationCollection || !validFolderStateRKey(record.RevisionRKey) {
			return mailbox.ErrInvalidRecord
		}
		expected, err := FolderOperationClaimRKey(repoDID, record.FolderID, record.OperationID)
		if err != nil || expected != rkey {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case mailbox.SubmissionIntentCollection:
		var record submissionstate.IntentRecord
		if err := decodeOfficialStrictJSON(value, &record); err != nil || submissionstate.ValidateIntentRecord(repoDID, rkey, record) != nil {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case mailbox.SubmissionAttemptCollection:
		var record submissionstate.AttemptRecord
		if err := decodeOfficialStrictJSON(value, &record); err != nil || submissionstate.ValidateAttemptRecord(repoDID, rkey, record) != nil {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case mailbox.SubmissionResultCollection:
		var record submissionstate.ResultRecord
		if err := decodeOfficialStrictJSON(value, &record); err != nil || submissionstate.ValidateResultRecord(repoDID, rkey, record) != nil {
			return mailbox.ErrInvalidRecord
		}
		return nil

	case mailbox.IMAPIdentityCollection:
		var record imapuid.IdentityRecord
		if err := decodeOfficialStrictJSON(value, &record); err != nil || !imapuid.ValidRecord(repoDID, imapuid.Record{RKey: rkey, Value: record}) {
			return mailbox.ErrInvalidRecord
		}
		switch record.Kind {
		case imapuid.KindFolder:
			for _, field := range []string{"uid", "operationId", "logicalMessageId", "version", "membershipEpoch"} {
				if fields.has(field) {
					return mailbox.ErrInvalidRecord
				}
			}
			if fields.has("mailboxName") || fields.has("clientOperationId") {
				return mailbox.ErrInvalidRecord
			}
		case imapuid.KindMessage:
			if fields.has("uidValidity") || fields.has("mailboxName") || fields.has("clientOperationId") {
				return mailbox.ErrInvalidRecord
			}
		case imapuid.KindSubscribe, imapuid.KindUnsubscribe:
			if !fields.has("operationId") || !fields.has("clientOperationId") || !fields.has("mailboxName") ||
				fields.has("folderId") || fields.has("uidValidity") || fields.has("uid") ||
				fields.has("logicalMessageId") || fields.has("version") || fields.has("membershipEpoch") {
				return mailbox.ErrInvalidRecord
			}
		default:
			return mailbox.ErrInvalidRecord
		}
		return nil

	default:
		return mailbox.ErrInvalidRecord
	}
}

type officialJSONValue struct {
	object map[string]officialJSONValue
	array  []officialJSONValue
}

type officialFields map[string]officialJSONValue

func decodeOfficialFields(value json.RawMessage) (officialFields, error) {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	decoded, err := decodeOfficialJSONValue(decoder, 0)
	if err != nil {
		return nil, mailbox.ErrInvalidRecord
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) || decoded.object == nil {
		return nil, mailbox.ErrInvalidRecord
	}
	return decoded.object, nil
}

func validateOfficialEncodedJSON(collection string, value []byte) error {
	fields, err := decodeOfficialFields(value)
	if err != nil {
		return mailbox.ErrInvalidRecord
	}
	return validateOfficialJSONShape(collection, fields)
}

func (fields officialFields) has(name string) bool {
	_, present := fields[name]
	return present
}

func decodeOfficialJSONValue(decoder *json.Decoder, depth int) (officialJSONValue, error) {
	if depth > 128 {
		return officialJSONValue{}, mailbox.ErrInvalidRecord
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return officialJSONValue{}, mailbox.ErrInvalidRecord
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		switch token.(type) {
		case string, bool, json.Number:
			return officialJSONValue{}, nil
		default:
			return officialJSONValue{}, mailbox.ErrInvalidRecord
		}
	}
	switch delimiter {
	case '{':
		object := make(map[string]officialJSONValue)
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			key, ok := keyToken.(string)
			if keyErr != nil || !ok || key == "" {
				return officialJSONValue{}, mailbox.ErrInvalidRecord
			}
			if _, duplicate := object[key]; duplicate {
				return officialJSONValue{}, mailbox.ErrInvalidRecord
			}
			child, childErr := decodeOfficialJSONValue(decoder, depth+1)
			if childErr != nil {
				return officialJSONValue{}, childErr
			}
			object[key] = child
		}
		if closeToken, closeErr := decoder.Token(); closeErr != nil || closeToken != json.Delim('}') {
			return officialJSONValue{}, mailbox.ErrInvalidRecord
		}
		return officialJSONValue{object: object}, nil
	case '[':
		array := make([]officialJSONValue, 0)
		for decoder.More() {
			child, childErr := decodeOfficialJSONValue(decoder, depth+1)
			if childErr != nil {
				return officialJSONValue{}, childErr
			}
			array = append(array, child)
		}
		if closeToken, closeErr := decoder.Token(); closeErr != nil || closeToken != json.Delim(']') {
			return officialJSONValue{}, mailbox.ErrInvalidRecord
		}
		return officialJSONValue{array: array}, nil
	default:
		return officialJSONValue{}, mailbox.ErrInvalidRecord
	}
}

func validateOfficialJSONShape(collection string, fields officialFields) error {
	var allowed, required []string
	switch collection {
	case mailbox.MessageCollection:
		allowed = []string{
			"$type", "raw", "sha256", "size", "deliveryFingerprint", "logicalMessageId", "sourceKey",
			"initialMailbox", "deliveredAt", "sourceMessageId", "messageDate", "inReplyTo", "references",
		}
		required = []string{"$type", "raw", "sha256", "size", "deliveryFingerprint", "logicalMessageId", "initialMailbox"}
		if err := validateOfficialObject(fields["raw"], []string{"$type", "ref", "mimeType", "size"}, "$type", "ref", "mimeType", "size"); err != nil {
			return err
		}
		if err := validateOfficialObject(fields["raw"].object["ref"], []string{"$link"}, "$link"); err != nil {
			return err
		}
	case MessageStateRevisionCollection:
		allowed = []string{
			"$type", "logicalMessageId", "operationId", "parents", "revision", "version", "mailboxIds",
			"keywords", "deletePending", "tombstone", "merge", "createdAt",
		}
		required = []string{"$type", "logicalMessageId", "operationId", "parents", "revision", "createdAt"}
		if keywords, present := fields["keywords"]; present {
			if keywords.array == nil {
				return mailbox.ErrInvalidRecord
			}
			for _, assignment := range keywords.array {
				if err := validateOfficialObject(assignment, []string{"name", "present"}, "name", "present"); err != nil {
					return err
				}
			}
		}
	case MessageStateOperationCollection:
		allowed = []string{"$type", "logicalMessageId", "operationId", "requestDigest", "revisionRkey"}
		required = append([]string(nil), allowed...)
	case FolderRevisionCollection:
		allowed = []string{"$type", "folderId", "operationId", "parents", "revision", "name", "role", "tombstone", "merge", "createdAt"}
		required = []string{"$type", "folderId", "operationId", "parents", "revision", "createdAt"}
	case FolderOperationCollection:
		allowed = []string{"$type", "folderId", "operationId", "revisionRkey"}
		required = append([]string(nil), allowed...)
	case mailbox.SubmissionIntentCollection:
		allowed = []string{"$type", "operationId", "requestDigest", "logicalMessageId", "fingerprint", "sender", "recipients", "notBefore", "dsnNotify"}
		required = []string{"$type", "operationId", "requestDigest", "logicalMessageId", "fingerprint", "sender", "recipients"}
	case mailbox.SubmissionAttemptCollection:
		allowed = []string{"$type", "operationId", "requestDigest", "attempt", "decision", "claimTokenSha256", "recipients", "claimedAt"}
		required = []string{"$type", "operationId", "requestDigest", "attempt", "decision", "recipients"}
	case mailbox.IMAPIdentityCollection:
		allowed = []string{"$type", "sequence", "kind", "folderId", "uidValidity", "uid", "operationId", "logicalMessageId", "version", "membershipEpoch", "mailboxName", "clientOperationId"}
		required = []string{"$type", "sequence", "kind"}
	case mailbox.SubmissionResultCollection:
		allowed = []string{"$type", "operationId", "requestDigest", "attempt", "claimTokenSha256", "outcomes", "completedAt"}
		required = []string{"$type", "operationId", "requestDigest", "attempt", "claimTokenSha256", "outcomes", "completedAt"}
		if outcomes, present := fields["outcomes"]; present {
			if outcomes.array == nil {
				return mailbox.ErrInvalidRecord
			}
			for _, outcome := range outcomes.array {
				if err := validateOfficialObject(outcome, []string{"recipient", "status"}, "recipient", "status", "smtpCode", "receipt"); err != nil {
					return err
				}
			}
		}
	default:
		return mailbox.ErrInvalidRecord
	}
	return validateOfficialFields(fields, required, allowed...)
}

func validateOfficialObject(value officialJSONValue, required []string, allowed ...string) error {
	if value.object == nil {
		return mailbox.ErrInvalidRecord
	}
	return validateOfficialFields(value.object, required, allowed...)
}

func validateOfficialFields(fields officialFields, required []string, allowed ...string) error {
	exact := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		exact[name] = struct{}{}
	}
	for name := range fields {
		if _, ok := exact[name]; !ok {
			return mailbox.ErrInvalidRecord
		}
	}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return mailbox.ErrInvalidRecord
		}
	}
	return nil
}
