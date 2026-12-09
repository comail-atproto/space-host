// Package submissionstate validates immutable PDS records for outbound mail.
// Records refer to a message version already stored in the mailbox; they never
// contain RFC 5322 bytes or transport credentials.
package submissionstate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

const (
	IntentCollection    = "email.atmos.submissionIntent"
	AttemptCollection   = "email.atmos.submissionAttempt"
	ResultCollection    = "email.atmos.submissionResult"
	MaxOperationIDBytes = 128
	MaxRecipients       = 100
	MaxDSNNotify        = 3
	MaxAttempts         = 5
	MaxDelayedSend      = 30 * 24 * time.Hour
)

var ErrInvalidRecord = errors.New("submissionstate: invalid record")
var ErrDecisionConflict = errors.New("submissionstate: decision already exists")

type IntentInput struct {
	ActorDID         string
	OperationID      string
	LogicalMessageID string
	Fingerprint      string
	Sender           string
	Recipients       []string
	NotBefore        string
	DSNNotify        []string
}

type IntentRecord struct {
	Type             string   `json:"$type"`
	OperationID      string   `json:"operationId"`
	RequestDigest    string   `json:"requestDigest"`
	LogicalMessageID string   `json:"logicalMessageId"`
	Fingerprint      string   `json:"fingerprint"`
	Sender           string   `json:"sender"`
	Recipients       []string `json:"recipients"`
	NotBefore        string   `json:"notBefore,omitempty"`
	DSNNotify        []string `json:"dsnNotify,omitempty"`
}

type Intent struct {
	RKey   string
	Record IntentRecord
}

type Decision string

const (
	DecisionSend   Decision = "send"
	DecisionCancel Decision = "cancel"
)

type AttemptInput struct {
	Attempt       uint32
	RequestDigest string
	Decision      Decision
	ClaimToken    string
	Recipients    []string
	ClaimedAt     string
}

type AttemptRecord struct {
	Type             string   `json:"$type"`
	OperationID      string   `json:"operationId"`
	RequestDigest    string   `json:"requestDigest"`
	Attempt          uint32   `json:"attempt"`
	Decision         Decision `json:"decision"`
	ClaimTokenSHA256 string   `json:"claimTokenSha256,omitempty"`
	Recipients       []string `json:"recipients"`
	ClaimedAt        string   `json:"claimedAt,omitempty"`
}

type Attempt struct {
	RKey   string
	Record AttemptRecord
}

type Outcome string

const (
	OutcomeAccepted  Outcome = "accepted"
	OutcomeRejected  Outcome = "rejected"
	OutcomeRetry     Outcome = "retry"
	OutcomeAmbiguous Outcome = "ambiguous"
	OutcomeFailed    Outcome = "failed"
)

// RecipientOutcome is accepted on one proof: an SMTP 2xx code, or the digest
// of a verified receipt for a message written to a mailbox without SMTP.
type RecipientOutcome struct {
	Recipient string  `json:"recipient"`
	Status    Outcome `json:"status"`
	SMTPCode  int     `json:"smtpCode,omitempty"`
	Receipt   string  `json:"receipt,omitempty"`
}

type ResultInput struct {
	Attempt       uint32
	RequestDigest string
	ClaimToken    string
	Outcomes      []RecipientOutcome
	ClaimedAt     string
	CompletedAt   string
}

type ResultRecord struct {
	Type             string             `json:"$type"`
	OperationID      string             `json:"operationId"`
	RequestDigest    string             `json:"requestDigest"`
	Attempt          uint32             `json:"attempt"`
	ClaimTokenSHA256 string             `json:"claimTokenSha256"`
	Outcomes         []RecipientOutcome `json:"outcomes"`
	CompletedAt      string             `json:"completedAt"`
}

type Result struct {
	RKey   string
	Record ResultRecord
}

type SourceRecord struct {
	Collection string
	RKey       string
	Value      []byte
}

type Submission struct {
	SubmissionID      string
	OperationID       string
	RequestDigest     string
	Intent            IntentRecord
	Decisions         []AttemptRecord
	Results           []ResultRecord
	Status            string
	Attempt           uint32
	LastResult        *ResultRecord
	PendingRecipients []string
}

func NewIntent(input IntentInput) (Intent, error) {
	if !validDID(input.ActorDID) || !validOperationID(input.OperationID) ||
		!validIdentifier(input.LogicalMessageID) || !validIdentifier(input.Fingerprint) ||
		!validMailbox(input.Sender) || !validAddressList(input.Recipients, MaxRecipients) ||
		!validDSN(input.DSNNotify) || !validNotBefore(input.NotBefore) {
		return Intent{}, ErrInvalidRecord
	}
	digest := IntentDigest(input)
	key := operationRKey(input.ActorDID, input.OperationID)
	return Intent{RKey: key, Record: IntentRecord{
		Type: IntentCollection, OperationID: input.OperationID, RequestDigest: digest,
		LogicalMessageID: input.LogicalMessageID, Fingerprint: input.Fingerprint, Sender: input.Sender,
		Recipients: append([]string(nil), input.Recipients...), NotBefore: input.NotBefore,
		DSNNotify: append([]string(nil), input.DSNNotify...),
	}}, nil
}

func IntentDigest(input IntentInput) string {
	h := sha256.New()
	_, _ = h.Write([]byte("comail-pds-submission-request-v1\x00"))
	writeField(h, input.ActorDID)
	writeField(h, input.OperationID)
	writeField(h, input.LogicalMessageID)
	writeField(h, input.Fingerprint)
	writeField(h, input.Sender)
	writeList(h, input.Recipients)
	writeField(h, input.NotBefore)
	writeList(h, input.DSNNotify)
	return "sha256-" + hex.EncodeToString(h.Sum(nil))
}

func NewAttempt(actorDID, operationID string, input AttemptInput) (Attempt, error) {
	if !validDID(actorDID) || !validOperationID(operationID) || input.Attempt == 0 || input.Attempt > MaxAttempts ||
		!validSHA256(input.RequestDigest) {
		return Attempt{}, ErrInvalidRecord
	}
	if input.Decision == DecisionSend {
		if !validClaimToken(input.ClaimToken) || !validAddressList(input.Recipients, MaxRecipients) || !validTimestamp(input.ClaimedAt) {
			return Attempt{}, ErrInvalidRecord
		}
	} else if input.Decision == DecisionCancel {
		if input.ClaimToken != "" || len(input.Recipients) != 0 || input.ClaimedAt != "" {
			return Attempt{}, ErrInvalidRecord
		}
	} else {
		return Attempt{}, ErrInvalidRecord
	}
	claimTokenSHA256 := ""
	if input.Decision == DecisionSend {
		claimTokenSHA256 = tokenDigest(input.ClaimToken)
	}
	return Attempt{RKey: attemptRKey(actorDID, operationID, input.Attempt), Record: AttemptRecord{
		Type: AttemptCollection, OperationID: operationID, RequestDigest: input.RequestDigest,
		Attempt: input.Attempt, Decision: input.Decision, ClaimTokenSHA256: claimTokenSHA256,
		Recipients: append([]string{}, input.Recipients...), ClaimedAt: input.ClaimedAt,
	}}, nil
}

func VerifyAttemptRetry(expected, stored Attempt) error {
	if expected.RKey != stored.RKey || !reflect.DeepEqual(expected.Record, stored.Record) {
		return ErrDecisionConflict
	}
	return nil
}

func ValidateAttemptRecord(actorDID, rkey string, record AttemptRecord) error {
	if record.Type != AttemptCollection || !validDID(actorDID) || !validOperationID(record.OperationID) ||
		record.Attempt == 0 || record.Attempt > MaxAttempts || !validSHA256(record.RequestDigest) ||
		rkey != attemptRKey(actorDID, record.OperationID, record.Attempt) {
		return ErrInvalidRecord
	}
	switch record.Decision {
	case DecisionSend:
		if !validSHA256(record.ClaimTokenSHA256) || !validAddressList(record.Recipients, MaxRecipients) || !validTimestamp(record.ClaimedAt) {
			return ErrInvalidRecord
		}
	case DecisionCancel:
		if record.ClaimTokenSHA256 != "" || len(record.Recipients) != 0 || record.ClaimedAt != "" {
			return ErrInvalidRecord
		}
	default:
		return ErrInvalidRecord
	}
	return nil
}

func NewResult(actorDID, operationID string, input ResultInput) (Result, error) {
	if !validDID(actorDID) || !validOperationID(operationID) || input.Attempt == 0 || input.Attempt > MaxAttempts ||
		!validSHA256(input.RequestDigest) || !validClaimToken(input.ClaimToken) || !validTimestamp(input.ClaimedAt) || !validTimestamp(input.CompletedAt) || len(input.Outcomes) == 0 || len(input.Outcomes) > MaxRecipients {
		return Result{}, ErrInvalidRecord
	}
	claimedAt, _ := time.Parse(time.RFC3339, input.ClaimedAt)
	completedAt, _ := time.Parse(time.RFC3339, input.CompletedAt)
	if completedAt.Before(claimedAt) {
		return Result{}, ErrInvalidRecord
	}
	seen := make(map[string]struct{}, len(input.Outcomes))
	for _, outcome := range input.Outcomes {
		if !validMailbox(outcome.Recipient) || !validOutcome(outcome) {
			return Result{}, ErrInvalidRecord
		}
		key := strings.ToLower(outcome.Recipient)
		if _, exists := seen[key]; exists {
			return Result{}, ErrInvalidRecord
		}
		seen[key] = struct{}{}
	}
	copyOutcomes := append([]RecipientOutcome(nil), input.Outcomes...)
	result := ResultRecord{
		Type: ResultCollection, OperationID: operationID, RequestDigest: input.RequestDigest,
		Attempt: input.Attempt, ClaimTokenSHA256: tokenDigest(input.ClaimToken), Outcomes: copyOutcomes, CompletedAt: input.CompletedAt,
	}
	return Result{RKey: attemptRKey(actorDID, operationID, input.Attempt), Record: result}, nil
}

func ValidateResultForClaim(result Result, recipients []string) error {
	if result.Record.Type != ResultCollection || len(result.Record.Outcomes) != len(recipients) {
		return ErrInvalidRecord
	}
	for index, outcome := range result.Record.Outcomes {
		if outcome.Recipient != recipients[index] || !validOutcome(outcome) {
			return ErrInvalidRecord
		}
	}
	return nil
}

func ValidateResultRecord(actorDID, rkey string, record ResultRecord) error {
	if record.Type != ResultCollection || !validDID(actorDID) || !validOperationID(record.OperationID) || record.Attempt == 0 || record.Attempt > MaxAttempts ||
		!validSHA256(record.RequestDigest) || !validSHA256(record.ClaimTokenSHA256) ||
		!validTimestamp(record.CompletedAt) ||
		len(record.Outcomes) == 0 || len(record.Outcomes) > MaxRecipients ||
		rkey != attemptRKey(actorDID, record.OperationID, record.Attempt) {
		return ErrInvalidRecord
	}
	seen := make(map[string]struct{}, len(record.Outcomes))
	for _, outcome := range record.Outcomes {
		if !validMailbox(outcome.Recipient) || !validOutcome(outcome) {
			return ErrInvalidRecord
		}
		key := strings.ToLower(outcome.Recipient)
		if _, exists := seen[key]; exists {
			return ErrInvalidRecord
		}
		seen[key] = struct{}{}
	}
	return nil
}

// ReduceInventory validates and rebuilds all submission state from one full,
// actor-authenticated PDS record set. A send decision without a result is
// ambiguous; only recipients with a verified retry outcome can be attempted again.
func ReduceInventory(actorDID string, records []SourceRecord) ([]Submission, error) {
	if !validDID(actorDID) {
		return nil, ErrInvalidRecord
	}
	intents := make(map[string]Intent, len(records))
	attempts := make(map[string]map[uint32]Attempt, len(records))
	results := make(map[string]map[uint32]Result, len(records))
	for _, source := range records {
		switch source.Collection {
		case IntentCollection:
			var record IntentRecord
			if json.Unmarshal(source.Value, &record) != nil || ValidateIntentRecord(actorDID, source.RKey, record) != nil {
				return nil, ErrInvalidRecord
			}
			if _, duplicate := intents[record.OperationID]; duplicate {
				return nil, ErrInvalidRecord
			}
			intents[record.OperationID] = Intent{RKey: source.RKey, Record: record}
		case AttemptCollection:
			var record AttemptRecord
			if json.Unmarshal(source.Value, &record) != nil || ValidateAttemptRecord(actorDID, source.RKey, record) != nil {
				return nil, ErrInvalidRecord
			}
			if attempts[record.OperationID] == nil {
				attempts[record.OperationID] = make(map[uint32]Attempt)
			}
			if _, duplicate := attempts[record.OperationID][record.Attempt]; duplicate {
				return nil, ErrInvalidRecord
			}
			attempts[record.OperationID][record.Attempt] = Attempt{RKey: source.RKey, Record: record}
		case ResultCollection:
			var record ResultRecord
			if json.Unmarshal(source.Value, &record) != nil || ValidateResultRecord(actorDID, source.RKey, record) != nil {
				return nil, ErrInvalidRecord
			}
			if results[record.OperationID] == nil {
				results[record.OperationID] = make(map[uint32]Result)
			}
			if _, duplicate := results[record.OperationID][record.Attempt]; duplicate {
				return nil, ErrInvalidRecord
			}
			results[record.OperationID][record.Attempt] = Result{RKey: source.RKey, Record: record}
		default:
			return nil, ErrInvalidRecord
		}
	}
	for operationID := range attempts {
		if _, ok := intents[operationID]; !ok {
			return nil, ErrInvalidRecord
		}
	}
	for operationID := range results {
		if _, ok := intents[operationID]; !ok {
			return nil, ErrInvalidRecord
		}
	}

	out := make([]Submission, 0, len(intents))
	for operationID, intent := range intents {
		entry := Submission{SubmissionID: intent.RKey, OperationID: operationID, RequestDigest: intent.Record.RequestDigest, Intent: intent.Record, Status: "queued"}
		byAttempt, byResult := attempts[operationID], results[operationID]
		maxAttempt := uint32(0)
		for number := range byAttempt {
			if number > maxAttempt {
				maxAttempt = number
			}
		}
		for number := uint32(1); number <= maxAttempt; number++ {
			if _, exists := byAttempt[number]; !exists {
				return nil, ErrInvalidRecord
			}
		}
		for number := range byResult {
			if number > maxAttempt {
				return nil, ErrInvalidRecord
			}
		}
		states := make(map[string]Outcome, len(intent.Record.Recipients))
		for _, recipient := range intent.Record.Recipients {
			states[recipient] = ""
		}
		for number := uint32(1); ; number++ {
			decision, exists := byAttempt[number]
			if !exists {
				break
			}
			if number > MaxAttempts || decision.Record.RequestDigest != intent.Record.RequestDigest {
				return nil, ErrInvalidRecord
			}
			entry.Attempt = number
			entry.Decisions = append(entry.Decisions, decision.Record)
			if decision.Record.Decision == DecisionCancel {
				if _, hasResult := byResult[number]; hasResult || len(byAttempt) != int(number) {
					return nil, ErrInvalidRecord
				}
				entry.Status = "cancelled"
				entry.PendingRecipients = nil
				break
			}
			permitted := intent.Record.Recipients
			if number > 1 {
				permitted = pendingRecipients(states, intent.Record.Recipients)
			}
			if !sameRecipients(decision.Record.Recipients, permitted) {
				return nil, ErrInvalidRecord
			}
			result, hasResult := byResult[number]
			if !hasResult {
				if len(byAttempt) != int(number) || len(byResult) != int(number-1) {
					return nil, ErrInvalidRecord
				}
				entry.Status = "ambiguous"
				entry.PendingRecipients = nil
				break
			}
			if result.Record.RequestDigest != intent.Record.RequestDigest || result.Record.ClaimTokenSHA256 != decision.Record.ClaimTokenSHA256 || ValidateResultForClaim(result, decision.Record.Recipients) != nil {
				return nil, ErrInvalidRecord
			}
			claimedAt, _ := time.Parse(time.RFC3339, decision.Record.ClaimedAt)
			completedAt, _ := time.Parse(time.RFC3339, result.Record.CompletedAt)
			if completedAt.Before(claimedAt) {
				return nil, ErrInvalidRecord
			}
			for _, outcome := range result.Record.Outcomes {
				states[outcome.Recipient] = outcome.Status
			}
			entry.Results = append(entry.Results, result.Record)
			resultCopy := result.Record
			entry.LastResult = &resultCopy
			entry.PendingRecipients = pendingRecipients(states, intent.Record.Recipients)
			if number == uint32(len(byAttempt)) {
				if len(entry.PendingRecipients) > 0 {
					if number == MaxAttempts {
						for _, recipient := range entry.PendingRecipients {
							states[recipient] = OutcomeFailed
						}
						entry.Status = aggregateStatus(states, intent.Record.Recipients)
						entry.PendingRecipients = nil
					} else {
						entry.Status = "retry"
					}
				} else {
					entry.Status = aggregateStatus(states, intent.Record.Recipients)
				}
				break
			}
			next := byAttempt[number+1].Record
			if next.Decision == DecisionSend {
				nextClaimedAt, _ := time.Parse(time.RFC3339, next.ClaimedAt)
				if !RetryDue(nextClaimedAt, result.Record.CompletedAt, number+1) {
					return nil, ErrInvalidRecord
				}
			}
			if len(entry.PendingRecipients) == 0 || next.Decision == DecisionSend && !sameRecipients(next.Recipients, entry.PendingRecipients) {
				return nil, ErrInvalidRecord
			}
		}
		if entry.Attempt == 0 && (len(byResult) != 0 || len(byAttempt) != 0) {
			return nil, ErrInvalidRecord
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OperationID < out[j].OperationID })
	return out, nil
}

func sameRecipients(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func pendingRecipients(states map[string]Outcome, order []string) []string {
	result := make([]string, 0)
	for _, recipient := range order {
		if states[recipient] == OutcomeRetry {
			result = append(result, recipient)
		}
	}
	return result
}

func aggregateStatus(states map[string]Outcome, order []string) string {
	failed, ambiguous, retry, queued, accepted := false, false, false, false, 0
	for _, recipient := range order {
		switch states[recipient] {
		case OutcomeAccepted:
			accepted++
		case OutcomeRejected, OutcomeFailed:
			failed = true
		case OutcomeAmbiguous:
			ambiguous = true
		case OutcomeRetry:
			retry = true
		default:
			queued = true
		}
	}
	if ambiguous {
		return "ambiguous"
	}
	if queued {
		return "queued"
	}
	if retry {
		return "retry"
	}
	if failed {
		return "failed"
	}
	if accepted == len(order) {
		return "complete"
	}
	return "retry"
}

func operationRKey(actorDID, operationID string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("comail-pds-submission-intent-v1\x00"))
	writeField(h, actorDID)
	writeField(h, operationID)
	return "submission-" + hex.EncodeToString(h.Sum(nil))
}

func attemptRKey(actorDID, operationID string, attempt uint32) string {
	h := sha256.New()
	_, _ = h.Write([]byte("comail-pds-submission-decision-v1\x00"))
	writeField(h, actorDID)
	writeField(h, operationID)
	var number [4]byte
	binary.BigEndian.PutUint32(number[:], attempt)
	_, _ = h.Write(number[:])
	return "decision-" + hex.EncodeToString(h.Sum(nil))
}

type byteWriter interface{ Write([]byte) (int, error) }

func writeField(writer byteWriter, value string) {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(value)))
	_, _ = writer.Write(size[:])
	_, _ = writer.Write([]byte(value))
}

func writeList(writer byteWriter, values []string) {
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(values)))
	_, _ = writer.Write(count[:])
	for _, value := range values {
		writeField(writer, value)
	}
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256-" + hex.EncodeToString(sum[:])
}

func ClaimTokenSHA256(token string) string { return tokenDigest(token) }

func validDID(value string) bool {
	if !utf8.ValidString(value) || len(value) > 2048 || strings.ContainsAny(value, "\x00\r\n \t") {
		return false
	}
	_, err := syntax.ParseDID(value)
	return err == nil
}

func validOperationID(value string) bool {
	return value != "" && len(value) <= MaxOperationIDBytes && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n")
}

func validIdentifier(value string) bool {
	return len(value) == 71 && strings.HasPrefix(value, "sha256-") && isLowerHex(value[7:])
}
func validSHA256(value string) bool { return validIdentifier(value) }
func isLowerHex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, ch := range value {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func validMailbox(value string) bool {
	if len(value) < 3 || len(value) > 254 || strings.ContainsAny(value, "\x00\r\n \t") {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value && strings.Count(value, "@") == 1
}

func validAddressList(values []string, maximum int) bool {
	if len(values) == 0 || len(values) > maximum {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !validMailbox(value) {
			return false
		}
		key := strings.ToLower(value)
		if _, exists := seen[key]; exists {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

func validDSN(values []string) bool {
	if len(values) > MaxDSNNotify {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	never := false
	for _, value := range values {
		if value != "success" && value != "failure" && value != "delay" && value != "never" {
			return false
		}
		never = never || value == "never"
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
	}
	return !never || len(values) == 1
}

func validNotBefore(value string) bool {
	if value == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, value)
	return err == nil && t.UTC().Format(time.RFC3339) == value
}

func validTimestamp(value string) bool {
	if value == "" {
		return false
	}
	parsed, err := time.Parse(time.RFC3339, value)
	return err == nil && parsed.UTC().Format(time.RFC3339) == value
}

func ValidateNotBeforeWindow(now time.Time, value string) error {
	if !validNotBefore(value) {
		return ErrInvalidRecord
	}
	if value == "" {
		return nil
	}
	notBefore, _ := time.Parse(time.RFC3339, value)
	if notBefore.After(now.UTC().Add(MaxDelayedSend)) {
		return ErrInvalidRecord
	}
	return nil
}

func IsDue(now time.Time, value string) bool {
	if !validNotBefore(value) {
		return false
	}
	if value == "" {
		return true
	}
	notBefore, _ := time.Parse(time.RFC3339, value)
	return !now.UTC().Before(notBefore)
}

func RetryDue(now time.Time, completedAt string, nextAttempt uint32) bool {
	if !validTimestamp(completedAt) || nextAttempt < 2 || nextAttempt > MaxAttempts {
		return false
	}
	completed, _ := time.Parse(time.RFC3339, completedAt)
	delays := [...]time.Duration{0, time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	delay := delays[nextAttempt-1]
	return !now.UTC().Before(completed.Add(delay))
}

func validClaimToken(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validOutcome(outcome RecipientOutcome) bool {
	if outcome.Receipt != "" {
		return outcome.Status == OutcomeAccepted && outcome.SMTPCode == 0 && validSHA256(outcome.Receipt)
	}
	switch outcome.Status {
	case OutcomeAccepted:
		return outcome.SMTPCode >= 200 && outcome.SMTPCode <= 299
	case OutcomeRejected:
		return outcome.SMTPCode >= 500 && outcome.SMTPCode <= 599
	case OutcomeRetry:
		return outcome.SMTPCode == 0 || outcome.SMTPCode >= 400 && outcome.SMTPCode <= 499
	case OutcomeAmbiguous:
		return outcome.SMTPCode == 0
	case OutcomeFailed:
		return outcome.SMTPCode == 0
	default:
		return false
	}
}

func SortedOutcomes(values []RecipientOutcome) []RecipientOutcome {
	result := append([]RecipientOutcome(nil), values...)
	sort.Slice(result, func(i, j int) bool { return result[i].Recipient < result[j].Recipient })
	return result
}

func ValidateIntentRecord(actorDID, rkey string, record IntentRecord) error {
	input := IntentInput{ActorDID: actorDID, OperationID: record.OperationID,
		LogicalMessageID: record.LogicalMessageID, Fingerprint: record.Fingerprint,
		Sender: record.Sender, Recipients: record.Recipients, NotBefore: record.NotBefore, DSNNotify: record.DSNNotify}
	want, err := NewIntent(input)
	if err != nil || want.RKey != rkey || !reflect.DeepEqual(want.Record, record) {
		return fmt.Errorf("%w: invalid intent identity or payload", ErrInvalidRecord)
	}
	if record.RequestDigest != want.Record.RequestDigest {
		return ErrInvalidRecord
	}
	return nil
}
