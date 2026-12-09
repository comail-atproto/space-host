package submissionstate

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	testDID         = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	testOperationID = "webmail-send-01H00000000000000000000000"
	testLogicalID   = "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testFingerprint = "sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testClaimedAt   = "2026-11-10T12:00:00Z"
	testCompletedAt = "2026-11-10T12:00:30Z"
)

func TestIntentDigestAndRKeyBindActorAndExactRequest(t *testing.T) {
	input := IntentInput{
		ActorDID: testDID, OperationID: testOperationID, LogicalMessageID: testLogicalID,
		Fingerprint: testFingerprint, Sender: "alice@example.test",
		Recipients: []string{"bob@example.test", "carol@example.test"},
		NotBefore:  "2026-11-10T12:00:00Z", DSNNotify: []string{"failure", "delay"},
	}
	first, err := NewIntent(input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewIntent(input)
	if err != nil {
		t.Fatal(err)
	}
	if first.RKey != second.RKey || first.Record.RequestDigest != second.Record.RequestDigest {
		t.Fatal("identical intent did not produce stable identity and digest")
	}
	if first.RKey != "submission-4e79cbf5c17a0757d5c600971d13b5d8a4baccc900bf09d361a0cd6adc1dc61e" || first.Record.RequestDigest != "sha256-dd1d7e9e483a086a6dc5e743e7ac43d9bac182fc60b42407367a8a0b969b7a32" {
		t.Fatalf("request digest vector changed: id=%s digest=%s", first.RKey, first.Record.RequestDigest)
	}
	changed := input
	changed.ActorDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	otherActor, err := NewIntent(changed)
	if err != nil {
		t.Fatal(err)
	}
	if first.RKey == otherActor.RKey || first.Record.RequestDigest == otherActor.Record.RequestDigest {
		t.Fatal("intent identity or digest did not bind actor DID")
	}
	changed = input
	changed.Recipients = []string{"carol@example.test", "bob@example.test"}
	reordered, err := NewIntent(changed)
	if err != nil {
		t.Fatal(err)
	}
	if first.Record.RequestDigest == reordered.Record.RequestDigest {
		t.Fatal("request digest did not preserve recipient order")
	}
}

func TestAttemptDecisionKeyMakesCancelAndSendCompete(t *testing.T) {
	claim, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: validDigest('c'), Decision: DecisionSend,
		ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: validDigest('c'), Decision: DecisionCancel,
	})
	if err != nil {
		t.Fatal(err)
	}
	if claim.RKey != cancel.RKey {
		t.Fatalf("send and cancel must share an exclusive decision key: %q != %q", claim.RKey, cancel.RKey)
	}
	if err := VerifyAttemptRetry(claim, cancel); !errors.Is(err, ErrDecisionConflict) {
		t.Fatalf("changed decision retry error = %v, want conflict", err)
	}
}

func TestSubmissionTimestampsAreCanonicalAndBoundedByDecision(t *testing.T) {
	claimedAt := "2026-11-10T12:00:00Z"
	_, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: validDigest('c'), Decision: DecisionSend,
		ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: claimedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: validDigest('c'), Decision: DecisionSend,
		ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: "2026-11-10T07:00:00-05:00",
	}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("noncanonical claim time error = %v, want invalid record", err)
	}
	result, err := NewResult(testDID, testOperationID, ResultInput{
		Attempt: 1, RequestDigest: validDigest('c'), ClaimToken: validToken(), ClaimedAt: claimedAt,
		CompletedAt: "2026-11-10T12:00:30Z", Outcomes: []RecipientOutcome{{Recipient: "bob@example.test", Status: OutcomeRetry}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Record.CompletedAt != "2026-11-10T12:00:30Z" {
		t.Fatalf("result completion timestamp = %q", result.Record.CompletedAt)
	}
	if _, err := NewResult(testDID, testOperationID, ResultInput{
		Attempt: 1, RequestDigest: validDigest('c'), ClaimToken: validToken(), ClaimedAt: claimedAt,
		CompletedAt: "2026-11-10T11:59:59Z", Outcomes: []RecipientOutcome{{Recipient: "bob@example.test", Status: OutcomeRetry}},
	}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("completion before claim error = %v, want invalid record", err)
	}
}

func TestAttemptRetryRequiresSameCallerToken(t *testing.T) {
	want, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: validDigest('c'), Decision: DecisionSend,
		ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: validDigest('c'), Decision: DecisionSend,
		ClaimToken: base64.RawURLEncoding.EncodeToString(repeatedBytes(1, 32)), Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttemptRetry(want, other); !errors.Is(err, ErrDecisionConflict) {
		t.Fatalf("different process token error = %v, want conflict", err)
	}
	if err := VerifyAttemptRetry(want, want); err != nil {
		t.Fatalf("same caller token replay failed: %v", err)
	}
}

func TestAttemptRecordStoresOnlyTheClaimTokenHash(t *testing.T) {
	token := validToken()
	attempt, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: validDigest('c'), Decision: DecisionSend,
		ClaimToken: token, Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if attempt.Record.ClaimTokenSHA256 != ClaimTokenSHA256(token) {
		t.Fatalf("stored claim hash=%q, want the request token hash", attempt.Record.ClaimTokenSHA256)
	}
	encoded, err := json.Marshal(attempt.Record)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), token) || strings.Contains(string(encoded), `"claimToken"`) {
		t.Fatalf("attempt record persisted the raw claim token: %s", encoded)
	}
	var decoded AttemptRecord
	if err := json.Unmarshal(encoded, &decoded); err != nil || ValidateAttemptRecord(testDID, attempt.RKey, decoded) != nil {
		t.Fatalf("hashed attempt record did not validate after decoding: %v", err)
	}
}

func TestNewIntentRejectsDuplicateRecipientsAndOversizedEnvelope(t *testing.T) {
	base := IntentInput{
		ActorDID: testDID, OperationID: testOperationID, LogicalMessageID: testLogicalID,
		Fingerprint: testFingerprint, Sender: "alice@example.test", Recipients: []string{"bob@example.test"},
	}
	duplicate := base
	duplicate.Recipients = []string{"bob@example.test", "bob@example.test"}
	if _, err := NewIntent(duplicate); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("duplicate recipient error = %v, want invalid record", err)
	}
	tooMany := base
	tooMany.Recipients = make([]string, MaxRecipients+1)
	for i := range tooMany.Recipients {
		tooMany.Recipients[i] = "recipient@example.test"
	}
	if _, err := NewIntent(tooMany); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("oversized recipient list error = %v, want invalid record", err)
	}
}

func TestIntentDSNNeverIsExclusive(t *testing.T) {
	input := IntentInput{
		ActorDID: testDID, OperationID: testOperationID, LogicalMessageID: testLogicalID,
		Fingerprint: testFingerprint, Sender: "alice@example.test", Recipients: []string{"bob@example.test"},
		DSNNotify: []string{"never"},
	}
	if _, err := NewIntent(input); err != nil {
		t.Fatalf("exclusive NEVER request rejected: %v", err)
	}
	input.DSNNotify = []string{"never", "failure"}
	if _, err := NewIntent(input); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("mixed NEVER request error=%v, want invalid record", err)
	}
}

func TestScheduledIntentHonorsDueTimeAndThirtyDayLimit(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	before := now.Add(time.Second).Format(time.RFC3339)
	if IsDue(now, before) {
		t.Fatal("scheduled send became claimable before notBefore")
	}
	if err := ValidateNotBeforeWindow(now, before); err != nil {
		t.Fatalf("valid near-future schedule rejected: %v", err)
	}
	atDeadline := now.Add(time.Hour).Format(time.RFC3339)
	if !IsDue(now.Add(time.Hour), atDeadline) {
		t.Fatal("scheduled send was not claimable at notBefore")
	}
	maximum := now.Add(MaxDelayedSend).Format(time.RFC3339)
	if err := ValidateNotBeforeWindow(now, maximum); err != nil {
		t.Fatalf("30-day schedule rejected: %v", err)
	}
	tooFar := now.Add(MaxDelayedSend + time.Second).Format(time.RFC3339)
	if err := ValidateNotBeforeWindow(now, tooFar); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("schedule beyond 30 days error=%v", err)
	}
	if !IsDue(now, "") {
		t.Fatal("immediate intent was not due")
	}
	past := now.Add(-24 * time.Hour).Format(time.RFC3339)
	if err := ValidateNotBeforeWindow(now, past); err != nil {
		t.Fatalf("past schedule rejected during an idempotent intent replay: %v", err)
	}
}

func TestRetryBackoffUsesPersistedCompletionTime(t *testing.T) {
	completedAt := "2026-11-10T12:00:30Z"
	for _, test := range []struct {
		attempt uint32
		seconds time.Duration
	}{
		{attempt: 2, seconds: 60},
		{attempt: 3, seconds: 300},
		{attempt: 4, seconds: 900},
		{attempt: 5, seconds: 1800},
	} {
		dueAt, _ := time.Parse(time.RFC3339, completedAt)
		dueAt = dueAt.Add(test.seconds * time.Second)
		if RetryDue(dueAt.Add(-time.Second), completedAt, test.attempt) {
			t.Errorf("attempt %d became due before persisted delay", test.attempt)
		}
		if !RetryDue(dueAt, completedAt, test.attempt) {
			t.Errorf("attempt %d was not due at its persisted deadline", test.attempt)
		}
	}
}

func TestResultRequiresOneValidOutcomePerClaimRecipient(t *testing.T) {
	input := ResultInput{
		Attempt: 1, RequestDigest: validDigest('c'), ClaimToken: validToken(), ClaimedAt: testClaimedAt, CompletedAt: testCompletedAt,
		Outcomes: []RecipientOutcome{{Recipient: "bob@example.test", Status: OutcomeAccepted, SMTPCode: 250}},
	}
	result, err := NewResult(testDID, testOperationID, input)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateResultForClaim(result, []string{"bob@example.test"}); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	if err := ValidateResultForClaim(result, []string{"carol@example.test"}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("result for wrong recipient error = %v, want invalid record", err)
	}
}

func TestAcceptedOutcomeNeedsAnSMTPCodeOrAReceiptButNotBoth(t *testing.T) {
	receipt := validDigest('d')
	for name, test := range map[string]struct {
		outcome RecipientOutcome
		valid   bool
	}{
		"SMTP acceptance":         {RecipientOutcome{Status: OutcomeAccepted, SMTPCode: 250}, true},
		"verified local receipt":  {RecipientOutcome{Status: OutcomeAccepted, Receipt: receipt}, true},
		"no proof of acceptance":  {RecipientOutcome{Status: OutcomeAccepted}, false},
		"SMTP code and receipt":   {RecipientOutcome{Status: OutcomeAccepted, SMTPCode: 250, Receipt: receipt}, false},
		"malformed receipt":       {RecipientOutcome{Status: OutcomeAccepted, Receipt: "sha256-short"}, false},
		"receipt on a retry":      {RecipientOutcome{Status: OutcomeRetry, Receipt: receipt}, false},
		"receipt on a rejection":  {RecipientOutcome{Status: OutcomeRejected, SMTPCode: 550, Receipt: receipt}, false},
		"receipt on a failure":    {RecipientOutcome{Status: OutcomeFailed, Receipt: receipt}, false},
		"receipt on an ambiguous": {RecipientOutcome{Status: OutcomeAmbiguous, Receipt: receipt}, false},
	} {
		test.outcome.Recipient = "bob@example.test"
		_, err := NewResult(testDID, testOperationID, ResultInput{
			Attempt: 1, RequestDigest: validDigest('c'), ClaimToken: validToken(), ClaimedAt: testClaimedAt, CompletedAt: testCompletedAt,
			Outcomes: []RecipientOutcome{test.outcome},
		})
		if (err == nil) != test.valid {
			t.Errorf("%s: error = %v, want valid = %v", name, err, test.valid)
		}
	}
}

func TestReduceInventoryMakesMissingResultAmbiguousAfterRestart(t *testing.T) {
	intent, attempt := testIntentAndAttempt(t)
	records := []SourceRecord{encodeSource(t, IntentCollection, intent.RKey, intent.Record), encodeSource(t, AttemptCollection, attempt.RKey, attempt.Record)}
	rebuilt, err := ReduceInventory(testDID, records)
	if err != nil {
		t.Fatal(err)
	}
	if len(rebuilt) != 1 || rebuilt[0].SubmissionID != intent.RKey || rebuilt[0].Status != "ambiguous" || len(rebuilt[0].PendingRecipients) != 0 {
		t.Fatalf("recovered submission = %+v, want ambiguous with no resend recipients", rebuilt)
	}
}

func TestReduceInventoryClearsRetryRecipientsAfterClaimWithoutResult(t *testing.T) {
	intent, first, result := buildAttemptResult(t, 1, []string{"bob@example.test", "carol@example.test"}, []RecipientOutcome{
		{Recipient: "bob@example.test", Status: OutcomeAccepted, SMTPCode: 250},
		{Recipient: "carol@example.test", Status: OutcomeRetry, SMTPCode: 451},
	})
	second, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 2, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend,
		ClaimToken: validToken(), Recipients: []string{"carol@example.test"}, ClaimedAt: "2026-11-10T12:02:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	records := []SourceRecord{
		encodeSource(t, IntentCollection, intent.RKey, intent.Record),
		encodeSource(t, AttemptCollection, first.RKey, first.Record),
		encodeSource(t, ResultCollection, result.RKey, result.Record),
		encodeSource(t, AttemptCollection, second.RKey, second.Record),
	}
	rebuilt, err := ReduceInventory(testDID, records)
	if err != nil {
		t.Fatal(err)
	}
	if len(rebuilt) != 1 || rebuilt[0].Status != "ambiguous" || len(rebuilt[0].PendingRecipients) != 0 {
		t.Fatalf("recovered state=%+v, want ambiguous with no retry recipients", rebuilt)
	}
}

func TestReduceInventoryHasNoSmallerJournalLimitThanThePDSRepository(t *testing.T) {
	const count = 20_001
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	logicalID := "sha256-" + strings.Repeat("a", 64)
	fingerprint := "sha256-" + strings.Repeat("b", 64)
	records := make([]SourceRecord, 0, count)
	for index := 0; index < count; index++ {
		operationID := fmt.Sprintf("submission-%05d", index)
		intent, err := NewIntent(IntentInput{
			ActorDID: actor, OperationID: operationID, LogicalMessageID: logicalID,
			Fingerprint: fingerprint, Sender: "alice@example.test", Recipients: []string{"bob@example.test"},
		})
		if err != nil {
			t.Fatal(err)
		}
		value, err := json.Marshal(intent.Record)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, SourceRecord{Collection: IntentCollection, RKey: intent.RKey, Value: value})
	}
	state, err := ReduceInventory(actor, records)
	if err != nil {
		t.Fatalf("valid journal larger than the former 20,000-record cap failed recovery: %v", err)
	}
	if len(state) != count {
		t.Fatalf("recovered %d submissions, want %d", len(state), count)
	}
}

func TestReduceInventoryRetriesOnlyVerifiedRetryRecipients(t *testing.T) {
	intent, attempt := testIntentAndAttempt(t)
	result, err := NewResult(testDID, testOperationID, ResultInput{
		Attempt: 1, RequestDigest: intent.Record.RequestDigest, ClaimToken: validToken(), ClaimedAt: attempt.Record.ClaimedAt, CompletedAt: testCompletedAt,
		Outcomes: []RecipientOutcome{
			{Recipient: "bob@example.test", Status: OutcomeAccepted, SMTPCode: 250},
			{Recipient: "carol@example.test", Status: OutcomeRetry, SMTPCode: 451},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	records := []SourceRecord{
		encodeSource(t, IntentCollection, intent.RKey, intent.Record),
		encodeSource(t, AttemptCollection, attempt.RKey, attempt.Record),
		encodeSource(t, ResultCollection, result.RKey, result.Record),
	}
	rebuilt, err := ReduceInventory(testDID, records)
	if err != nil {
		t.Fatal(err)
	}
	if len(rebuilt) != 1 || rebuilt[0].Status != "retry" || len(rebuilt[0].PendingRecipients) != 1 || rebuilt[0].PendingRecipients[0] != "carol@example.test" {
		t.Fatalf("recovered submission = %+v, want only Carol pending", rebuilt)
	}

	changedAttempt, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 2, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend,
		ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, encodeSource(t, AttemptCollection, changedAttempt.RKey, changedAttempt.Record))
	if _, err := ReduceInventory(testDID, records); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("attempt to resend accepted recipient error = %v, want invalid record", err)
	}
}

func TestReduceInventoryMakesDurableCancelTerminal(t *testing.T) {
	intent, _ := testIntentAndAttempt(t)
	cancel, err := NewAttempt(testDID, testOperationID, AttemptInput{Attempt: 1, RequestDigest: intent.Record.RequestDigest, Decision: DecisionCancel})
	if err != nil {
		t.Fatal(err)
	}
	records := []SourceRecord{encodeSource(t, IntentCollection, intent.RKey, intent.Record), encodeSource(t, AttemptCollection, cancel.RKey, cancel.Record)}
	rebuilt, err := ReduceInventory(testDID, records)
	if err != nil {
		t.Fatal(err)
	}
	if len(rebuilt) != 1 || rebuilt[0].Status != "cancelled" {
		t.Fatalf("recovered cancel = %+v", rebuilt)
	}

	claim, err := NewAttempt(testDID, testOperationID, AttemptInput{Attempt: 2, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend, ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt})
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, encodeSource(t, AttemptCollection, claim.RKey, claim.Record))
	if _, err := ReduceInventory(testDID, records); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("send after cancel error = %v, want invalid record", err)
	}
}

func TestReduceInventoryKeepsRetryHistoryAndFinalStatus(t *testing.T) {
	for _, test := range []struct {
		name       string
		first      []RecipientOutcome
		second     RecipientOutcome
		wantStatus string
	}{
		{
			name: "partial rejection followed by acceptance",
			first: []RecipientOutcome{
				{Recipient: "bob@example.test", Status: OutcomeRejected, SMTPCode: 550},
				{Recipient: "carol@example.test", Status: OutcomeRetry, SMTPCode: 451},
			},
			second:     RecipientOutcome{Recipient: "carol@example.test", Status: OutcomeAccepted, SMTPCode: 250},
			wantStatus: "failed",
		},
		{
			name: "ambiguous recipient and a separate retry",
			first: []RecipientOutcome{
				{Recipient: "bob@example.test", Status: OutcomeAmbiguous},
				{Recipient: "carol@example.test", Status: OutcomeRetry},
			},
			second:     RecipientOutcome{Recipient: "carol@example.test", Status: OutcomeAccepted, SMTPCode: 250},
			wantStatus: "ambiguous",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			intent, first, firstResult := buildAttemptResult(t, 1, []string{"bob@example.test", "carol@example.test"}, test.first)
			second, secondResult := buildAttemptResultForIntent(t, intent, 2, []string{"carol@example.test"}, []RecipientOutcome{test.second})
			records := []SourceRecord{
				encodeSource(t, IntentCollection, intent.RKey, intent.Record),
				encodeSource(t, AttemptCollection, first.RKey, first.Record),
				encodeSource(t, ResultCollection, firstResult.RKey, firstResult.Record),
				encodeSource(t, AttemptCollection, second.RKey, second.Record),
				encodeSource(t, ResultCollection, secondResult.RKey, secondResult.Record),
			}
			rebuilt, err := ReduceInventory(testDID, records)
			if err != nil {
				t.Fatal(err)
			}
			if len(rebuilt) != 1 || rebuilt[0].Status != test.wantStatus || len(rebuilt[0].Results) != 2 {
				t.Fatalf("recovered submission=%+v, want status=%s and two results", rebuilt, test.wantStatus)
			}
		})
	}
}

func TestReduceInventoryRejectsAttemptGapsAndDroppedRecipients(t *testing.T) {
	intent, first, firstResult := buildAttemptResult(t, 1, []string{"bob@example.test", "carol@example.test"}, []RecipientOutcome{
		{Recipient: "bob@example.test", Status: OutcomeRetry},
		{Recipient: "carol@example.test", Status: OutcomeRetry},
	})
	gap, err := NewAttempt(testDID, testOperationID, AttemptInput{Attempt: 3, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend, ClaimToken: validToken(), Recipients: []string{"bob@example.test", "carol@example.test"}, ClaimedAt: testClaimedAt})
	if err != nil {
		t.Fatal(err)
	}
	base := []SourceRecord{
		encodeSource(t, IntentCollection, intent.RKey, intent.Record),
		encodeSource(t, AttemptCollection, first.RKey, first.Record),
		encodeSource(t, ResultCollection, firstResult.RKey, firstResult.Record),
	}
	if _, err := ReduceInventory(testDID, append(base, encodeSource(t, AttemptCollection, gap.RKey, gap.Record))); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("gapped history error=%v", err)
	}
	dropped, err := NewAttempt(testDID, testOperationID, AttemptInput{Attempt: 2, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend, ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReduceInventory(testDID, append(base, encodeSource(t, AttemptCollection, dropped.RKey, dropped.Record))); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("dropped pending recipient error=%v", err)
	}
}

func TestReduceInventoryAllowsCancelAfterRetryOnly(t *testing.T) {
	intent, first, firstResult := buildAttemptResult(t, 1, []string{"bob@example.test", "carol@example.test"}, []RecipientOutcome{
		{Recipient: "bob@example.test", Status: OutcomeAccepted, SMTPCode: 250},
		{Recipient: "carol@example.test", Status: OutcomeRetry, SMTPCode: 451},
	})
	cancel, err := NewAttempt(testDID, testOperationID, AttemptInput{Attempt: 2, RequestDigest: intent.Record.RequestDigest, Decision: DecisionCancel})
	if err != nil {
		t.Fatal(err)
	}
	records := []SourceRecord{
		encodeSource(t, IntentCollection, intent.RKey, intent.Record),
		encodeSource(t, AttemptCollection, first.RKey, first.Record),
		encodeSource(t, ResultCollection, firstResult.RKey, firstResult.Record),
		encodeSource(t, AttemptCollection, cancel.RKey, cancel.Record),
	}
	rebuilt, err := ReduceInventory(testDID, records)
	if err != nil || len(rebuilt) != 1 || rebuilt[0].Status != "cancelled" || len(rebuilt[0].PendingRecipients) != 0 {
		t.Fatalf("cancel after retry status=%v error=%v", rebuilt, err)
	}
}

func TestReduceInventoryStopsAfterFiveRetryableAttempts(t *testing.T) {
	intent, err := NewIntent(IntentInput{ActorDID: testDID, OperationID: testOperationID,
		LogicalMessageID: testLogicalID, Fingerprint: testFingerprint, Sender: "alice@example.test",
		Recipients: []string{"bob@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	records := []SourceRecord{encodeSource(t, IntentCollection, intent.RKey, intent.Record)}
	for number := uint32(1); number <= MaxAttempts; number++ {
		attempt, result := buildAttemptResultForIntent(t, intent, number, []string{"bob@example.test"}, []RecipientOutcome{{Recipient: "bob@example.test", Status: OutcomeRetry, SMTPCode: 451}})
		records = append(records, encodeSource(t, AttemptCollection, attempt.RKey, attempt.Record), encodeSource(t, ResultCollection, result.RKey, result.Record))
	}
	rebuilt, err := ReduceInventory(testDID, records)
	if err != nil {
		t.Fatal(err)
	}
	if len(rebuilt) != 1 || rebuilt[0].Status != "failed" || len(rebuilt[0].PendingRecipients) != 0 {
		t.Fatalf("fifth retry recovery = %+v, want terminal failed with no pending recipients", rebuilt)
	}
	if _, err := NewAttempt(testDID, testOperationID, AttemptInput{Attempt: MaxAttempts + 1, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend, ClaimToken: validToken(), Recipients: []string{"bob@example.test"}, ClaimedAt: testClaimedAt}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("sixth attempt error=%v", err)
	}
}

func TestReduceInventoryKeepsFifthAttemptUncertaintyAcrossRecipientOrders(t *testing.T) {
	for _, test := range []struct {
		name       string
		recipients []string
		states     map[string]Outcome
		wantStatus string
	}{
		{
			name:       "ambiguous before retry",
			recipients: []string{"bob@example.test", "carol@example.test"},
			states:     map[string]Outcome{"bob@example.test": OutcomeAmbiguous, "carol@example.test": OutcomeRetry},
			wantStatus: "ambiguous",
		},
		{
			name:       "retry before ambiguous",
			recipients: []string{"carol@example.test", "bob@example.test"},
			states:     map[string]Outcome{"bob@example.test": OutcomeAmbiguous, "carol@example.test": OutcomeRetry},
			wantStatus: "ambiguous",
		},
		{
			name:       "accepted and rejected with exhausted retry",
			recipients: []string{"bob@example.test", "carol@example.test", "dana@example.test"},
			states:     map[string]Outcome{"bob@example.test": OutcomeAccepted, "carol@example.test": OutcomeRetry, "dana@example.test": OutcomeRejected},
			wantStatus: "failed",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			intent, err := NewIntent(IntentInput{
				ActorDID: testDID, OperationID: testOperationID, LogicalMessageID: testLogicalID,
				Fingerprint: testFingerprint, Sender: "alice@example.test", Recipients: test.recipients,
			})
			if err != nil {
				t.Fatal(err)
			}
			records := []SourceRecord{encodeSource(t, IntentCollection, intent.RKey, intent.Record)}
			for number := uint32(1); number <= MaxAttempts; number++ {
				var recipients []string
				var outcomes []RecipientOutcome
				if number == 1 {
					recipients = test.recipients
					for _, recipient := range recipients {
						outcome := RecipientOutcome{Recipient: recipient, Status: test.states[recipient]}
						switch outcome.Status {
						case OutcomeAccepted:
							outcome.SMTPCode = 250
						case OutcomeRejected:
							outcome.SMTPCode = 550
						case OutcomeRetry:
							outcome.SMTPCode = 451
						}
						outcomes = append(outcomes, outcome)
					}
				} else {
					recipients = []string{"carol@example.test"}
					outcomes = []RecipientOutcome{{Recipient: "carol@example.test", Status: OutcomeRetry, SMTPCode: 451}}
				}
				attempt, result := buildAttemptResultForIntent(t, intent, number, recipients, outcomes)
				records = append(records, encodeSource(t, AttemptCollection, attempt.RKey, attempt.Record), encodeSource(t, ResultCollection, result.RKey, result.Record))
			}
			rebuilt, err := ReduceInventory(testDID, records)
			if err != nil {
				t.Fatal(err)
			}
			if len(rebuilt) != 1 || rebuilt[0].Status != test.wantStatus || len(rebuilt[0].PendingRecipients) != 0 {
				t.Fatalf("fifth attempt state=%+v, want status %q and no pending recipients", rebuilt, test.wantStatus)
			}
		})
	}
}

func buildAttemptResult(t *testing.T, attemptNumber uint32, recipients []string, outcomes []RecipientOutcome) (Intent, Attempt, Result) {
	t.Helper()
	intent, err := NewIntent(IntentInput{
		ActorDID: testDID, OperationID: testOperationID, LogicalMessageID: testLogicalID,
		Fingerprint: testFingerprint, Sender: "alice@example.test",
		Recipients: []string{"bob@example.test", "carol@example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	attempt, result := buildAttemptResultForIntent(t, intent, attemptNumber, recipients, outcomes)
	return intent, attempt, result
}

func buildAttemptResultForIntent(t *testing.T, intent Intent, attemptNumber uint32, recipients []string, outcomes []RecipientOutcome) (Attempt, Result) {
	t.Helper()
	token := base64.RawURLEncoding.EncodeToString(repeatedBytes(byte(attemptNumber), 32))
	claimedAt := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC).Add(time.Duration(attemptNumber-1) * time.Hour).Format(time.RFC3339)
	completedAt := time.Date(2026, 11, 10, 12, 0, 30, 0, time.UTC).Add(time.Duration(attemptNumber-1) * time.Hour).Format(time.RFC3339)
	attempt, err := NewAttempt(testDID, testOperationID, AttemptInput{Attempt: attemptNumber, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend, ClaimToken: token, Recipients: recipients, ClaimedAt: claimedAt})
	if err != nil {
		t.Fatal(err)
	}
	result, err := NewResult(testDID, testOperationID, ResultInput{Attempt: attemptNumber, RequestDigest: intent.Record.RequestDigest, ClaimToken: token, ClaimedAt: claimedAt, CompletedAt: completedAt, Outcomes: outcomes})
	if err != nil {
		t.Fatal(err)
	}
	return attempt, result
}

func testIntentAndAttempt(t *testing.T) (Intent, Attempt) {
	t.Helper()
	intent, err := NewIntent(IntentInput{
		ActorDID: testDID, OperationID: testOperationID, LogicalMessageID: testLogicalID,
		Fingerprint: testFingerprint, Sender: "alice@example.test",
		Recipients: []string{"bob@example.test", "carol@example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := NewAttempt(testDID, testOperationID, AttemptInput{
		Attempt: 1, RequestDigest: intent.Record.RequestDigest, Decision: DecisionSend,
		ClaimToken: validToken(), Recipients: intent.Record.Recipients, ClaimedAt: testClaimedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	return intent, attempt
}

func encodeSource(t *testing.T, collection, rkey string, value any) SourceRecord {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return SourceRecord{Collection: collection, RKey: rkey, Value: encoded}
}

func validDigest(ch byte) string { return "sha256-" + string(make([]byte, 0)) + repeated(ch, 64) }
func validToken() string         { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }
func repeatedBytes(value byte, n int) []byte {
	result := make([]byte, n)
	for i := range result {
		result[i] = value
	}
	return result
}
func repeated(ch byte, n int) string {
	value := make([]byte, n)
	for i := range value {
		value[i] = ch
	}
	return string(value)
}
