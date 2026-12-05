package authorityv3

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

func TestCanonicalSubmissionJSONAllowsProviderKeyOrderButRejectsChangedValues(t *testing.T) {
	stored := []byte(`{"recipients":["bob@example.test"],"attempt":1,"decision":"send"}`)
	want := []byte(`{"decision":"send","attempt":1,"recipients":["bob@example.test"]}`)
	storedCanonical, err := canonicalJSON(stored)
	if err != nil {
		t.Fatal(err)
	}
	wantCanonical, err := canonicalJSON(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedCanonical, wantCanonical) {
		t.Fatalf("same record changed after key reordering: %s != %s", storedCanonical, wantCanonical)
	}
	changed, err := canonicalJSON([]byte(`{"decision":"cancel","attempt":1,"recipients":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(storedCanonical, changed) {
		t.Fatal("changed decision matched the committed record")
	}
}

func TestSubmissionStateReturnsStoredClaimHashWithoutRawToken(t *testing.T) {
	const token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	hash := submissionstate.ClaimTokenSHA256(token)
	state := submissionState(submissionstate.Submission{Decisions: []submissionstate.AttemptRecord{{
		Type: submissionstate.AttemptCollection, Attempt: 1, Decision: submissionstate.DecisionSend,
		ClaimTokenSHA256: hash, Recipients: []string{"bob@example.test"}, ClaimedAt: "2026-11-10T12:00:00Z",
	}}})
	if len(state.Decisions) != 1 || state.Decisions[0].ClaimTokenSHA256 != hash {
		t.Fatalf("decision claim hash=%+v, want %q", state.Decisions, hash)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), token) {
		t.Fatalf("submission response exposed the raw claim token: %s", encoded)
	}
}

func TestSubmissionReadbackKeepsPDSOutageDistinctFromExistingKeyConflict(t *testing.T) {
	readErr := errors.New("authenticated PDS source read unavailable")
	got := submissionReadbackError(repository.ErrExists, readErr)
	if !errors.Is(got, readErr) {
		t.Fatalf("readback error=%v, want source outage after existing-key response", got)
	}
	if got := submissionReadbackError(errors.New("write transport failed"), readErr); got == nil || got.Error() != "write transport failed" {
		t.Fatalf("write error=%v, want the original ambiguous write error", got)
	}
}

func TestRecoveredSubmissionClaimWaitsForRelayBackoffAndKeepsAmbiguousStateTerminal(t *testing.T) {
	const actor = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	const operation = "webmail-send-01H00000000000000000000000"
	const fingerprint = "sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const logicalID = "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const firstToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	secondTokenBytes := make([]byte, 32)
	secondTokenBytes[0] = 1
	secondToken := base64.RawURLEncoding.EncodeToString(secondTokenBytes)
	intent, err := submissionstate.NewIntent(submissionstate.IntentInput{ActorDID: actor, OperationID: operation, LogicalMessageID: logicalID, Fingerprint: fingerprint, Sender: "alice@example.test", Recipients: []string{"bob@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	first, err := submissionstate.NewAttempt(actor, operation, submissionstate.AttemptInput{Attempt: 1, RequestDigest: intent.Record.RequestDigest, Decision: submissionstate.DecisionSend, ClaimToken: firstToken, Recipients: []string{"bob@example.test"}, ClaimedAt: "2026-11-10T12:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := submissionstate.NewResult(actor, operation, submissionstate.ResultInput{Attempt: 1, RequestDigest: intent.Record.RequestDigest, ClaimToken: firstToken, ClaimedAt: first.Record.ClaimedAt, CompletedAt: "2026-11-10T12:00:30Z", Outcomes: []submissionstate.RecipientOutcome{{Recipient: "bob@example.test", Status: submissionstate.OutcomeRetry, SMTPCode: 451}}})
	if err != nil {
		t.Fatal(err)
	}
	records := []submissionstate.SourceRecord{sourceRecord(t, submissionstate.IntentCollection, intent.RKey, intent.Record), sourceRecord(t, submissionstate.AttemptCollection, first.RKey, first.Record), sourceRecord(t, submissionstate.ResultCollection, result.RKey, result.Record)}
	recovered, err := submissionstate.ReduceInventory(actor, records)
	if err != nil || len(recovered) != 1 {
		t.Fatalf("recovery=%+v error=%v", recovered, err)
	}
	claim := SubmissionClaimInput{OperationID: operation, RequestDigest: intent.Record.RequestDigest, Attempt: 2, Recipients: []string{"bob@example.test"}}
	due := time.Date(2026, 11, 10, 12, 1, 30, 0, time.UTC)
	if err := validateNewSubmissionClaim(recovered[0], claim, due.Add(-time.Second)); !errors.Is(err, ErrSubmissionNotBefore) {
		t.Fatalf("early retry error=%v, want not due", err)
	}
	if err := validateNewSubmissionClaim(recovered[0], claim, due); err != nil {
		t.Fatalf("retry at persisted deadline rejected: %v", err)
	}
	second, err := submissionstate.NewAttempt(actor, operation, submissionstate.AttemptInput{Attempt: 2, RequestDigest: intent.Record.RequestDigest, Decision: submissionstate.DecisionSend, ClaimToken: secondToken, Recipients: []string{"bob@example.test"}, ClaimedAt: due.Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	uncertain, err := submissionstate.ReduceInventory(actor, append(records, sourceRecord(t, submissionstate.AttemptCollection, second.RKey, second.Record)))
	if err != nil || len(uncertain) != 1 || uncertain[0].Status != "ambiguous" {
		t.Fatalf("unfinished recovery=%+v error=%v", uncertain, err)
	}
	claim.Attempt = 3
	for _, now := range []time.Time{due.Add(30 * time.Minute), due.Add(24 * time.Hour)} {
		if err := validateNewSubmissionClaim(uncertain[0], claim, now); !errors.Is(err, ErrConflict) {
			t.Fatalf("ambiguous retry after %s error=%v, want conflict", now, err)
		}
	}
}

func sourceRecord(t *testing.T, collection, key string, value any) submissionstate.SourceRecord {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return submissionstate.SourceRecord{Collection: collection, RKey: key, Value: encoded}
}
