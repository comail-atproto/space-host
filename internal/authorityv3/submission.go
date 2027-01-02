package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/comail-atproto/space-host/internal/submissionstate"
	lru "github.com/hashicorp/golang-lru/v2"
)

type authenticatedSourceReader interface {
	ReadSourceAuthenticatedRepository(context.Context) (*officialspaces.SourceAuthenticatedRepository, error)
}

type submissionReadback struct {
	*submissionIndex
	records []submissionstate.SourceRecord
	reduced *mailboxstate.ReducedSourceState
}

func (engine *OfficialEngine) CreateSubmission(ctx context.Context, input SubmissionIntentInput) (SubmissionState, error) {
	if engine == nil {
		return SubmissionState{}, mailbox.ErrInvalidRecord
	}
	if err := engine.requireSubmissionGrant(ctx); err != nil {
		return SubmissionState{}, err
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	intent, err := engine.newSubmissionIntent(input)
	if err != nil {
		return SubmissionState{}, err
	}
	if err := engine.requireSentMessage(ctx, input.LogicalMessageID, input.Fingerprint); err != nil {
		return SubmissionState{}, err
	}
	readback, err := engine.createSubmissionRecord(ctx, submissionstate.IntentCollection, intent.RKey, intent.Record)
	if err != nil {
		return SubmissionState{}, err
	}
	entry, found := readback.find(input.OperationID)
	if !found || entry.SubmissionID != intent.RKey || entry.RequestDigest != intent.Record.RequestDigest {
		return SubmissionState{}, ErrConflict
	}
	return submissionState(entry), nil
}

func (engine *OfficialEngine) newSubmissionIntent(input SubmissionIntentInput) (submissionstate.Intent, error) {
	if submissionstate.ValidateNotBeforeWindow(engine.currentTime(), input.NotBefore) != nil {
		return submissionstate.Intent{}, mailbox.ErrInvalidRecord
	}
	return submissionstate.NewIntent(submissionstate.IntentInput{
		ActorDID: engine.target.RepoDID, OperationID: input.OperationID,
		LogicalMessageID: input.LogicalMessageID, Fingerprint: input.Fingerprint,
		Sender: input.Sender, Recipients: input.Recipients, NotBefore: input.NotBefore, DSNNotify: input.DSNNotify,
	})
}

type storeSubmission struct {
	input  SubmissionIntentInput
	result SubmissionState
}

func (send *storeSubmission) verify(snapshot Snapshot, intent submissionstate.Intent) error {
	if snapshot.submission == nil {
		return mailbox.ErrIntegrity
	}
	entry, ok := snapshot.submission(intent.Record.OperationID)
	if !ok || entry.SubmissionID != intent.RKey || entry.RequestDigest != intent.Record.RequestDigest {
		return ErrConflict
	}
	send.result = submissionState(entry)
	return nil
}

func (engine *OfficialEngine) ClaimSubmission(ctx context.Context, input SubmissionClaimInput) (SubmissionState, error) {
	if engine == nil {
		return SubmissionState{}, mailbox.ErrInvalidRecord
	}
	if err := engine.requireSubmissionGrant(ctx); err != nil {
		return SubmissionState{}, err
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	entry, selected, err := engine.readSentSubmission(ctx, input.OperationID, "", func(entry submissionstate.Submission) error {
		if entry.RequestDigest != input.RequestDigest {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return SubmissionState{}, err
	}
	defer clear(selected.Message.Raw)
	if input.Attempt != entry.Attempt+1 {
		if !(entry.Status == "ambiguous" && input.Attempt == entry.Attempt) {
			return SubmissionState{}, ErrConflict
		}
	} else {
		now := time.Now().UTC()
		if engine.now != nil {
			now = engine.now().UTC()
		}
		if err := validateNewSubmissionClaim(entry, input, now); err != nil {
			return SubmissionState{}, err
		}
	}
	input.ClaimedAt = submissionTimestamp(engine.currentTime())
	attempt, err := submissionstate.NewAttempt(engine.target.RepoDID, input.OperationID, submissionstate.AttemptInput{
		Attempt: input.Attempt, RequestDigest: input.RequestDigest, Decision: submissionstate.DecisionSend,
		ClaimToken: input.ClaimToken, Recipients: input.Recipients, ClaimedAt: input.ClaimedAt,
	})
	if err != nil {
		return SubmissionState{}, err
	}
	var readback submissionReadback
	if entry.Attempt == input.Attempt {
		// A retry after a lost response can verify the existing decision.
		readback, err = engine.readSubmissionSource(ctx)
	} else {
		readback, err = engine.createOrReplaySubmissionAttempt(ctx, attempt)
	}
	if err != nil {
		return SubmissionState{}, err
	}
	entry, found := readback.find(input.OperationID)
	if !found || entry.RequestDigest != input.RequestDigest || len(entry.Decisions) == 0 {
		return SubmissionState{}, ErrConflict
	}
	stored := entry.Decisions[len(entry.Decisions)-1]
	if stored.Attempt != input.Attempt || stored.Decision != submissionstate.DecisionSend || stored.ClaimTokenSHA256 != submissionstate.ClaimTokenSHA256(input.ClaimToken) || !slices.Equal(stored.Recipients, input.Recipients) {
		return SubmissionState{}, submissionstate.ErrDecisionConflict
	}
	if input.readback != nil {
		claim := SubmissionMessageInput{OperationID: input.OperationID, RequestDigest: input.RequestDigest, Attempt: input.Attempt, ClaimToken: input.ClaimToken}
		meta, err := readback.reduced.StoreMetadata()
		if err == nil && checkClaim(entry, claim) == nil && stillInSent(storeSnapshot(meta, engine.target, entry.Intent.Fingerprint, nil), entry.Intent, selected.Message) {
			*input.readback = submissionMessage(entry, bytes.Clone(selected.Message.Raw))
			input.readback.snapshotID = meta.SnapshotID
		}
	}
	return submissionState(entry), nil
}

// A move or deletion can race the claim. If the signed claim snapshot no
// longer selects the same Sent blob, leave the separate message read in place.
func stillInSent(current Snapshot, intent submissionstate.IntentRecord, before MessageVersion) bool {
	if before.blobCID == "" || before.Fingerprint != intent.Fingerprint || before.LogicalMessageID != intent.LogicalMessageID {
		return false
	}
	selected, err := selectMessage(current, before.LogicalMessageID, before.Fingerprint, false)
	return err == nil && hasSentFolder(selected.Folders) && selected.Message.blobCID == before.blobCID &&
		selected.Message.SHA256 == before.SHA256 && selected.Message.Size == before.Size
}

func validateNewSubmissionClaim(entry submissionstate.Submission, input SubmissionClaimInput, now time.Time) error {
	if !submissionstate.IsDue(now, entry.Intent.NotBefore) {
		return ErrSubmissionNotBefore
	}
	var pending []string
	switch entry.Status {
	case "queued":
		pending = entry.Intent.Recipients
	case "retry":
		if entry.LastResult == nil || !submissionstate.RetryDue(now, entry.LastResult.CompletedAt, input.Attempt) {
			return ErrSubmissionNotBefore
		}
		pending = entry.PendingRecipients
	default:
		return ErrConflict
	}
	if !slices.Equal(input.Recipients, pending) {
		return ErrConflict
	}
	return nil
}

func (engine *OfficialEngine) CancelSubmission(ctx context.Context, input SubmissionCancelInput) (SubmissionState, error) {
	if engine == nil {
		return SubmissionState{}, mailbox.ErrInvalidRecord
	}
	if err := engine.requireSubmissionGrant(ctx); err != nil {
		return SubmissionState{}, err
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	readback, err := engine.readSubmissionSource(ctx)
	if err != nil {
		return SubmissionState{}, err
	}
	entry, found := readback.find(input.OperationID)
	if !found || input.RequestDigest != entry.RequestDigest {
		return SubmissionState{}, ErrConflict
	}
	if input.Attempt != entry.Attempt+1 {
		if !(entry.Status == "cancelled" && input.Attempt == entry.Attempt) {
			return SubmissionState{}, ErrConflict
		}
	} else if entry.Status != "queued" && entry.Status != "retry" {
		return SubmissionState{}, ErrConflict
	}
	attempt, err := submissionstate.NewAttempt(engine.target.RepoDID, input.OperationID, submissionstate.AttemptInput{
		Attempt: input.Attempt, RequestDigest: input.RequestDigest, Decision: submissionstate.DecisionCancel,
	})
	if err != nil {
		return SubmissionState{}, err
	}
	readback, err = engine.createSubmissionRecord(ctx, submissionstate.AttemptCollection, attempt.RKey, attempt.Record)
	if err != nil {
		return SubmissionState{}, err
	}
	entry, found = readback.find(input.OperationID)
	if !found || entry.Status != "cancelled" || entry.Attempt != input.Attempt {
		return SubmissionState{}, submissionstate.ErrDecisionConflict
	}
	return submissionState(entry), nil
}

func (engine *OfficialEngine) RecordSubmissionResult(ctx context.Context, input SubmissionResultInput) (SubmissionState, error) {
	if engine == nil {
		return SubmissionState{}, mailbox.ErrInvalidRecord
	}
	if err := engine.requireSubmissionGrant(ctx); err != nil {
		return SubmissionState{}, err
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	readback, err := engine.readSubmissionSource(ctx)
	if err != nil {
		return SubmissionState{}, err
	}
	entry, found := readback.find(input.OperationID)
	if !found || input.RequestDigest != entry.RequestDigest {
		return SubmissionState{}, ErrConflict
	}
	var claim *submissionstate.AttemptRecord
	for i := range entry.Decisions {
		if entry.Decisions[i].Attempt == input.Attempt {
			claim = &entry.Decisions[i]
			break
		}
	}
	if claim == nil || claim.Decision != submissionstate.DecisionSend || claim.ClaimTokenSHA256 != submissionstate.ClaimTokenSHA256(input.ClaimToken) {
		return SubmissionState{}, submissionstate.ErrDecisionConflict
	}
	outcomes := make([]submissionstate.RecipientOutcome, len(input.Outcomes))
	for i, outcome := range input.Outcomes {
		outcomes[i] = submissionstate.RecipientOutcome{Recipient: outcome.Recipient, Status: submissionstate.Outcome(outcome.Status), SMTPCode: outcome.SMTPCode, Receipt: outcome.Receipt}
	}
	result, err := submissionstate.NewResult(engine.target.RepoDID, input.OperationID, submissionstate.ResultInput{
		Attempt: input.Attempt, RequestDigest: input.RequestDigest, ClaimToken: input.ClaimToken,
		ClaimedAt: claim.ClaimedAt, CompletedAt: submissionTimestamp(engine.currentTime()), Outcomes: outcomes,
	})
	if err != nil || submissionstate.ValidateResultForClaim(result, claim.Recipients) != nil {
		return SubmissionState{}, mailbox.ErrInvalidRecord
	}
	readback, err = engine.createOrReplaySubmissionResult(ctx, result)
	if err != nil {
		return SubmissionState{}, err
	}
	entry, found = readback.find(input.OperationID)
	if !found || !submissionHasResult(entry, input.Attempt, result.Record) {
		return SubmissionState{}, ErrConflict
	}
	return submissionState(entry), nil
}

func (engine *OfficialEngine) ReadSubmissionMessage(ctx context.Context, input SubmissionMessageInput) (SubmissionMessage, error) {
	if engine == nil {
		return SubmissionMessage{}, mailbox.ErrInvalidRecord
	}
	if err := engine.requireSubmissionGrant(ctx); err != nil {
		return SubmissionMessage{}, err
	}
	entry, selected, err := engine.readSentSubmission(ctx, input.OperationID, input.snapshotID, func(entry submissionstate.Submission) error {
		return checkClaim(entry, input)
	})
	if err != nil {
		return SubmissionMessage{}, err
	}
	message := submissionMessage(entry, selected.Message.Raw)
	if selected.SnapshotID == input.snapshotID {
		message.snapshotID = selected.SnapshotID
	}
	return message, nil
}

func (engine *OfficialEngine) readSentSubmission(ctx context.Context, operationID, snapshotID string, check func(submissionstate.Submission) error) (submissionstate.Submission, MessageSelection, error) {
	if engine.readSelectedBlob == nil {
		return submissionstate.Submission{}, MessageSelection{}, mailbox.ErrInvalidRecord
	}
	ctx, endLease := spacesdk.WithLease(ctx, engine.target.RepoDID, engine.target.SpaceURI)
	defer endLease()
	var entry submissionstate.Submission
	choose := func(state *mailboxstate.ReducedSourceState) (string, error) {
		var found bool
		entry, found = state.Submission(operationID)
		if !found {
			return "", ErrConflict
		}
		if err := check(entry); err != nil {
			return "", err
		}
		if !validPrefixedSHA256(entry.Intent.LogicalMessageID, "sha256-") || !validPrefixedSHA256(entry.Intent.Fingerprint, "sha256-") {
			return "", mailbox.ErrInvalidRecord
		}
		// The signed root covers every record, including the verified
		// message's blob reference. A changed root requires a fresh download.
		if snapshotID != "" && state.SnapshotID() == snapshotID {
			return "", nil
		}
		return entry.Intent.Fingerprint, nil
	}
	snapshot, err := engine.snapshot(ctx, func(ctx context.Context) (Snapshot, error) {
		state, raw, err := engine.readSelectedBlob(ctx, choose)
		if err != nil {
			return Snapshot{}, err
		}
		return engine.storeSnapshot(entry.Intent.Fingerprint, state, raw)
	})
	if err != nil {
		return submissionstate.Submission{}, MessageSelection{}, err
	}
	defer clearSnapshot(&snapshot)
	selected, err := selectMessage(snapshot, entry.Intent.LogicalMessageID, entry.Intent.Fingerprint, false)
	if err != nil || !hasSentFolder(selected.Folders) {
		clear(selected.Message.Raw)
		return submissionstate.Submission{}, MessageSelection{}, ErrConflict
	}
	return entry, selected, nil
}

func checkClaim(entry submissionstate.Submission, input SubmissionMessageInput) error {
	if entry.RequestDigest != input.RequestDigest || entry.Attempt != input.Attempt || entry.Status != "ambiguous" || len(entry.Decisions) == 0 {
		return ErrConflict
	}
	claim := entry.Decisions[len(entry.Decisions)-1]
	if claim.Attempt != input.Attempt || claim.Decision != submissionstate.DecisionSend || claim.ClaimTokenSHA256 != submissionstate.ClaimTokenSHA256(input.ClaimToken) {
		return submissionstate.ErrDecisionConflict
	}
	for _, recorded := range entry.Results {
		if recorded.Attempt == input.Attempt {
			return ErrConflict
		}
	}
	return nil
}

func submissionMessage(entry submissionstate.Submission, raw []byte) SubmissionMessage {
	return SubmissionMessage{
		SubmissionID: entry.SubmissionID, OperationID: entry.OperationID, Attempt: entry.Attempt,
		Fingerprint: entry.Intent.Fingerprint, LogicalMessageID: entry.Intent.LogicalMessageID,
		Raw: raw,
	}
}

func (engine *OfficialEngine) SubmissionInventory(ctx context.Context, snapshotID, after string, limit int) (SubmissionPage, error) {
	if engine == nil || limit < 1 || limit > 100 {
		return SubmissionPage{}, mailbox.ErrInvalidRecord
	}
	if err := engine.requireSubmissionGrant(ctx); err != nil {
		return SubmissionPage{}, err
	}
	readback, err := engine.currentSubmissionIndex(ctx)
	if err != nil {
		return SubmissionPage{}, err
	}
	if snapshotID != "" && snapshotID != readback.snapshotID {
		return SubmissionPage{}, ErrConflict
	}
	start := 0
	if after != "" {
		index := slices.IndexFunc(readback.submissions, func(value submissionstate.Submission) bool { return value.OperationID == after })
		if index < 0 {
			return SubmissionPage{}, ErrConflict
		}
		start = index + 1
	}
	end := min(start+limit, len(readback.submissions))
	page := SubmissionPage{SnapshotID: readback.snapshotID, Total: len(readback.submissions), Entries: make([]SubmissionState, 0, end-start)}
	for _, entry := range readback.submissions[start:end] {
		page.Entries = append(page.Entries, submissionState(entry))
	}
	if end < len(readback.submissions) && end > start {
		page.NextAfter = readback.submissions[end-1].OperationID
	}
	return page, nil
}

type submissionIndex struct {
	snapshotID  string
	submissions []submissionstate.Submission
	byOperation map[string]int
}

// Each entry retains the submissions from one size-limited verified
// repository. Up to maxIndexedSubmissions submissions are kept across all
// members, so a sent-mail check whose signed head is unchanged needs no
// mailbox read. Eight entries were too few once more than eight members were
// online.
const (
	maxSubmissionIndexes  = 4096
	maxIndexedSubmissions = 200_000
)

var (
	indexedSubmissions atomic.Int64
	// Replacing an index does not call the eviction callback, so removing the
	// old one and adding the new one must be one step.
	keepSubmissionIndexMu sync.Mutex
)

var submissionIndexes = func() *lru.Cache[inventorySummaryScope, *submissionIndex] {
	cache, _ := lru.NewWithEvict(maxSubmissionIndexes, func(_ inventorySummaryScope, index *submissionIndex) {
		indexedSubmissions.Add(-int64(len(index.submissions)))
	})
	return cache
}()

func keepSubmissionIndex(scope inventorySummaryScope, index *submissionIndex) {
	keepSubmissionIndexMu.Lock()
	defer keepSubmissionIndexMu.Unlock()
	if len(index.submissions) > maxIndexedSubmissions {
		submissionIndexes.Remove(scope)
		return
	}
	submissionIndexes.Remove(scope)
	indexedSubmissions.Add(int64(len(index.submissions)))
	submissionIndexes.Add(scope, index)
	for indexedSubmissions.Load() > maxIndexedSubmissions {
		if _, _, ok := submissionIndexes.RemoveOldest(); !ok {
			return
		}
	}
}

func forgetSubmissionIndexes(scope officialspaces.ForgetScope) {
	for _, key := range submissionIndexes.Keys() {
		if scope.Matches(key.target.Origin, key.target.SpaceURI, key.target.RepoDID, key.reader) {
			submissionIndexes.Remove(key)
		}
	}
}

// currentSubmissionIndex serves the kept index when the signed head still
// names its snapshot, and reads the mailbox otherwise.
func (engine *OfficialEngine) currentSubmissionIndex(ctx context.Context) (*submissionIndex, error) {
	scope := inventorySummaryScope{engine.target, engine.inventoryReaderDID}
	if engine.readSubmissionHead != nil {
		if index, ok := submissionIndexes.Get(scope); ok {
			head, err := engine.readSubmissionHead(ctx)
			if err != nil {
				return nil, &inventoryReadError{stage: "submission_source", cause: err}
			}
			if head == index.snapshotID {
				return index, nil
			}
		}
	}
	readback, err := engine.readSubmissionSource(ctx)
	if err != nil {
		return nil, err
	}
	return readback.submissionIndex, nil
}

func (index *submissionIndex) find(id string) (submissionstate.Submission, bool) {
	pos, ok := index.byOperation[id]
	if !ok {
		return submissionstate.Submission{}, false
	}
	return index.submissions[pos], true
}

func (index *submissionIndex) lookup(operationID string) SubmissionPage {
	page := SubmissionPage{SnapshotID: index.snapshotID, Entries: []SubmissionState{}}
	if entry, found := index.find(operationID); found {
		page.Entries = append(page.Entries, submissionState(entry))
		page.Total = 1
	}
	return page
}

func (engine *OfficialEngine) SubmissionByOperation(ctx context.Context, operationID string) (SubmissionPage, error) {
	if engine == nil || !submissionstate.ValidOperationID(operationID) {
		return SubmissionPage{}, mailbox.ErrInvalidRecord
	}
	if err := engine.requireSubmissionGrant(ctx); err != nil {
		return SubmissionPage{}, err
	}
	index, err := engine.currentSubmissionIndex(ctx)
	if err != nil {
		return SubmissionPage{}, err
	}
	return index.lookup(operationID), nil
}

func (engine *OfficialEngine) requireSubmissionGrant(ctx context.Context) error {
	granted, err := engine.SubmissionCollectionsGranted(ctx)
	if err != nil {
		return err
	}
	if !granted {
		return ErrSubmissionGrantMissing
	}
	return nil
}

func (engine *OfficialEngine) requireSentMessage(ctx context.Context, logicalID, fingerprint string) error {
	selected, err := engine.readMessage(ctx, logicalID, fingerprint, false)
	defer clear(selected.Message.Raw)
	if err != nil {
		return err
	}
	if !hasSentFolder(selected.Folders) {
		return ErrConflict
	}
	return nil
}

func hasSentFolder(folders []FolderState) bool {
	for _, folder := range folders {
		if folder.Role == "sent" && !folder.Tombstone {
			return true
		}
	}
	return false
}

func (engine *OfficialEngine) createSubmissionRecord(ctx context.Context, collection, rkey string, record any) (submissionReadback, error) {
	encoded, err := json.Marshal(record)
	if err != nil {
		return submissionReadback{}, mailbox.ErrInvalidRecord
	}
	_, createErr := engine.client.CreateBatch(ctx, []officialspaces.Create{{Collection: collection, RKey: rkey, Value: encoded}})
	readback, readErr := engine.readSubmissionSource(ctx)
	if readErr != nil {
		return submissionReadback{}, submissionReadbackError(createErr, readErr)
	}
	for _, source := range readback.records {
		if source.Collection == collection && source.RKey == rkey {
			storedCanonical, storedErr := canonicalJSON(source.Value)
			wantCanonical, wantErr := canonicalJSON(encoded)
			if storedErr == nil && wantErr == nil && bytes.Equal(storedCanonical, wantCanonical) {
				return readback, nil
			}
			return readback, submissionstate.ErrDecisionConflict
		}
	}
	if errors.Is(createErr, repository.ErrExists) {
		return readback, submissionstate.ErrDecisionConflict
	}
	if createErr != nil {
		return submissionReadback{}, createErr
	}
	return submissionReadback{}, ErrConflict
}

func submissionReadbackError(createErr, readErr error) error {
	if createErr == nil || errors.Is(createErr, repository.ErrExists) {
		return readErr
	}
	return createErr
}

func canonicalJSON(value []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var parsed any
	if err := decoder.Decode(&parsed); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("submission record has trailing JSON")
	}
	return json.Marshal(parsed)
}

func (engine *OfficialEngine) readSubmissionSource(ctx context.Context) (submissionReadback, error) {
	reader, ok := engine.client.(authenticatedSourceReader)
	if !ok {
		return submissionReadback{}, errors.New("authorityv3: authenticated submission inventory is unavailable")
	}
	source, err := reader.ReadSourceAuthenticatedRepository(ctx)
	if err != nil {
		return submissionReadback{}, &inventoryReadError{stage: "submission_source", cause: err}
	}
	meta, err := source.Metadata()
	if err != nil {
		return submissionReadback{}, &inventoryReadError{stage: "submission_seal", cause: mailbox.ErrIntegrity}
	}
	sourceTarget := meta.Target
	if sourceTarget.Origin != engine.target.Origin || sourceTarget.SpaceURI != engine.target.SpaceURI || sourceTarget.RepoDID != engine.target.RepoDID || sourceTarget.Epoch != engine.target.Epoch {
		return submissionReadback{}, repository.ErrTarget
	}
	reduced, err := mailboxstate.ReduceOfficialSpacesSource(ctx, source)
	if err != nil {
		return submissionReadback{}, &inventoryReadError{stage: "submission_reduce", cause: err}
	}
	// Convert only the submission records. The whole mailbox's other records
	// were converted on every sent-mail check before.
	records, err := source.LexRecordsIn(submissionstate.IntentCollection, submissionstate.AttemptCollection, submissionstate.ResultCollection)
	if err != nil {
		return submissionReadback{}, &inventoryReadError{stage: "submission_records", cause: err}
	}
	filtered := make([]submissionstate.SourceRecord, 0, len(records))
	for _, record := range records {
		filtered = append(filtered, submissionstate.SourceRecord{Collection: record.Collection, RKey: record.RKey, Value: record.Value})
	}
	submissions := reduced.Submissions()
	index := &submissionIndex{snapshotID: meta.SnapshotID, submissions: submissions, byOperation: make(map[string]int, len(submissions))}
	for i := range submissions {
		index.byOperation[submissions[i].OperationID] = i
	}
	if engine.readSubmissionHead != nil {
		keepSubmissionIndex(inventorySummaryScope{engine.target, engine.inventoryReaderDID}, index)
	}
	return submissionReadback{submissionIndex: index, records: filtered, reduced: reduced}, nil
}

func submissionState(value submissionstate.Submission) SubmissionState {
	result := SubmissionState{
		SubmissionID: value.SubmissionID, OperationID: value.OperationID, RequestDigest: value.RequestDigest,
		Intent: SubmissionIntentInput{
			OperationID: value.Intent.OperationID, LogicalMessageID: value.Intent.LogicalMessageID,
			Fingerprint: value.Intent.Fingerprint, Sender: value.Intent.Sender,
			Recipients: append([]string(nil), value.Intent.Recipients...), NotBefore: value.Intent.NotBefore,
			DSNNotify: append([]string(nil), value.Intent.DSNNotify...),
		},
		Status: value.Status, Attempt: value.Attempt,
		PendingRecipients: append([]string(nil), value.PendingRecipients...),
	}
	results := make(map[uint32]submissionstate.ResultRecord, len(value.Results))
	for _, record := range value.Results {
		results[record.Attempt] = record
	}
	for _, decision := range value.Decisions {
		converted := SubmissionDecision{Attempt: decision.Attempt, Decision: string(decision.Decision), ClaimedAt: decision.ClaimedAt, Recipients: append([]string(nil), decision.Recipients...)}
		converted.ClaimTokenSHA256 = decision.ClaimTokenSHA256
		if record, exists := results[decision.Attempt]; exists {
			converted.CompletedAt = record.CompletedAt
			converted.Result = make([]SubmissionRecipientOutcome, len(record.Outcomes))
			for i, outcome := range record.Outcomes {
				converted.Result[i] = SubmissionRecipientOutcome{Recipient: outcome.Recipient, Status: string(outcome.Status), SMTPCode: outcome.SMTPCode, Receipt: outcome.Receipt}
			}
		}
		result.Decisions = append(result.Decisions, converted)
	}
	if value.LastResult != nil {
		result.LastResult = make([]SubmissionRecipientOutcome, len(value.LastResult.Outcomes))
		for i, outcome := range value.LastResult.Outcomes {
			result.LastResult[i] = SubmissionRecipientOutcome{Recipient: outcome.Recipient, Status: string(outcome.Status), SMTPCode: outcome.SMTPCode, Receipt: outcome.Receipt}
		}
	}
	return result
}

func (engine *OfficialEngine) currentTime() time.Time {
	now := time.Now().UTC()
	if engine.now != nil {
		now = engine.now().UTC()
	}
	return now
}

func submissionTimestamp(value time.Time) string {
	original := value.UTC()
	value = original.Truncate(time.Second)
	if !value.Equal(original) {
		value = value.Add(time.Second)
	}
	return value.Format(time.RFC3339)
}

func (engine *OfficialEngine) createOrReplaySubmissionAttempt(ctx context.Context, attempt submissionstate.Attempt) (submissionReadback, error) {
	readback, err := engine.createSubmissionRecord(ctx, submissionstate.AttemptCollection, attempt.RKey, attempt.Record)
	if err == nil {
		return readback, nil
	} else if !errors.Is(err, repository.ErrExists) && !errors.Is(err, submissionstate.ErrDecisionConflict) {
		return submissionReadback{}, err
	}
	for _, source := range readback.records {
		if source.Collection != submissionstate.AttemptCollection || source.RKey != attempt.RKey {
			continue
		}
		var stored submissionstate.AttemptRecord
		if json.Unmarshal(source.Value, &stored) != nil {
			return submissionReadback{}, submissionstate.ErrDecisionConflict
		}
		if stored.Type == attempt.Record.Type && stored.OperationID == attempt.Record.OperationID && stored.RequestDigest == attempt.Record.RequestDigest && stored.Attempt == attempt.Record.Attempt && stored.Decision == attempt.Record.Decision && stored.ClaimTokenSHA256 == attempt.Record.ClaimTokenSHA256 && slices.Equal(stored.Recipients, attempt.Record.Recipients) {
			return readback, nil
		}
		return submissionReadback{}, submissionstate.ErrDecisionConflict
	}
	return submissionReadback{}, ErrConflict
}

func (engine *OfficialEngine) createOrReplaySubmissionResult(ctx context.Context, result submissionstate.Result) (submissionReadback, error) {
	readback, err := engine.createSubmissionRecord(ctx, submissionstate.ResultCollection, result.RKey, result.Record)
	if err == nil {
		return readback, nil
	} else if !errors.Is(err, repository.ErrExists) && !errors.Is(err, submissionstate.ErrDecisionConflict) {
		return submissionReadback{}, err
	}
	for _, source := range readback.records {
		if source.Collection != submissionstate.ResultCollection || source.RKey != result.RKey {
			continue
		}
		var stored submissionstate.ResultRecord
		if json.Unmarshal(source.Value, &stored) != nil {
			return submissionReadback{}, submissionstate.ErrDecisionConflict
		}
		if stored.Type == result.Record.Type && stored.OperationID == result.Record.OperationID && stored.RequestDigest == result.Record.RequestDigest && stored.Attempt == result.Record.Attempt && stored.ClaimTokenSHA256 == result.Record.ClaimTokenSHA256 && slices.Equal(stored.Outcomes, result.Record.Outcomes) {
			return readback, nil
		}
		return submissionReadback{}, submissionstate.ErrDecisionConflict
	}
	return submissionReadback{}, ErrConflict
}

func submissionHasResult(entry submissionstate.Submission, attempt uint32, expected submissionstate.ResultRecord) bool {
	for _, result := range entry.Results {
		if result.Attempt == attempt && result.RequestDigest == expected.RequestDigest && result.ClaimTokenSHA256 == expected.ClaimTokenSHA256 && slices.Equal(result.Outcomes, expected.Outcomes) {
			return true
		}
	}
	return false
}

var _ SubmissionEngine = (*OfficialEngine)(nil)
var _ SubmissionMessageEngine = (*OfficialEngine)(nil)
