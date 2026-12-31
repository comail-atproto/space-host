package mailboxstate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/leftout"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/submissionstate"
	"github.com/ipfs/go-cid"
	"github.com/ipld/go-ipld-prime/codec/dagcbor"
	"github.com/ipld/go-ipld-prime/datamodel"
	cidlink "github.com/ipld/go-ipld-prime/linking/cid"
	"github.com/ipld/go-ipld-prime/node/basicnode"
	"github.com/multiformats/go-multihash"
)

const (
	maxOfficialSourceRecords         = 100_000
	maxOfficialFolderMessageBindings = 1_000_000
)

// ErrSourceReduction is the redacted public failure for reducing an official
// Spaces source capability. Detailed reducer errors can contain record keys,
// so the public source boundary deliberately does not wrap them.
var ErrSourceReduction = errors.New("mailboxstate: official source reduction failed")

// MessageVersion is immutable message metadata from the source-authenticated
// repository. The referenced blob bytes are not part of the CAR and still
// require an exact-target fetch plus mailbox.ValidateStoredMessage before any
// projection may consume the message.
type MessageVersion struct {
	RKey   string
	CID    string
	Record mailbox.MessageRecord
}

// ReducedSourceState holds the verified metadata and resulting mailbox
// state from one complete, authenticated Spaces repository read. Provider
// certification, permission to activate, and verification of message blob
// bytes require separate checks.
type ReducedSourceState struct {
	target         officialspaces.Target
	revision       string
	snapshotID     string
	commitCID      string
	indexCID       string
	messages       []MessageVersion
	messageStates  []ReducedState
	folders        []ReducedFolderState
	submissions    []submissionstate.Submission
	imapIdentities []imapuid.Record
	seal           [sha256.Size]byte
	// leftOut counts the records that this version could not read or match.
	leftOut int
}

func (state *ReducedSourceState) Target() officialspaces.Target {
	if !state.valid() {
		return officialspaces.Target{}
	}
	return state.target
}

func (state *ReducedSourceState) Revision() string {
	if !state.valid() {
		return ""
	}
	return state.revision
}

func (state *ReducedSourceState) SnapshotID() string {
	if !state.valid() {
		return ""
	}
	return state.snapshotID
}

func (state *ReducedSourceState) CommitCID() string {
	if !state.valid() {
		return ""
	}
	return state.commitCID
}

func (state *ReducedSourceState) IndexCID() string {
	if !state.valid() {
		return ""
	}
	return state.indexCID
}

func (state *ReducedSourceState) Messages() []MessageVersion {
	if !state.valid() {
		return nil
	}
	return cloneMessageVersions(state.messages)
}

func (state *ReducedSourceState) MessageStates() []ReducedState {
	if !state.valid() {
		return nil
	}
	return cloneReducedStates(state.messageStates)
}

func (state *ReducedSourceState) Folders() []ReducedFolderState {
	if !state.valid() {
		return nil
	}
	return cloneReducedFolders(state.folders)
}

func (state *ReducedSourceState) IMAPIdentities() []imapuid.Record {
	if !state.valid() {
		return nil
	}
	return slices.Clone(state.imapIdentities)
}

// Submissions returns state reduced from the same authenticated repository
// snapshot as the mailbox projection.
func (state *ReducedSourceState) Submissions() []submissionstate.Submission {
	if !state.valid() {
		return nil
	}
	return cloneSubmissions(state.submissions)
}

// Submission returns one verified operation without copying the entire journal.
func (state *ReducedSourceState) Submission(operationID string) (submissionstate.Submission, bool) {
	if state.valid() {
		for i := range state.submissions {
			if state.submissions[i].OperationID == operationID {
				return cloneSubmissions(state.submissions[i : i+1])[0], true
			}
		}
	}
	return submissionstate.Submission{}, false
}

// ValidateSeal checks the in-memory state against its seal. The seal
// covers the source identity, revision, message and folder metadata,
// submissions, and IMAP identities. Checking it takes no network requests
// and gives no new proof of authorship or message blob integrity.
func (state *ReducedSourceState) ValidateSeal() error {
	if !state.valid() {
		return ErrSourceReduction
	}
	return nil
}

func (state *ReducedSourceState) String() string {
	return "mailboxstate.ReducedSourceState(redacted)"
}

func (state *ReducedSourceState) GoString() string { return state.String() }

func (state *ReducedSourceState) valid() bool {
	return state != nil && officialspaces.SupportsMailboxEpoch(state.target.Epoch) &&
		validCanonicalDID(state.target.RepoDID) && validSHA256Identifier(state.snapshotID) &&
		state.revision != "" && state.commitCID != "" && state.indexCID != "" &&
		len(state.folders) > 0 && state.seal == state.snapshotSeal()
}

func (state *ReducedSourceState) snapshotSeal() [sha256.Size]byte {
	sealChecks.Add(1)
	digest := sha256.New()
	writer := bufio.NewWriterSize(digest, 4096)
	var scratch bytes.Buffer
	encoder := json.NewEncoder(&scratch)
	writeJSON := func(value any) {
		scratch.Reset()
		if err := encoder.Encode(value); err != nil {
			panic("mailboxstate: impossible JSON encoding failure")
		}
		// Encoder adds a newline; the seal keeps the original Marshal bytes.
		encoded := scratch.Bytes()
		encoded = encoded[:len(encoded)-1]
		writeSourceSealUint64(writer, uint64(len(encoded)))
		_, _ = writer.Write(encoded)
	}
	_, _ = io.WriteString(writer, "comail-official-source-reduction-v1\x00")
	writeSourceSealString(writer, state.target.Origin)
	writeSourceSealString(writer, state.target.SpaceURI)
	writeSourceSealString(writer, state.target.RepoDID)
	writeSourceSealString(writer, state.target.Epoch)
	writeSourceSealString(writer, state.revision)
	writeSourceSealString(writer, state.snapshotID)
	writeSourceSealString(writer, state.commitCID)
	writeSourceSealString(writer, state.indexCID)
	writeSourceSealUint64(writer, uint64(len(state.messages)))
	for i := range state.messages {
		message := &state.messages[i]
		writeSourceSealString(writer, message.RKey)
		writeSourceSealString(writer, message.CID)
		writeJSON(&message.Record)
	}
	writeSourceSealUint64(writer, uint64(len(state.messageStates)))
	for i := range state.messageStates {
		reduced := &state.messageStates[i]
		writeJSON(reduced)
		writeJSON(reduced.MembershipEpochs)
	}
	writeSourceSealUint64(writer, uint64(len(state.folders)))
	for i := range state.folders {
		folder := &state.folders[i]
		writeJSON(folder)
		writeSourceSealString(writer, folder.InitialName)
		writeSourceSealUint64(writer, folder.InitialNameGeneration)
	}
	writeJSON(state.submissions)
	writeJSON(state.imapIdentities)
	_ = writer.Flush()
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func cloneSubmissions(input []submissionstate.Submission) []submissionstate.Submission {
	result := make([]submissionstate.Submission, len(input))
	for index, submission := range input {
		result[index] = submission
		result[index].Intent.Recipients = append([]string(nil), submission.Intent.Recipients...)
		result[index].Intent.DSNNotify = append([]string(nil), submission.Intent.DSNNotify...)
		result[index].Decisions = append([]submissionstate.AttemptRecord(nil), submission.Decisions...)
		for decisionIndex := range result[index].Decisions {
			result[index].Decisions[decisionIndex].Recipients = append([]string(nil), submission.Decisions[decisionIndex].Recipients...)
		}
		result[index].Results = append([]submissionstate.ResultRecord(nil), submission.Results...)
		for resultIndex := range result[index].Results {
			result[index].Results[resultIndex].Outcomes = append([]submissionstate.RecipientOutcome(nil), submission.Results[resultIndex].Outcomes...)
		}
		if submission.LastResult != nil {
			lastResult := *submission.LastResult
			lastResult.Outcomes = append([]submissionstate.RecipientOutcome(nil), submission.LastResult.Outcomes...)
			result[index].LastResult = &lastResult
		}
		result[index].PendingRecipients = append([]string(nil), submission.PendingRecipients...)
	}
	return result
}

func writeSourceSealJSON(writer io.Writer, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic("mailboxstate: impossible JSON encoding failure")
	}
	writeSourceSealUint64(writer, uint64(len(encoded)))
	_, _ = writer.Write(encoded)
}

func writeSourceSealString(writer io.Writer, value string) {
	writeSourceSealUint64(writer, uint64(len(value)))
	_, _ = io.WriteString(writer, value)
}

func writeSourceSealUint64(writer io.Writer, value uint64) {
	if buffered, ok := writer.(*bufio.Writer); ok {
		if buffered.Available() < binary.MaxVarintLen64 {
			_ = buffered.Flush()
		}
		_, _ = buffered.Write(binary.AppendUvarint(buffered.AvailableBuffer(), value))
		return
	}
	var encoded [binary.MaxVarintLen64]byte
	length := binary.PutUvarint(encoded[:], value)
	_, _ = writer.Write(encoded[:length])
}

func cloneMessageVersions(input []MessageVersion) []MessageVersion {
	result := make([]MessageVersion, len(input))
	for index, message := range input {
		result[index] = message
		result[index].Record.References = append([]string(nil), message.Record.References...)
	}
	return result
}

func cloneReducedStates(input []ReducedState) []ReducedState {
	result := make([]ReducedState, len(input))
	for index, state := range input {
		result[index] = state
		result[index].MailboxIDs = append([]string(nil), state.MailboxIDs...)
		result[index].Keywords = append([]string(nil), state.Keywords...)
		result[index].Heads = append([]string(nil), state.Heads...)
		result[index].MembershipEpochs = maps.Clone(state.MembershipEpochs)
	}
	return result
}

func cloneReducedFolders(input []ReducedFolderState) []ReducedFolderState {
	result := make([]ReducedFolderState, len(input))
	for index, folder := range input {
		result[index] = folder
		result[index].Heads = append([]string(nil), folder.Heads...)
	}
	return result
}

type officialSpacesInventory struct {
	target     officialspaces.Target
	revision   string
	snapshotID string
	commitCID  string
	indexCID   string
	records    []officialspaces.SourceRecord
}

// ReduceOfficialSpacesSource is the sole production constructor for a reduced
// official Spaces repository. It accepts only the opaque source-authenticated
// live-read capability; there is intentionally no CAR, record-list, or
// snapshot-ID alternative.
func ReduceOfficialSpacesSource(ctx context.Context, source *officialspaces.SourceAuthenticatedRepository) (*ReducedSourceState, error) {
	var built *ReducedSourceState
	state, err := source.Reduce(ctx, func() (officialspaces.SnapshotReducedState, error) {
		var err error
		built, err = reduceOfficialSpacesSource(ctx, source)
		if err != nil {
			return nil, err
		}
		return cacheSourceState(built)
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, ErrSourceReduction
	}
	cached, ok := state.(*cachedSourceState)
	if !ok {
		source.DiscardReduction()
		return nil, ErrSourceReduction
	}
	reduced := built
	if reduced == nil {
		reduced, err = cached.expand()
		if err != nil {
			source.DiscardReduction()
			return nil, ErrSourceReduction
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// One seal check covers every field. Each accessor would hash every record again.
	meta, err := source.Metadata()
	if err != nil || reduced.target != meta.Target || reduced.snapshotID != meta.SnapshotID ||
		reduced.revision != meta.Revision || reduced.commitCID != meta.CommitCID || reduced.indexCID != meta.IndexCID {
		source.DiscardReduction()
		return nil, ErrSourceReduction
	}
	// Callers receive their own handle; accessors copy all backing metadata.
	handle := *reduced
	return &handle, nil
}

func reduceOfficialSpacesSource(ctx context.Context, source *officialspaces.SourceAuthenticatedRepository) (*ReducedSourceState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if source == nil {
		return nil, ErrSourceReduction
	}
	meta, records, err := source.Inventory()
	if err != nil {
		return nil, ErrSourceReduction
	}
	input := officialSpacesInventory{
		target: meta.Target, revision: meta.Revision, snapshotID: meta.SnapshotID,
		commitCID: meta.CommitCID, indexCID: meta.IndexCID, records: records,
	}
	result, err := reduceOfficialSpacesInventory(ctx, input)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, ErrSourceReduction
	}
	if source.ValidateSeal() != nil {
		return nil, ErrSourceReduction
	}
	leftout.Report("mail", input.target.SpaceURI, result.leftOut)
	return result, nil
}

// reduceOfficialSpacesInventory rebuilds the mailbox. A record that this
// version cannot read, or that does not match the others of its message,
// folder or submission, is left out and counted, and the rest is returned.
//
// A message or folder keeps the longest part of its history that verifies. Mail
// never changes, so at worst it shows with earlier flags or in an earlier
// folder. A submission is left out as a whole, because an incomplete journal
// could send mail twice.
func reduceOfficialSpacesInventory(ctx context.Context, input officialSpacesInventory) (*ReducedSourceState, error) {
	capacityReduction(ctx)
	if err := validateOfficialInventoryIdentity(input); err != nil {
		return nil, err
	}

	messages := make([]MessageVersion, 0)
	versionsByLogical := make(map[string]map[string]string)
	messageRevisions := make(map[string][]StateRevision)
	messageClaims := make(map[string]map[string]string)
	folderRevisions := make(map[string][]FolderStateRevision)
	folderClaims := make(map[string]map[string]string)
	submissionRecords := make([]submissionstate.SourceRecord, 0)
	var badSubmissions []submissionstate.SourceRecord
	identityRecords := make([]imapuid.Record, 0)
	seenPaths := make(map[string]struct{}, len(input.records))
	leftOut := 0

	for _, source := range input.records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path := source.Collection + "/" + source.RKey
		if _, duplicate := seenPaths[path]; duplicate {
			return nil, ErrIncompleteSnapshot
		}
		seenPaths[path] = struct{}{}
		if err := validateOfficialSourceRecord(source); err != nil {
			return nil, err
		}

		switch source.Collection {
		case mailbox.MessageCollection:
			record, err := decodeCached(input.target.RepoDID, source, decodeOfficialMessage, cloneMessageRecord)
			if err != nil || validateOfficialMessage(input.target.RepoDID, source.RKey, record) != nil {
				leftOut++
				continue
			}
			if versionsByLogical[record.LogicalMessageID] == nil {
				versionsByLogical[record.LogicalMessageID] = make(map[string]string)
			}
			versionsByLogical[record.LogicalMessageID][source.RKey] = record.LogicalMessageID
			messages = append(messages, MessageVersion{RKey: source.RKey, CID: source.CID, Record: record})

		case MessageStateRevisionCollection:
			record, err := decodeCached(input.target.RepoDID, source, decodeOfficialMessageRevision, cloneRevisionRecord)
			if err != nil {
				leftOut++
				continue
			}
			messageRevisions[record.LogicalMessageID] = append(messageRevisions[record.LogicalMessageID], StateRevision{RKey: source.RKey, Record: record})

		case MessageStateOperationCollection:
			record, err := decodeCached(input.target.RepoDID, source, decodeOfficialMessageClaim, sameValue[OperationClaimRecord])
			if err != nil || record.Type != MessageStateOperationCollection || !validSHA256Identifier(record.RequestDigest) {
				leftOut++
				continue
			}
			expected, keyErr := OperationClaimRKey(input.target.RepoDID, record.LogicalMessageID, record.OperationID)
			if keyErr != nil || expected != source.RKey {
				leftOut++
				continue
			}
			if messageClaims[record.LogicalMessageID] == nil {
				messageClaims[record.LogicalMessageID] = make(map[string]string)
			}
			messageClaims[record.LogicalMessageID][source.RKey] = record.RevisionRKey

		case FolderRevisionCollection:
			record, err := decodeCached(input.target.RepoDID, source, decodeOfficialFolderRevision, cloneFolderRevisionRecord)
			if err != nil {
				leftOut++
				continue
			}
			folderRevisions[record.FolderID] = append(folderRevisions[record.FolderID], FolderStateRevision{RKey: source.RKey, Record: record})

		case FolderOperationCollection:
			record, err := decodeCached(input.target.RepoDID, source, decodeOfficialFolderClaim, sameValue[FolderOperationClaimRecord])
			if err != nil || record.Type != FolderOperationCollection {
				leftOut++
				continue
			}
			expected, keyErr := FolderOperationClaimRKey(input.target.RepoDID, record.FolderID, record.OperationID)
			if keyErr != nil || expected != source.RKey {
				leftOut++
				continue
			}
			if folderClaims[record.FolderID] == nil {
				folderClaims[record.FolderID] = make(map[string]string)
			}
			folderClaims[record.FolderID][source.RKey] = record.RevisionRKey

		case mailbox.IMAPIdentityCollection:
			value, err := decodeCached(input.target.RepoDID, source, recordJSON, cloneBytes)
			var record imapuid.IdentityRecord
			if err != nil || ValidateOfficialCreate(input.target.RepoDID, source.Collection, source.RKey, value) != nil || decodeOfficialStrictJSON(value, &record) != nil {
				// The identities are one numbered list; see imapIdentityPrefix.
				leftOut++
				continue
			}
			identityRecords = append(identityRecords, imapuid.Record{RKey: source.RKey, Value: record})

		case mailbox.SubmissionIntentCollection, mailbox.SubmissionAttemptCollection, mailbox.SubmissionResultCollection:
			value, err := decodeCached(input.target.RepoDID, source, recordJSON, cloneBytes)
			record := submissionstate.SourceRecord{Collection: source.Collection, RKey: source.RKey, Value: value}
			if err != nil || ValidateOfficialCreate(input.target.RepoDID, source.Collection, source.RKey, value) != nil {
				badSubmissions = append(badSubmissions, record)
				continue
			}
			submissionRecords = append(submissionRecords, record)

		default:
			leftOut++
		}
	}
	submissions, omitted := reduceSubmissions(input.target.RepoDID, submissionRecords, badSubmissions)
	leftOut += omitted
	slices.SortFunc(identityRecords, func(left, right imapuid.Record) int { return compareUTF8(left.RKey, right.RKey) })
	identities := imapIdentityPrefix(input.target.RepoDID, identityRecords)
	leftOut += len(identityRecords) - len(identities)

	folders, references, omitted, err := reduceOfficialFolders(ctx, input.target.RepoDID, input.snapshotID, folderRevisions, folderClaims)
	if err != nil {
		return nil, err
	}
	leftOut += omitted
	states, referencedVersions, omitted, err := reduceOfficialMessages(
		ctx, input.target.RepoDID, input.snapshotID, versionsByLogical,
		messageRevisions, messageClaims, references,
	)
	if err != nil {
		return nil, err
	}
	leftOut += omitted
	stored := len(messages)
	messages = slices.DeleteFunc(messages, func(message MessageVersion) bool {
		_, referenced := referencedVersions[message.RKey]
		return !referenced
	})
	leftOut += stored - len(messages)

	slices.SortFunc(messages, func(left, right MessageVersion) int { return compareUTF8(left.RKey, right.RKey) })
	slices.SortFunc(states, func(left, right ReducedState) int { return compareUTF8(left.LogicalMessageID, right.LogicalMessageID) })
	slices.SortFunc(folders, func(left, right ReducedFolderState) int { return compareUTF8(left.FolderID, right.FolderID) })
	result := &ReducedSourceState{
		target: input.target, revision: input.revision, snapshotID: input.snapshotID,
		commitCID: input.commitCID, indexCID: input.indexCID,
		messages: messages, messageStates: states, folders: folders, submissions: submissions, imapIdentities: identities, leftOut: leftOut,
	}
	result.seal = result.snapshotSeal()
	return result, nil
}

func validateOfficialInventoryIdentity(input officialSpacesInventory) error {
	if !officialspaces.SupportsMailboxEpoch(input.target.Epoch) || input.target.Origin == "" || input.target.SpaceURI == "" ||
		!validCanonicalDID(input.target.RepoDID) || !validSHA256Identifier(input.snapshotID) ||
		len(input.records) > maxOfficialSourceRecords {
		return ErrIncompleteSnapshot
	}
	if _, err := syntax.ParseTID(input.revision); err != nil {
		return ErrIncompleteSnapshot
	}
	for _, encoded := range []string{input.commitCID, input.indexCID} {
		parsed, err := cid.Parse(encoded)
		if err != nil || !validOfficialRecordCID(parsed) {
			return ErrIncompleteSnapshot
		}
	}
	return nil
}

func validateOfficialSourceRecord(record officialspaces.SourceRecord) error {
	if record.Collection == "" || record.RKey == "" || len(record.Value) == 0 {
		return ErrIncompleteSnapshot
	}
	if _, err := syntax.ParseRecordKey(record.RKey); err != nil {
		return ErrIncompleteSnapshot
	}
	parsed, err := cid.Parse(record.CID)
	if err != nil || !validOfficialRecordCID(parsed) {
		return ErrIncompleteSnapshot
	}
	recomputed, err := parsed.Prefix().Sum(record.Value)
	if err != nil || !recomputed.Equals(parsed) {
		return ErrIncompleteSnapshot
	}
	return nil
}

func validOfficialRecordCID(value cid.Cid) bool {
	prefix := value.Prefix()
	return value.Version() == 1 && prefix.Codec == cid.DagCBOR &&
		prefix.MhType == multihash.SHA2_256 && prefix.MhLength == sha256.Size
}

func reduceOfficialFolders(
	ctx context.Context,
	repoDID, snapshotID string,
	revisions map[string][]FolderStateRevision,
	claims map[string]map[string]string,
) ([]ReducedFolderState, map[string]verifiedFolderReference, int, error) {
	if len(revisions) == 0 || len(revisions) > maxFolderCount {
		return nil, nil, 0, ErrIncompleteSnapshot
	}
	folderIDs := sortedOfficialKeys(revisions)
	states := make([]ReducedFolderState, 0, len(folderIDs))
	leftOut := 0
	for _, folderID := range folderIDs {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		reduce := func(selected []FolderStateRevision, selectedClaims map[string]string) (ReducedFolderState, error) {
			snapshot := VerifiedFolderSnapshot{
				snapshotID: snapshotID, folderID: folderID,
				revisionCount: len(selected), operationClaims: selectedClaims,
			}
			snapshot.seal = snapshot.snapshotSeal()
			return ReduceFolder(repoDID, folderID, selected, snapshot)
		}
		state, kept, err := reduceReadable(revisions[folderID], claims[folderID], reduce, func(revision FolderStateRevision) revisionOrder {
			claim, _ := FolderOperationClaimRKey(repoDID, folderID, revision.Record.OperationID)
			return revisionOrder{claim: claim, rkey: revision.RKey, height: revision.Record.Revision, operation: revision.Record.OperationID}
		})
		leftOut += len(revisions[folderID]) + len(claims[folderID]) - 2*len(kept)
		if err == nil {
			states = append(states, state)
		}
	}
	// A folder without a readable history is gone for this version, so mail in
	// it shows in the Inbox.
	references := make(map[string]verifiedFolderReference, len(states))
	for folderID, folderClaims := range claims {
		if len(revisions[folderID]) == 0 {
			leftOut += len(folderClaims)
		}
		references[folderID] = verifiedFolderReference{stateDigest: digestBytes(nil), tombstone: true}
	}
	for folderID := range revisions {
		references[folderID] = verifiedFolderReference{stateDigest: digestBytes(nil), tombstone: true}
	}
	nameGenerations := make(map[string]map[uint64]struct{})
	for _, state := range states {
		if state.InitialName == "" {
			continue
		}
		name := foldFolderName(state.InitialName)
		if nameGenerations[name] == nil {
			nameGenerations[name] = make(map[uint64]struct{})
		}
		if _, duplicate := nameGenerations[name][state.InitialNameGeneration]; duplicate {
			return nil, nil, 0, ErrOperationCollision
		}
		nameGenerations[name][state.InitialNameGeneration] = struct{}{}
	}
	for _, generations := range nameGenerations {
		if len(generations) > maxFolderCount {
			return nil, nil, 0, ErrResourceLimit
		}
		for generation := uint64(1); generation <= uint64(len(generations)); generation++ {
			if _, exists := generations[generation]; !exists {
				leftOut++
				break
			}
		}
	}
	separateFolderNames(repoDID, states)
	stateDigests := make(map[string]string, len(states))
	for _, state := range states {
		stateDigests[state.FolderID] = state.StateDigest
	}
	setSnapshot := VerifiedFolderSetSnapshot{
		snapshotID: snapshotID, repoDID: repoDID, folderCount: len(states), stateDigests: stateDigests,
	}
	setSnapshot.seal = setSnapshot.snapshotSeal()
	if err := ValidateFolderSet(repoDID, states, setSnapshot); err != nil {
		return nil, nil, 0, err
	}
	for _, state := range states {
		references[state.FolderID] = verifiedFolderReference{stateDigest: state.StateDigest, tombstone: state.Tombstone}
	}
	return states, references, leftOut, nil
}

func reduceOfficialMessages(
	ctx context.Context,
	repoDID, snapshotID string,
	versions map[string]map[string]string,
	revisions map[string][]StateRevision,
	claims map[string]map[string]string,
	folders map[string]verifiedFolderReference,
) ([]ReducedState, map[string]struct{}, int, error) {
	// Each message binds the full folder set so live state cannot point at
	// an omitted or tombstoned folder. The work grows with messages times
	// folders, so bound that product as well as records and bytes.
	if len(folders) > 0 && len(revisions) > maxOfficialFolderMessageBindings/len(folders) {
		return nil, nil, 0, ErrResourceLimit
	}
	logicalIDs := sortedOfficialKeys(revisions)
	states := make([]ReducedState, 0, len(logicalIDs))
	referencedVersions := make(map[string]struct{})
	leftOut := 0
	for logicalID := range claims {
		if len(revisions[logicalID]) == 0 {
			leftOut += len(claims[logicalID])
		}
	}
	for _, logicalID := range logicalIDs {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		logicalVersions := cloneStringMap(versions[logicalID])
		reduce := func(selected []StateRevision, selectedClaims map[string]string) (ReducedState, error) {
			snapshot := VerifiedSnapshot{
				snapshotID: snapshotID, logicalMessageID: logicalID,
				revisionCount: len(selected), operationClaims: selectedClaims,
				versions: logicalVersions, folders: folders,
			}
			snapshot.seal = snapshot.snapshotSeal()
			return Reduce(repoDID, logicalID, selected, snapshot)
		}
		state, kept, err := reduceReadable(revisions[logicalID], claims[logicalID], reduce, func(revision StateRevision) revisionOrder {
			claim, _ := OperationClaimRKey(repoDID, logicalID, revision.Record.OperationID)
			return revisionOrder{claim: claim, rkey: revision.RKey, height: revision.Record.Revision, operation: revision.Record.OperationID}
		})
		leftOut += len(revisions[logicalID]) + len(claims[logicalID]) - 2*len(kept)
		if err != nil {
			continue
		}
		for _, revision := range kept {
			if revision.Record.Version != "" {
				referencedVersions[revision.Record.Version] = struct{}{}
			}
		}
		states = append(states, state)
	}
	return states, referencedVersions, leftOut, nil
}

func cloneStringMap(input map[string]string) map[string]string {
	result := make(map[string]string, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

func sortedOfficialKeys[V any](input map[string]V) []string {
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sortUTF8(keys)
	return keys
}

func decodeOfficialMessage(encoded []byte) (mailbox.MessageRecord, error) {
	jsonValue, node, err := officialRecordJSON(encoded)
	if err != nil {
		return mailbox.MessageRecord{}, err
	}
	if err := validateOfficialEncodedJSON(mailbox.MessageCollection, jsonValue); err != nil {
		return mailbox.MessageRecord{}, mailbox.ErrIntegrity
	}
	raw, err := node.LookupByString("raw")
	if err != nil || raw.Kind() != datamodel.Kind_Map {
		return mailbox.MessageRecord{}, mailbox.ErrIntegrity
	}
	ref, err := raw.LookupByString("ref")
	if err != nil || ref.Kind() != datamodel.Kind_Link {
		return mailbox.MessageRecord{}, mailbox.ErrIntegrity
	}
	var record mailbox.MessageRecord
	if err := decodeOfficialStrictJSON(jsonValue, &record); err != nil {
		return mailbox.MessageRecord{}, mailbox.ErrIntegrity
	}
	return record, nil
}

func decodeOfficialMessageRevision(encoded []byte) (RevisionRecord, error) {
	jsonValue, _, err := officialRecordJSON(encoded)
	if err != nil {
		return RevisionRecord{}, err
	}
	return DecodeRevisionRecord(jsonValue)
}

func decodeOfficialMessageClaim(encoded []byte) (OperationClaimRecord, error) {
	jsonValue, _, err := officialRecordJSON(encoded)
	if err != nil {
		return OperationClaimRecord{}, err
	}
	return DecodeOperationClaimRecord(jsonValue)
}

func decodeOfficialFolderRevision(encoded []byte) (FolderRevisionRecord, error) {
	jsonValue, _, err := officialRecordJSON(encoded)
	if err != nil {
		return FolderRevisionRecord{}, err
	}
	return DecodeFolderRevisionRecord(jsonValue)
}

func decodeOfficialFolderClaim(encoded []byte) (FolderOperationClaimRecord, error) {
	jsonValue, _, err := officialRecordJSON(encoded)
	if err != nil {
		return FolderOperationClaimRecord{}, err
	}
	return DecodeFolderOperationClaimRecord(jsonValue)
}

func officialRecordJSON(encoded []byte) ([]byte, datamodel.Node, error) {
	if len(encoded) == 0 || len(encoded) > maxRevisionRecordBytes {
		return nil, nil, ErrResourceLimit
	}
	builder := basicnode.Prototype.Any.NewBuilder()
	if err := (dagcbor.DecodeOptions{AllowLinks: true}).Decode(builder, bytes.NewReader(encoded)); err != nil {
		return nil, nil, ErrInvalidRevision
	}
	node := builder.Build()
	if node.Kind() != datamodel.Kind_Map {
		return nil, nil, ErrInvalidRevision
	}
	lexValue, err := officialNodeToLexJSON(node, 0)
	if err != nil {
		return nil, nil, err
	}
	jsonValue, err := json.Marshal(lexValue)
	if err != nil || len(jsonValue) > maxRevisionRecordBytes {
		return nil, nil, ErrResourceLimit
	}
	return jsonValue, node, nil
}

func officialNodeToLexJSON(node datamodel.Node, depth int) (any, error) {
	if node == nil || depth > 128 {
		return nil, ErrResourceLimit
	}
	switch node.Kind() {
	case datamodel.Kind_Map:
		result := make(map[string]any, node.Length())
		iterator := node.MapIterator()
		for !iterator.Done() {
			keyNode, valueNode, err := iterator.Next()
			if err != nil {
				return nil, ErrInvalidRevision
			}
			key, err := keyNode.AsString()
			if err != nil {
				return nil, ErrInvalidRevision
			}
			value, err := officialNodeToLexJSON(valueNode, depth+1)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		return result, nil
	case datamodel.Kind_List:
		result := make([]any, 0, node.Length())
		iterator := node.ListIterator()
		for !iterator.Done() {
			_, valueNode, err := iterator.Next()
			if err != nil {
				return nil, ErrInvalidRevision
			}
			value, err := officialNodeToLexJSON(valueNode, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case datamodel.Kind_Bool:
		return node.AsBool()
	case datamodel.Kind_Int:
		return node.AsInt()
	case datamodel.Kind_String:
		return node.AsString()
	case datamodel.Kind_Link:
		link, err := node.AsLink()
		if err != nil {
			return nil, ErrInvalidRevision
		}
		var linkCID cid.Cid
		switch value := link.(type) {
		case cidlink.Link:
			linkCID = value.Cid
		case *cidlink.Link:
			linkCID = value.Cid
		default:
			return nil, ErrInvalidRevision
		}
		if !linkCID.Defined() {
			return nil, ErrInvalidRevision
		}
		return map[string]string{"$link": linkCID.String()}, nil
	default:
		// None of the five mailbox record schemas admits null, floats, or
		// byte strings. Reject rather than allowing optional-null ambiguity.
		return nil, ErrInvalidRevision
	}
}

func decodeOfficialStrictJSON(encoded []byte, output any) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrInvalidRevision
	}
	return nil
}

func validateOfficialMessage(repoDID, rkey string, record mailbox.MessageRecord) error {
	if record.Type != mailbox.MessageCollection || !validSHA256Identifier(rkey) ||
		record.DeliveryFingerprint != rkey || !validSHA256Identifier(record.LogicalMessageID) ||
		record.LogicalMessageID != mailbox.LogicalMessageID(repoDID, record.SourceKey, rkey) ||
		record.Raw.Type != "blob" || record.Raw.MIMEType != mailbox.MessageMIMEType ||
		record.Raw.Size != record.Size || record.Size < 1 || record.Size > mailbox.MaxRawMessageBytes ||
		!validLowerHex(record.SHA256, sha256.Size) || !validText(record.InitialMailbox, 255) ||
		len(record.SourceKey) > 512 || !utf8.ValidString(record.SourceKey) ||
		!validOptionalText(record.SourceMessageID, 998) || !validOptionalText(record.InReplyTo, 998) ||
		len(record.References) > 100 {
		return mailbox.ErrIntegrity
	}
	for _, reference := range record.References {
		if !validOptionalText(reference, 998) || reference == "" {
			return mailbox.ErrIntegrity
		}
	}
	for _, value := range []string{record.DeliveredAt, record.MessageDate} {
		if value != "" {
			if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
				return mailbox.ErrIntegrity
			}
		}
	}
	blobCID, err := cid.Parse(record.Raw.Ref.Link)
	if err != nil {
		return mailbox.ErrIntegrity
	}
	prefix := blobCID.Prefix()
	if blobCID.Version() != 1 || prefix.Codec != cid.Raw ||
		prefix.MhType != multihash.SHA2_256 || prefix.MhLength != sha256.Size {
		return mailbox.ErrIntegrity
	}
	claimedHash, err := hex.DecodeString(record.SHA256)
	if err != nil {
		return mailbox.ErrIntegrity
	}
	decodedHash, err := multihash.Decode(blobCID.Hash())
	if err != nil || !bytes.Equal(decodedHash.Digest, claimedHash) {
		return mailbox.ErrIntegrity
	}
	return nil
}

func validLowerHex(value string, byteLength int) bool {
	if len(value) != byteLength*2 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == byteLength
}

func validOptionalText(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value) && !strings.ContainsAny(value, "\r\n\x00")
}
