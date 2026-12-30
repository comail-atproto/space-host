package mailboxstate

import (
	"bytes"
	"compress/flate"
	"container/list"
	"crypto/sha256"
	"encoding/json"
	"io"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

// The expanded state duplicates source records and repeats many identifiers.
// Keep only its compressed, sealed encoding in the snapshot entry. Requests
// expand private handles without rerunning record validation or reduction.
type cachedSourceState struct {
	data []byte
	seal [sha256.Size]byte
	// unpacked is the JSON size before compression, an estimate of the
	// memory an unpacked copy holds.
	unpacked int
	// Guarded by hotMailboxes.mu.
	hot       *ReducedSourceState
	hotEntry  *list.Element
	discarded bool
}

// DiscardDerivedCopies drops the unpacked copy when the snapshot cache entry
// lets go of this reduction, so the copy never outlives the entry.
func (state *cachedSourceState) DiscardDerivedCopies() { hotMailboxes.discard(state) }

func (*cachedSourceState) String() string         { return "mailboxstate.cachedSourceState(redacted)" }
func (state *cachedSourceState) GoString() string { return state.String() }

// Preserve the private fields omitted by the public JSON representations.
type encodedSourceState struct {
	Target                                    officialspaces.Target
	Revision, SnapshotID, CommitCID, IndexCID string
	Messages                                  []MessageVersion
	MessageStates                             []ReducedState
	Folders                                   []ReducedFolderState
	Submissions                               []submissionstate.Submission
	IMAPIdentities                            []imapuid.Record
	MembershipEpochs                          []map[string]string
	FolderReservations                        []cachedFolderReservation
	Seal                                      [sha256.Size]byte
}

type cachedFolderReservation struct {
	Name       string
	Generation uint64
}

func cacheSourceState(state *ReducedSourceState) (*cachedSourceState, error) {
	if state.ValidateSeal() != nil {
		return nil, ErrSourceReduction
	}
	value := encodedSourceState{Target: state.target, Revision: state.revision, SnapshotID: state.snapshotID, CommitCID: state.commitCID, IndexCID: state.indexCID, Messages: state.messages, MessageStates: state.messageStates, Folders: state.folders, Submissions: state.submissions, IMAPIdentities: state.imapIdentities, Seal: state.seal}
	for _, message := range state.messageStates {
		value.MembershipEpochs = append(value.MembershipEpochs, message.MembershipEpochs)
	}
	for _, folder := range state.folders {
		value.FolderReservations = append(value.FolderReservations, cachedFolderReservation{folder.InitialName, folder.InitialNameGeneration})
	}
	var data bytes.Buffer
	writer, err := flate.NewWriter(&data, flate.BestSpeed)
	if err != nil {
		return nil, ErrSourceReduction
	}
	counted := &countingWriter{writer: writer}
	if err := json.NewEncoder(counted).Encode(value); err != nil {
		_ = writer.Close()
		return nil, ErrSourceReduction
	}
	if writer.Close() != nil {
		return nil, ErrSourceReduction
	}
	result := &cachedSourceState{data: bytes.Clone(data.Bytes()), unpacked: counted.written}
	result.seal = sha256.Sum256(result.data)
	return result, nil
}

type countingWriter struct {
	writer  io.Writer
	written int
}

func (counter *countingWriter) Write(data []byte) (int, error) {
	n, err := counter.writer.Write(data)
	counter.written += n
	return n, err
}

func (state *cachedSourceState) RetainedBytes() int {
	if state == nil {
		return 0
	}
	return 1024 + cap(state.data)
}

func (state *cachedSourceState) ValidateSeal() error {
	if state == nil || len(state.data) == 0 || sha256.Sum256(state.data) != state.seal {
		return ErrSourceReduction
	}
	return nil
}

func (state *cachedSourceState) expand() (*ReducedSourceState, error) {
	// Check before decoding: the bytes come only from our sealed in-memory
	// encoder. There is no import or wire-input path for this representation.
	if state.ValidateSeal() != nil {
		return nil, ErrSourceReduction
	}
	if hot := hotMailboxes.get(state); hot != nil {
		if clone := cloneHotMailbox(hot); clone.ValidateSeal() == nil {
			return clone, nil
		}
		hotMailboxes.drop(state, hot)
	}
	reader := flate.NewReader(bytes.NewReader(state.data))
	defer reader.Close()
	var value encodedSourceState
	decoder := json.NewDecoder(reader)
	if decoder.Decode(&value) != nil {
		return nil, ErrSourceReduction
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, ErrSourceReduction
	}
	if len(value.MessageStates) != len(value.MembershipEpochs) || len(value.Folders) != len(value.FolderReservations) {
		return nil, ErrSourceReduction
	}
	for i := range value.MessageStates {
		value.MessageStates[i].MembershipEpochs = value.MembershipEpochs[i]
	}
	for i := range value.Folders {
		value.Folders[i].InitialName = value.FolderReservations[i].Name
		value.Folders[i].InitialNameGeneration = value.FolderReservations[i].Generation
	}
	result := &ReducedSourceState{target: value.Target, revision: value.Revision, snapshotID: value.SnapshotID, commitCID: value.CommitCID, indexCID: value.IndexCID, messages: value.Messages, messageStates: value.MessageStates, folders: value.Folders, submissions: value.Submissions, imapIdentities: value.IMAPIdentities, seal: value.Seal}
	if result.ValidateSeal() != nil {
		return nil, ErrSourceReduction
	}
	hotMailboxes.put(state, cloneHotMailbox(result))
	return result, nil
}
