package mailboxstate

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestCachedSourceStateRoundTrip(t *testing.T) {
	withHotMailboxes(t, 0)
	state, err := reduceOfficialSpacesInventory(t.Context(), validOfficialInventory(t))
	if err != nil {
		t.Fatal(err)
	}
	state.messageStates[0].MembershipEpochs = map[string]string{"folder": "epoch"}
	state.folders[0].InitialName = "reserved"
	state.folders[0].InitialNameGeneration = 7
	state.seal = state.snapshotSeal()
	cached, err := cacheSourceState(state)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := cached.expand()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(state, restored) {
		t.Fatal("compact state lost sealed metadata")
	}
	cached.data[0] ^= 1
	if _, err := cached.expand(); err == nil {
		t.Fatal("mutated cache accepted")
	}
}

func TestCachedSourceStateRejectsResealedChangedMetadata(t *testing.T) {
	state, err := reduceOfficialSpacesInventory(t.Context(), validOfficialInventory(t))
	if err != nil {
		t.Fatal(err)
	}
	// Re-encoding must not replace the original reduction seal.
	value := encodedSourceState{Target: state.target, Revision: state.revision, SnapshotID: state.snapshotID, CommitCID: state.commitCID, IndexCID: state.indexCID, Messages: state.messages, MessageStates: state.messageStates, Folders: state.folders, Submissions: state.submissions, IMAPIdentities: state.imapIdentities, Seal: state.seal}
	for _, message := range state.messageStates {
		value.MembershipEpochs = append(value.MembershipEpochs, message.MembershipEpochs)
	}
	for _, folder := range state.folders {
		value.FolderReservations = append(value.FolderReservations, cachedFolderReservation{folder.InitialName, folder.InitialNameGeneration})
	}
	value.Messages[0].Record.SourceKey = "tampered"
	var data bytes.Buffer
	writer, err := flate.NewWriter(&data, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	cached := &cachedSourceState{data: data.Bytes(), seal: sha256.Sum256(data.Bytes())}
	if _, err := cached.expand(); err == nil {
		t.Fatal("original reduction seal ignored")
	}
}

func TestCachedSourceStateRetainedBytes(t *testing.T) {
	var state *cachedSourceState
	if state.RetainedBytes() != 0 {
		t.Fatal("nil state charged")
	}
	state = &cachedSourceState{data: make([]byte, 1, 4096)}
	if state.RetainedBytes() != 5120 {
		t.Fatal("backing capacity not charged")
	}
}

func TestCachedSourceStateFormatsRedacted(t *testing.T) {
	state := &cachedSourceState{data: []byte("private metadata")}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if value := fmt.Sprintf(format, state); !strings.Contains(value, "redacted") || strings.Contains(value, "private") {
			t.Fatal("cache formatting exposed metadata")
		}
	}
}

func TestReducedSourceSealEscapedMetadata(t *testing.T) {
	state, err := reduceOfficialSpacesInventory(t.Context(), validOfficialInventory(t))
	if err != nil {
		t.Fatal(err)
	}
	state.messages[0].Record.SourceKey = "<mail>&\u2028\n"
	state.messageStates[0].Keywords = []string{}
	state.messageStates[0].MembershipEpochs = map[string]string{"<folder>": "epoch&"}
	state.folders[0].InitialName = "<name>\u2029"
	seal := state.snapshotSeal()
	if got := fmt.Sprintf("%x", seal); got != "f7c12f5c58877eaf656b1be1686d19d50fd84e85b80633d97f4a1adfe497730f" {
		t.Fatalf("seal encoding changed: %s", got)
	}
}
