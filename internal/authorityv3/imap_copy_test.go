package authorityv3

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestIMAPCopyRejectsOversizedBatchBeforeWriter(t *testing.T) {
	target := testTarget()
	input := imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy-1", SnapshotID: "sha256-" + strings.Repeat("a", 64), SourceFolderID: "folder-" + strings.Repeat("b", 64), SourceUIDValidity: 1, DestinationFolderID: "folder-" + strings.Repeat("c", 64)}
	for i := 0; i < 50; i++ {
		input.Items = append(input.Items, imapCopyItem{UID: uint32(i + 1), LogicalMessageID: fmt.Sprintf("sha256-%064x", i+1), Version: "sha256-" + strings.Repeat("e", 64)})
	}
	if !validIMAPCopy(imapCopyRequest{Version: input.Version, Target: input.Target, OperationID: input.OperationID, SnapshotID: input.SnapshotID, SourceFolderID: input.SourceFolderID, SourceUIDValidity: input.SourceUIDValidity, DestinationFolderID: input.DestinationFolderID, Items: input.Items[:49]}) {
		t.Fatal("49 valid messages must fit")
	}
	engine := &fakeEngine{capabilities: fullCapabilities(target)}
	engine.capabilities.NativeIMAPMailbox = true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	response := performRequest(t, handler, "/v3/imap/copy", input, "relay-secret")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("oversized COPY status=%d body=%s", response.Code, response.Body.String())
	}
}

type blockingCopyWriter struct {
	*fakeOfficialWriter
	started chan struct{}
	release chan struct{}
}

func (*blockingCopyWriter) IMAPCollectionsGranted(context.Context) (bool, error) { return true, nil }
func (w *blockingCopyWriter) ReadSourceAuthenticatedRepository(context.Context) (*officialspaces.SourceAuthenticatedRepository, error) {
	close(w.started)
	<-w.release
	return nil, errors.New("test source unavailable")
}

func TestIMAPCopySerializesFolderDeletion(t *testing.T) {
	target := testTarget()
	w := &blockingCopyWriter{fakeOfficialWriter: newFakeOfficialWriter(target), started: make(chan struct{}), release: make(chan struct{})}
	folderRead := make(chan struct{})
	engine := &OfficialEngine{target: target, client: w, readSnapshot: func(context.Context) (Snapshot, error) {
		close(folderRead)
		return Snapshot{}, errors.New("test snapshot unavailable")
	}}
	input := imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy", SnapshotID: "sha256-" + strings.Repeat("a", 64), SourceFolderID: "folder-" + strings.Repeat("b", 64), SourceUIDValidity: 1, DestinationFolderID: "folder-" + strings.Repeat("c", 64), Items: []imapCopyItem{{UID: 1, LogicalMessageID: "sha256-" + strings.Repeat("d", 64), Version: "sha256-" + strings.Repeat("e", 64)}}}
	copyDone := make(chan struct{})
	go func() { defer close(copyDone); _, _ = engine.CopyIMAP(t.Context(), input) }()
	<-w.started
	heads := []string{}
	mutation := FolderMutation{FolderID: input.DestinationFolderID, OperationID: "delete", SnapshotID: input.SnapshotID, ExpectedHeads: heads, ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", heads), ExpectedStateDigest: "sha256-" + strings.Repeat("f", 64), ExpectedHeight: 1, ExpectedRevisionCount: 1, Tombstone: true}
	deleteDone := make(chan struct{})
	go func() { defer close(deleteDone); _, _ = engine.AppendFolder(t.Context(), mutation) }()
	select {
	case <-folderRead:
		t.Fatal("folder deletion read while COPY held the write lock")
	case <-deleteDone:
		t.Fatal("folder deletion returned before COPY released the write lock")
	case <-time.After(50 * time.Millisecond):
	}
	close(w.release)
	<-copyDone
	<-deleteDone
	select {
	case <-folderRead:
	default:
		t.Fatal("folder deletion never reached its snapshot read")
	}
}

func TestIMAPCopyDigestBindsSourceUIDAndDestination(t *testing.T) {
	input := imapCopyRequest{Target: testTarget(), OperationID: "copy", SnapshotID: "sha256-" + strings.Repeat("a", 64), SourceFolderID: "folder-" + strings.Repeat("b", 64), SourceUIDValidity: 1, DestinationFolderID: "folder-" + strings.Repeat("c", 64), Items: []imapCopyItem{{UID: 1, LogicalMessageID: "sha256-" + strings.Repeat("d", 64), Version: "sha256-" + strings.Repeat("e", 64)}}}
	original := imapCopyDigest(input)
	for name, change := range map[string]func(*imapCopyRequest){
		"operation":           func(v *imapCopyRequest) { v.OperationID += "x" },
		"snapshot":            func(v *imapCopyRequest) { v.SnapshotID += "x" },
		"source folder":       func(v *imapCopyRequest) { v.SourceFolderID += "x" },
		"source UID validity": func(v *imapCopyRequest) { v.SourceUIDValidity++ },
		"destination":         func(v *imapCopyRequest) { v.DestinationFolderID += "x" },
		"source UID":          func(v *imapCopyRequest) { v.Items[0].UID++ },
		"logical ID":          func(v *imapCopyRequest) { v.Items[0].LogicalMessageID += "x" },
		"version":             func(v *imapCopyRequest) { v.Items[0].Version += "x" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			changed.Items = append([]imapCopyItem(nil), input.Items...)
			change(&changed)
			if imapCopyDigest(changed) == original {
				t.Fatal("changed input retained its digest")
			}
		})
	}
}

type fixtureCopyEngine struct {
	*fakeEngine
	got imapCopyRequest
}

func (engine *fixtureCopyEngine) CopyIMAP(_ context.Context, input imapCopyRequest) (imapCopyResult, error) {
	engine.got = input
	return imapCopyResult{UIDValidity: 7, Items: []imapCopyResultItem{{SourceUID: input.Items[0].UID, DestinationUID: 12, LogicalMessageID: "sha256-" + strings.Repeat("f", 64)}}}, nil
}

func TestIMAPCopyHTTPReturnsDestinationIdentity(t *testing.T) {
	target := testTarget()
	caps := fullCapabilities(target)
	caps.NativeIMAPMailbox = true
	engine := &fixtureCopyEngine{fakeEngine: &fakeEngine{capabilities: caps}}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	input := imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy-http", SnapshotID: "sha256-" + strings.Repeat("a", 64), SourceFolderID: "folder-" + strings.Repeat("b", 64), SourceUIDValidity: 2, DestinationFolderID: "folder-" + strings.Repeat("c", 64), Items: []imapCopyItem{{UID: 3, LogicalMessageID: "sha256-" + strings.Repeat("d", 64), Version: "sha256-" + strings.Repeat("e", 64)}}}
	response := performRequest(t, handler, "/v3/imap/copy", input, "relay-secret")
	if response.Code != http.StatusOK {
		t.Fatalf("COPY status %d: %s", response.Code, response.Body.String())
	}
	var result imapCopyResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if engine.got.OperationID != input.OperationID || engine.got.Items[0] != input.Items[0] || result.UIDValidity != 7 || len(result.Items) != 1 || result.Items[0].SourceUID != 3 || result.Items[0].DestinationUID != 12 || result.Items[0].LogicalMessageID != "sha256-"+strings.Repeat("f", 64) {
		t.Fatalf("COPY request/result mismatch: %+v %+v", engine.got, result)
	}
}
