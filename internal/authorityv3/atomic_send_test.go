package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

type sendWriter struct {
	*fakeOfficialWriter
	granted bool
}

func (w *sendWriter) SubmissionCollectionsGranted(context.Context) (bool, error) {
	return w.granted, nil
}

func TestClaimMessageRequiresUnchangedSentBlob(t *testing.T) {
	current := selectedMessageSnapshot()
	current.Folders[0].Role = "sent"
	current.Messages[0].blobCID = "verified"
	before := current.Messages[0]
	intent := submissionstate.IntentRecord{Fingerprint: before.Fingerprint, LogicalMessageID: before.LogicalMessageID}
	if !stillInSent(current, intent, before) {
		t.Fatal("unchanged Sent copy rejected")
	}
	current.Folders[0].Role = "archive"
	if stillInSent(current, intent, before) {
		t.Fatal("message moved out of Sent")
	}
	current.Folders[0].Role = "sent"
	current.States[0].DeletePending = true
	if stillInSent(current, intent, before) {
		t.Fatal("message pending deletion")
	}
	current.States[0].DeletePending = false
	current.Messages[0].blobCID = "replaced"
	if stillInSent(current, intent, before) {
		t.Fatal("different blob")
	}
}

func TestAtomicSend(t *testing.T) {
	after := selectedMessageSnapshot()
	target, message := after.Target, after.Messages[0]
	folder := &after.Folders[0]
	folder.Role, folder.Name = "sent", "Sent"
	folder.FolderID = standardFolderID(target.RepoDID, folder.Role)
	folder.StateDigest = folderStateDigest(*folder)
	state := &after.States[0]
	state.MailboxIDs = []string{folder.FolderID}
	state.Keywords = []string{"$seen"}
	state.StateDigest = messageStateDigest(*state)
	writer := &sendWriter{newFakeOfficialWriter(target), true}
	writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreisynthetic"}, MIMEType: mailbox.MessageMIMEType, Size: message.Size}
	reads := 0
	engine, err := newOfficialEngine(writer, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	omitIntent := false
	engine.readStoreSnapshot = func(context.Context, string) (Snapshot, error) {
		reads++
		snapshot := cloneOfficialEngineTestSnapshot(after)
		if len(writer.batches) == 0 {
			snapshot.Messages = nil
			snapshot.States = nil
		} else {
			for _, create := range writer.batches[0] {
				switch create.Collection {
				case mailbox.MessageStateRevisionCollection:
					st := &snapshot.States[0]
					st.Heads = []string{create.RKey}
					st.HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", st.Heads)
					st.StateDigest = messageStateDigest(*st)
				case submissionstate.IntentCollection:
					entries, err := submissionstate.ReduceInventory(target.RepoDID, []submissionstate.SourceRecord{{Collection: create.Collection, RKey: create.RKey, Value: create.Value}})
					if err != nil || len(entries) != 1 {
						t.Fatalf("submission: %v", err)
					}
					snapshot.submission = func(id string) (submissionstate.Submission, bool) {
						return entries[0], !omitIntent && id == entries[0].OperationID
					}
				}
			}
		}
		return snapshot, nil
	}
	handler := mustHandler(t, Config{Token: "test-token", SubmissionInboxToken: "inbox-token", SubmissionRelayToken: "relay-token", Target: target, Engine: engine})
	body, err := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	for _, optIn := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "/v3/capabilities", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set("Content-Type", "application/json")
		if optIn {
			req.Header.Set("X-Comail-Atomic-Send", "1")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		var caps capabilityResponse
		decodeResponse(t, response, &caps)
		if response.Code != 200 || caps.Capabilities.NativeAtomicSend != optIn {
			t.Fatalf("capability opt-in=%v: %s", optIn, response.Body)
		}
	}
	intent := SubmissionIntentInput{OperationID: "send-123", LogicalMessageID: message.LogicalMessageID, Fingerprint: message.Fingerprint, Sender: "alice@example.test", Recipients: []string{"bob@example.test"}}
	placement := Placement{SourceKey: message.SourceKey, MailboxIDs: state.MailboxIDs, Keywords: state.Keywords}
	send := func(token string) *httptest.ResponseRecorder {
		body, err := json.Marshal(storeRequest{
			Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID,
			Placement: placement, Message: protocolMessage{Raw: message.Raw}, Submission: &intent,
		})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/v3/messages/store", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer test-token")
		request.Header.Set("X-Comail-Submission-Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Comail-Store-Readback", "1")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, token := range []string{"", "test-token", "relay-token"} {
		if code := send(token).Code; code != http.StatusUnauthorized {
			t.Fatalf("wrong role: got %d", code)
		}
	}
	writer.granted = false
	if code := send("inbox-token").Code; code != 501 {
		t.Fatalf("missing grant: got %d", code)
	}
	writer.granted = true
	intent.Fingerprint = message.LogicalMessageID
	if code := send("inbox-token").Code; code != 409 {
		t.Fatalf("wrong fingerprint: got %d", code)
	}
	intent.Fingerprint = message.Fingerprint
	folder.Role = "drafts"
	if code := send("inbox-token").Code; code != 409 {
		t.Fatalf("wrong folder: got %d", code)
	}
	folder.Role = "sent"
	if writer.uploadCalls != 0 || len(writer.batches) != 0 {
		t.Fatal("invalid send wrote to the repository")
	}
	reads = 0
	checkSend := func() {
		response := send("inbox-token")
		var result storeResponse
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
			result.Readback == nil || !bytes.Equal(result.Readback.Message.Raw, message.Raw) ||
			result.Submission == nil || result.Submission.OperationID != intent.OperationID || result.Submission.Status != "queued" {
			t.Fatalf("send: %d %s", response.Code, response.Body)
		}
	}
	writer.afterCommitErr = io.ErrUnexpectedEOF
	if code := send("inbox-token").Code; code != http.StatusBadGateway {
		t.Fatalf("lost commit reply: got %d", code)
	}
	checkSend()
	if reads != 2 || len(writer.batches) != 1 || len(writer.batches[0]) != 4 {
		t.Fatalf("reads=%d batches=%v", reads, writer.batchSizes())
	}

	checkSend()
	state.Keywords = nil
	if code := send("inbox-token").Code; code != http.StatusConflict {
		t.Fatalf("retry after marking unread: got %d", code)
	}
	state.Keywords = placement.Keywords
	omitIntent = true
	if code := send("inbox-token").Code; code != 409 {
		t.Fatalf("missing intent: got %d", code)
	}
	omitIntent = false
	intent.Recipients = []string{"carol@example.test"}
	if code := send("inbox-token").Code; code != 409 {
		t.Fatalf("changed recipients: got %d", code)
	}
	if len(writer.batches) != 1 || writer.uploadCalls != 1 {
		t.Fatal("retry wrote the message again")
	}
}
