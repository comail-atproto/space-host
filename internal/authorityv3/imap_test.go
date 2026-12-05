package authorityv3

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/imapstore"
	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestIMAPCanReadDeletedMailUntilExpunge(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	snapshot.States[0].DeletePending = true
	snapshot.States[0].StateDigest = messageStateDigest(snapshot.States[0])
	engine := &OfficialEngine{target: target, readStoreSnapshot: func(context.Context, string) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(snapshot), nil }}
	engine.imapMailbox = func(context.Context, string) (imapstore.MailboxView, error) {
		t.Fatal("body read fetched the UID view")
		return imapstore.MailboxView{}, nil
	}
	state := snapshot.States[0]
	if _, err := engine.ReadMessage(t.Context(), state.LogicalMessageID, state.Version); !errors.Is(err, ErrConflict) {
		t.Fatal("ordinary native read exposed deleted mail")
	}
	read, err := engine.ReadIMAPMessage(t.Context(), state.LogicalMessageID, state.Version)
	defer clear(read.Message.Raw)
	if err != nil || !read.State.DeletePending || !bytes.Equal(read.Message.Raw, snapshot.Messages[0].Raw) {
		t.Fatalf("IMAP lost mail before expunge: %v", err)
	}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	input := messageReadRequest{Version: ProtocolVersion, Target: target, LogicalMessageID: state.LogicalMessageID, Fingerprint: state.Version}
	response := performRequest(t, handler, "/v3/imap/messages/read", input, "relay-secret")
	var result messageReadResponse
	decodeResponse(t, response, &result)
	defer clear(result.Result.Message.Raw)
	if response.Code != http.StatusOK || !bytes.Equal(result.Result.Message.Raw, snapshot.Messages[0].Raw) || !result.Result.State.DeletePending {
		t.Fatal("IMAP body route did not preserve the deleted message")
	}
	if response := performRequest(t, handler, "/v3/messages/read", input, "relay-secret"); response.Code != http.StatusConflict {
		t.Fatal("ordinary body route exposed the deleted message")
	}
	snapshot.States[0].Tombstone = true
	snapshot.States[0].StateDigest = messageStateDigest(snapshot.States[0])
	if _, err := engine.ReadIMAPMessage(t.Context(), state.LogicalMessageID, state.Version); !errors.Is(err, ErrConflict) {
		t.Fatal("IMAP exposed expunged mail")
	}
}

func TestIMAPMailboxRouteBindsTheTargetAndRejectsInvalidViews(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	folderID := snapshot.States[0].MailboxIDs[0]
	var folder FolderState
	for _, candidate := range snapshot.Folders {
		if candidate.FolderID == folderID {
			folder = candidate
		}
	}
	view := imapstore.MailboxView{SnapshotID: snapshot.SnapshotID, Folder: mailboxstate.ReducedFolderState(folder), UIDValidity: 1, UIDNext: 2,
		Messages: []imapstore.Message{{UID: 1, State: mailboxstate.ReducedState(snapshot.States[0])}}}
	engine := &imapTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}, view: view}
	engine.capabilities.NativeIMAPMailbox = true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	input := imapMailboxRequest{Version: ProtocolVersion, Target: target, FolderID: folderID, Limit: 100}
	if response := performRequest(t, handler, "/v3/imap/mailbox", input, "wrong"); response.Code != http.StatusUnauthorized || engine.calls != 0 {
		t.Fatal("unauthorized request reached the adapter")
	}
	wrong := input
	wrong.Target.RepoDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	if response := performRequest(t, handler, "/v3/imap/mailbox", wrong, "relay-secret"); response.Code != http.StatusBadRequest || engine.calls != 0 {
		t.Fatal("wrong mailbox target reached the adapter")
	}
	response := performRequest(t, handler, "/v3/imap/mailbox", input, "relay-secret")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"uidValidity":1`) || engine.calls != 1 {
		t.Fatalf("valid view: %d %s", response.Code, response.Body.String())
	}
	engine.view.Messages[0].UID = 2
	if response := performRequest(t, handler, "/v3/imap/mailbox", input, "relay-secret"); response.Code != http.StatusBadGateway {
		t.Fatalf("UID beyond UIDNEXT accepted: %d", response.Code)
	}
	engine.err = imapstore.ErrIMAPGrantMissing
	response = performRequest(t, handler, "/v3/imap/mailbox", input, "relay-secret")
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "ReauthorizationRequired") {
		t.Fatalf("missing consent: %d %s", response.Code, response.Body.String())
	}
}

func TestIMAPMailboxPagesStayBoundToOneSnapshot(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	state := snapshot.States[0]
	var folder FolderState
	for _, candidate := range snapshot.Folders {
		if candidate.FolderID == state.MailboxIDs[0] {
			folder = candidate
		}
	}
	second := state
	second.LogicalMessageID = "sha256-" + strings.Repeat("a", 64)
	second.StateDigest = messageStateDigest(second)
	view := imapstore.MailboxView{SnapshotID: snapshot.SnapshotID, Folder: mailboxstate.ReducedFolderState(folder), UIDValidity: 1, UIDNext: 3,
		Messages: []imapstore.Message{{UID: 1, State: mailboxstate.ReducedState(state)}, {UID: 2, State: mailboxstate.ReducedState(second)}}}
	engine := &imapTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}, view: view}
	engine.capabilities.NativeIMAPMailbox = true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	input := imapMailboxRequest{Version: ProtocolVersion, Target: target, FolderID: folder.FolderID, Limit: 1}
	response := performRequest(t, handler, "/v3/imap/mailbox", input, "relay-secret")
	var first imapMailboxResponse
	decodeResponse(t, response, &first)
	if response.Code != http.StatusOK || first.Total != 2 || first.NextAfterUID != 1 || len(first.Mailbox.Messages) != 1 || first.Mailbox.Messages[0].UID != 1 {
		t.Fatalf("first page: %d %s", response.Code, response.Body.String())
	}
	input.AfterUID = first.NextAfterUID
	input.SnapshotID = first.Mailbox.SnapshotID
	response = performRequest(t, handler, "/v3/imap/mailbox", input, "relay-secret")
	var last imapMailboxResponse
	decodeResponse(t, response, &last)
	if response.Code != http.StatusOK || last.NextAfterUID != 0 || len(last.Mailbox.Messages) != 1 || last.Mailbox.Messages[0].UID != 2 {
		t.Fatal("last page lost UID2")
	}
	input.SnapshotID = "sha256-" + strings.Repeat("f", 64)
	if response := performRequest(t, handler, "/v3/imap/mailbox", input, "relay-secret"); response.Code != http.StatusConflict {
		t.Fatal("stale snapshot accepted")
	}
	input.SnapshotID = ""
	if response := performRequest(t, handler, "/v3/imap/mailbox", input, "relay-secret"); response.Code != http.StatusBadRequest {
		t.Fatal("cursor without a snapshot accepted")
	}
}

func TestIMAPSubscriptionRoutesRequireOptInAndReturnDurableMetadata(t *testing.T) {
	target, _ := validLimitSnapshot()
	engine := &imapSubscriptionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}}
	engine.names = []imapuid.Subscription{{MailboxName: "Archive", Subscribed: true}}
	engine.receipt = imapuid.SubscriptionOperation{OperationID: "subscribe-01", Sequence: 7, MailboxName: "INBOX", Subscribed: true}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})

	read := imapSubscriptionsRequest{Version: ProtocolVersion, Target: target}
	if response := performRequest(t, handler, "/v3/imap/subscriptions/read", read, "wrong"); response.Code != http.StatusUnauthorized || engine.readCalls != 0 {
		t.Fatal("unauthorized subscription read reached the engine")
	}
	if response := performRequest(t, handler, "/v3/imap/subscriptions/read", read, "relay-secret"); response.Code != http.StatusNotImplemented || engine.readCalls != 0 {
		t.Fatal("subscription read bypassed opt-in capability")
	}
	active := true
	set := imapSubscriptionSetRequest{Version: ProtocolVersion, Target: target, OperationID: "subscribe-01", MailboxName: "inbox", Subscribed: &active}
	if response := performRequest(t, handler, "/v3/imap/subscriptions/set", set, "relay-secret"); response.Code != http.StatusNotImplemented || engine.setCalls != 0 {
		t.Fatal("subscription write bypassed opt-in capability")
	}
	engine.capabilities.NativeIMAPMailbox = true
	response := performRequest(t, handler, "/v3/imap/subscriptions/read", read, "relay-secret")
	var listed imapSubscriptionsResponse
	decodeResponse(t, response, &listed)
	if response.Code != http.StatusOK || len(listed.Subscriptions) != 1 || listed.Subscriptions[0].MailboxName != "Archive" || strings.Contains(response.Body.String(), `"subscribed"`) {
		t.Fatalf("subscription read status=%d response=%+v", response.Code, listed)
	}
	engine.readErr = imapstore.ErrIMAPGrantMissing
	if response := performRequest(t, handler, "/v3/imap/subscriptions/read", read, "relay-secret"); response.Code != http.StatusConflict {
		t.Fatalf("read without exact grant status=%d", response.Code)
	}
	engine.readErr = nil
	engine.names = []imapuid.Subscription{{MailboxName: "Archive", Subscribed: true}, {MailboxName: "Archive", Subscribed: true}}
	if response := performRequest(t, handler, "/v3/imap/subscriptions/read", read, "relay-secret"); response.Code != http.StatusBadGateway {
		t.Fatalf("duplicate subscription names status=%d", response.Code)
	}
	engine.names = []imapuid.Subscription{{MailboxName: "Archive", Subscribed: true}}

	response = performRequest(t, handler, "/v3/imap/subscriptions/set", set, "relay-secret")
	var stored imapSubscriptionSetResponse
	decodeResponse(t, response, &stored)
	if response.Code != http.StatusOK || stored.OperationID != set.OperationID || stored.Sequence != 7 || stored.MailboxName != "INBOX" || !stored.Subscribed || engine.setCalls != 1 {
		t.Fatalf("subscription set status=%d response=%+v calls=%d", response.Code, stored, engine.setCalls)
	}
	set.Target.RepoDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	if response := performRequest(t, handler, "/v3/imap/subscriptions/set", set, "relay-secret"); response.Code != http.StatusBadRequest || engine.setCalls != 1 {
		t.Fatal("wrong target reached subscription writer")
	}
	set.Target = target
	engine.setErr = imapstore.ErrIMAPGrantMissing
	if response := performRequest(t, handler, "/v3/imap/subscriptions/set", set, "relay-secret"); response.Code != http.StatusConflict {
		t.Fatalf("missing grant status=%d body=%s", response.Code, response.Body.String())
	}
	engine.setErr = imapuid.ErrOperationReplay
	if response := performRequest(t, handler, "/v3/imap/subscriptions/set", set, "relay-secret"); response.Code != http.StatusConflict {
		t.Fatalf("changed operation status=%d body=%s", response.Code, response.Body.String())
	}
	set.Subscribed = nil
	if response := performRequest(t, handler, "/v3/imap/subscriptions/set", set, "relay-secret"); response.Code != http.StatusBadRequest || engine.setCalls != 3 {
		t.Fatal("omitted subscription value was treated as unsubscribe")
	}
}

type imapSubscriptionTestEngine struct {
	*fakeEngine
	names     []imapuid.Subscription
	receipt   imapuid.SubscriptionOperation
	readErr   error
	setErr    error
	readCalls int
	setCalls  int
}

func (engine *imapSubscriptionTestEngine) ReadIMAPSubscriptions(context.Context) ([]imapuid.Subscription, error) {
	engine.readCalls++
	return engine.names, engine.readErr
}

func (engine *imapSubscriptionTestEngine) SetIMAPSubscription(_ context.Context, operationID, mailboxName string, subscribed bool) (imapuid.SubscriptionOperation, error) {
	engine.setCalls++
	if engine.setErr != nil {
		return imapuid.SubscriptionOperation{}, engine.setErr
	}
	return engine.receipt, nil
}

type imapTestEngine struct {
	*fakeEngine
	view  imapstore.MailboxView
	err   error
	calls int
}

func (engine *imapTestEngine) IMAPMailbox(context.Context, string) (imapstore.MailboxView, error) {
	engine.calls++
	return engine.view, engine.err
}

func TestSubscriptionRouteReportsReaderCompatibilityRefusal(t *testing.T) {
	target, _ := validLimitSnapshot()
	engine := &imapSubscriptionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}, setErr: officialspaces.ErrReaderCompatibilityRequired}
	engine.capabilities.NativeIMAPMailbox = true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	active := true
	input := imapSubscriptionSetRequest{Version: ProtocolVersion, Target: target, OperationID: "subscribe-01", MailboxName: "Projects", Subscribed: &active}
	response := performRequest(t, handler, "/v3/imap/subscriptions/set", input, "relay-secret")
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"ReaderCompatibilityRequired"`) {
		t.Fatalf("reader compatibility refusal: status=%d body=%s", response.Code, response.Body.String())
	}
}
