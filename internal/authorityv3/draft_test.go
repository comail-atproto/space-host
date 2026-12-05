package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestMessageVersionDoesNotExposeInternalDeliveryTime(t *testing.T) {
	value, err := json.Marshal(MessageVersion{DeliveredAt: "2030-03-01T10:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(value, []byte("deliveredAt")) {
		t.Fatalf("internal timestamp exposed in wire response: %s", value)
	}
}

func TestReplaceDraftRejectsNonDraftBeforeUpload(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("Subject: updated\r\n\r\nbody")
	key := "draft-source"
	fingerprint := sourceFingerprint(target.RepoDID, key, raw)
	logical := mailbox.LogicalMessageID(target.RepoDID, key, fingerprint)
	current := testEngineSnapshot(target, "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	current.Messages = []MessageVersion{{RKey: fingerprint, LogicalMessageID: logical, SourceKey: key, Raw: raw}}
	current.States = []MessageState{{LogicalMessageID: logical, SnapshotID: current.SnapshotID, Version: fingerprint, Heads: []string{"state-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, HeadsDigest: "sha256-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", StateDigest: "sha256-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", Height: 1, RevisionCount: 1}}
	current.States[0].HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", current.States[0].Heads)
	folder := "folder-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	current.Folders = []FolderState{{FolderID: folder}}
	current.States[0].MailboxIDs = []string{folder}
	state := current.States[0]
	mutation := StateMutation{SnapshotID: current.SnapshotID, LogicalMessageID: logical, OperationID: "replace", ExpectedHeads: state.Heads, ExpectedHeadsDigest: state.HeadsDigest, ExpectedStateDigest: state.StateDigest, ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: fingerprint, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}}
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(current), nil })
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = engine.ReplaceDraft(t.Context(), DraftInput{RecipientDID: target.RepoDID, SourceKey: key, Raw: raw, Mutation: mutation})
	if !errors.Is(err, ErrConflict) || len(writer.batches) != 0 {
		t.Fatalf("err=%v batches=%v", err, writer.batchSizes())
	}
}

func TestDraftCapabilityNegotiation(t *testing.T) {
	target := testOfficialEngineTarget()
	caps := fullCapabilities(target)
	caps.NativeMessageCreate, caps.NativeDraftReplace = true, true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: &fakeEngine{capabilities: caps}})
	body, _ := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	for _, tc := range []struct{ mail, draft bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		request := httptest.NewRequest(http.MethodPost, "/v3/capabilities", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer relay-secret")
		request.Header.Set("Content-Type", "application/json")
		if tc.mail {
			request.Header.Set("X-Comail-Native-Mail", "1")
		}
		if tc.draft {
			request.Header.Set("X-Comail-Native-Drafts", "1")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		var result struct {
			Capabilities map[string]any `json:"capabilities"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		_, mail := result.Capabilities["nativeMessageCreate"]
		_, draft := result.Capabilities["nativeDraftReplace"]
		if response.Code != 200 || mail != tc.mail || draft != tc.draft {
			t.Fatalf("request=%+v status=%d result=%v", tc, response.Code, result.Capabilities)
		}
	}
}

func TestReplaceDraftAtomicReplayAndConflicts(t *testing.T) {
	for _, tc := range []struct{ name, timestamp string }{{"unknown", ""}, {"known", "2030-03-01T10:00:00Z"}} {
		t.Run(tc.name, func(t *testing.T) { testReplaceDraftAtomicReplay(t, tc.timestamp) })
	}
}

func TestReplaceDraftRetriesAfterCommittedBatchReplyLoss(t *testing.T) {
	target := testOfficialEngineTarget()
	key := "native:draft"
	oldRaw := []byte("Subject: old\r\n\r\nold")
	raw := []byte("Subject: new\r\n\r\nnew")
	oldVersion := sourceFingerprint(target.RepoDID, key, oldRaw)
	version := sourceFingerprint(target.RepoDID, key, raw)
	logical := mailbox.LogicalMessageID(target.RepoDID, key, version)
	folder := "folder-" + strings.Repeat("a", 64)
	before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	before.Folders = []FolderState{{FolderID: folder, Name: "Drafts"}}
	before.Messages = []MessageVersion{{RKey: oldVersion, LogicalMessageID: logical, SourceKey: key, Raw: oldRaw}}
	before.States = []MessageState{{LogicalMessageID: logical, SnapshotID: before.SnapshotID, Version: oldVersion, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}, Heads: []string{"state-" + strings.Repeat("2", 64)}, StateDigest: "sha256-" + strings.Repeat("3", 64), Height: 1, RevisionCount: 1}}
	before.States[0].HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", before.States[0].Heads)
	state := before.States[0]
	mutation := StateMutation{SnapshotID: before.SnapshotID, LogicalMessageID: logical, OperationID: "save-after-reply-loss", ExpectedHeads: state.Heads, ExpectedHeadsDigest: state.HeadsDigest, ExpectedStateDigest: state.StateDigest, ExpectedHeight: state.Height, ExpectedRevisionCount: state.RevisionCount, Version: version, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}}
	input := DraftInput{RecipientDID: target.RepoDID, SourceKey: key, Raw: raw, Mutation: mutation}
	transportErr := errors.New("synthetic reply lost after commit")
	writer := newFakeOfficialWriter(target)
	writer.upload = mailbox.BlobRef{Type: "blob", MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
	writer.upload.Ref.Link = "bafyreplayproof"
	writer.afterCommitErr = transportErr
	readSnapshot := func(context.Context) (Snapshot, error) {
		if len(writer.records) == 0 {
			return cloneOfficialEngineTestSnapshot(before), nil
		}
		after := cloneOfficialEngineTestSnapshot(before)
		after.SnapshotID = "sha256-" + strings.Repeat("4", 64)
		after.Messages = append(after.Messages, MessageVersion{RKey: version, LogicalMessageID: logical, SourceKey: key, Raw: bytes.Clone(raw)})
		committedState := before.States[0]
		committedState.SnapshotID = after.SnapshotID
		committedState.Version = version
		committedState.Heads = []string{writer.batches[0][1].RKey}
		committedState.HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", committedState.Heads)
		committedState.Height++
		committedState.RevisionCount++
		committedState.StateDigest = messageStateDigest(committedState)
		after.States = []MessageState{committedState}
		return after, nil
	}
	firstEngine, err := newOfficialEngine(writer, target, readSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := firstEngine.ReplaceDraft(t.Context(), input); !errors.Is(err, transportErr) {
		t.Fatalf("first save error=%v, want lost reply", err)
	}
	if writer.uploadCalls != 1 || len(writer.batches) != 1 || len(writer.records) != 3 {
		t.Fatalf("committed write uploads=%d batches=%v records=%d", writer.uploadCalls, writer.batchSizes(), len(writer.records))
	}

	// A fresh engine models a process restart after the committed response was lost.
	retryEngine, err := newOfficialEngine(writer, target, readSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	receipt, replayed, err := retryEngine.ReplaceDraft(t.Context(), input)
	after, snapshotErr := readSnapshot(t.Context())
	if snapshotErr != nil {
		t.Fatal(snapshotErr)
	}
	if err != nil || !receipt.Verified || receipt.Fingerprint != version || receipt.SHA256 != rawSHA256(raw) ||
		receipt.Size != int64(len(raw)) || replayed.Version != version || replayed.LogicalMessageID != logical ||
		!reflect.DeepEqual(replayed, after.States[0]) {
		t.Fatalf("replayed state=%+v receipt=%+v err=%v", replayed, receipt, err)
	}
	if writer.uploadCalls != 1 || len(writer.batches) != 1 || len(writer.records) != 3 {
		t.Fatalf("retry repeated write uploads=%d batches=%v records=%d", writer.uploadCalls, writer.batchSizes(), len(writer.records))
	}
	message, found := findVersion(after, version)
	if !found || !bytes.Equal(message.Raw, raw) {
		t.Fatal("replayed version did not retain exact message bytes")
	}
}

func testReplaceDraftAtomicReplay(t *testing.T, timestamp string) {
	target := testOfficialEngineTarget()
	key := "native:draft"
	oldRaw, raw := []byte("Subject: old\r\n\r\nold"), []byte("Subject: new\r\n\r\nnew")
	oldVersion, version := sourceFingerprint(target.RepoDID, key, oldRaw), sourceFingerprint(target.RepoDID, key, raw)
	logical := mailbox.LogicalMessageID(target.RepoDID, key, version)
	folder := "folder-" + strings.Repeat("a", 64)
	current := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	current.Folders = []FolderState{{FolderID: folder, Name: "Drafts"}}
	current.Messages = []MessageVersion{{RKey: oldVersion, LogicalMessageID: logical, SourceKey: key, Raw: oldRaw, DeliveredAt: timestamp}}
	current.States = []MessageState{{LogicalMessageID: logical, SnapshotID: current.SnapshotID, Version: oldVersion, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}, Heads: []string{"state-" + strings.Repeat("2", 64)}, StateDigest: "sha256-" + strings.Repeat("3", 64), Height: 1, RevisionCount: 1}}
	current.States[0].HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", current.States[0].Heads)
	state := current.States[0]
	mutation := StateMutation{SnapshotID: current.SnapshotID, LogicalMessageID: logical, OperationID: "save", ExpectedHeads: state.Heads, ExpectedHeadsDigest: state.HeadsDigest, ExpectedStateDigest: state.StateDigest, ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: version, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}}
	input := DraftInput{RecipientDID: target.RepoDID, SourceKey: key, Raw: raw, Mutation: mutation}
	writer := newFakeOfficialWriter(target)
	writer.upload = mailbox.BlobRef{Type: "blob", MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
	writer.upload.Ref.Link = "bafytest"
	concurrent := false
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		if len(writer.batches) == 0 {
			return cloneOfficialEngineTestSnapshot(current), nil
		}
		result := cloneOfficialEngineTestSnapshot(current)
		result.SnapshotID = "sha256-" + strings.Repeat("4", 64)
		result.Messages = append(result.Messages, MessageVersion{RKey: version, LogicalMessageID: logical, SourceKey: key, Raw: bytes.Clone(raw)})
		result.States[0].SnapshotID = result.SnapshotID
		result.States[0].Version = version
		result.States[0].Height = 2
		result.States[0].RevisionCount = 2
		result.States[0].Heads = []string{writer.batches[0][1].RKey}
		if concurrent {
			result.States[0].Heads = append(result.States[0].Heads, "state-"+strings.Repeat("f", 64))
			result.States[0].RevisionCount++
		}
		return result, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	expectedFingerprint := version
	reader := engine.readSnapshot
	engine.readStoreSnapshot = func(ctx context.Context, got string) (Snapshot, error) {
		reads++
		if got != expectedFingerprint {
			t.Fatalf("unexpected blob selected: %s", got)
		}
		return reader(ctx)
	}
	engine.readSnapshot = func(context.Context) (Snapshot, error) { t.Fatal("full snapshot read"); return Snapshot{}, nil }
	engine.now = func() time.Time { return time.Unix(20, 0).UTC() }
	receipt, first, err := engine.ReplaceDraft(t.Context(), input)
	if err != nil || !receipt.Verified || first.Version != version || len(writer.batches) != 1 || len(writer.batches[0]) != 3 {
		t.Fatalf("receipt=%+v state=%+v batches=%v err=%v", receipt, first, writer.batchSizes(), err)
	}
	var stored mailbox.MessageRecord
	if err := json.Unmarshal(writer.batches[0][0].Value, &stored); err != nil || stored.InitialMailbox != "Drafts" || stored.DeliveredAt != timestamp || stored.DeliveryFingerprint != version || stored.LogicalMessageID != logical {
		t.Fatalf("stored initial mailbox=%q deliveredAt=%q err=%v", stored.InitialMailbox, stored.DeliveredAt, err)
	}
	engine.now = func() time.Time { return time.Unix(50, 0).UTC() }
	_, replay, err := engine.ReplaceDraft(t.Context(), input)
	if err != nil || !reflect.DeepEqual(first, replay) || writer.uploadCalls != 1 || len(writer.batches) != 1 {
		t.Fatalf("replay=%+v err=%v uploads=%d", replay, err, writer.uploadCalls)
	}
	changed := input
	changed.Raw = []byte("Subject: other\r\n\r\nother")
	changed.Mutation.Version = sourceFingerprint(target.RepoDID, key, changed.Raw)
	expectedFingerprint = changed.Mutation.Version
	if _, _, err := engine.ReplaceDraft(t.Context(), changed); !errors.Is(err, ErrConflict) || writer.uploadCalls != 1 {
		t.Fatalf("changed retry err=%v uploads=%d", err, writer.uploadCalls)
	}
	if reads < 2 {
		t.Fatalf("targeted reads=%d", reads)
	}
	expectedFingerprint = version
	concurrent = true
	if _, _, err := engine.ReplaceDraft(t.Context(), input); !errors.Is(err, ErrConflict) || writer.uploadCalls != 1 {
		t.Fatalf("concurrent retry err=%v uploads=%d", err, writer.uploadCalls)
	}
}

func TestReplaceDraftRejectsStaleAndUnsafeStateBeforeUpload(t *testing.T) {
	target := testOfficialEngineTarget()
	key := "draft"
	oldRaw := []byte("old")
	raw := []byte("new")
	oldVersion := sourceFingerprint(target.RepoDID, key, oldRaw)
	version := sourceFingerprint(target.RepoDID, key, raw)
	logical := mailbox.LogicalMessageID(target.RepoDID, key, version)
	folder := "folder-" + strings.Repeat("a", 64)
	base := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	base.Folders = []FolderState{{FolderID: folder}}
	base.Messages = []MessageVersion{{RKey: oldVersion, LogicalMessageID: logical, SourceKey: key, Raw: oldRaw}}
	base.States = []MessageState{{LogicalMessageID: logical, SnapshotID: base.SnapshotID, Version: oldVersion, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}, Heads: []string{"state-" + strings.Repeat("2", 64)}, StateDigest: "sha256-" + strings.Repeat("3", 64), Height: 1, RevisionCount: 1}}
	base.States[0].HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", base.States[0].Heads)
	state := base.States[0]
	mutation := StateMutation{SnapshotID: base.SnapshotID, LogicalMessageID: logical, OperationID: "save", ExpectedHeads: state.Heads, ExpectedHeadsDigest: state.HeadsDigest, ExpectedStateDigest: state.StateDigest, ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: version, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}}
	for name, change := range map[string]func(*Snapshot){
		"stale":          func(s *Snapshot) { s.States[0].StateDigest = "sha256-" + strings.Repeat("9", 64) },
		"delete pending": func(s *Snapshot) { s.States[0].DeletePending = true },
		"tombstone":      func(s *Snapshot) { s.States[0].Tombstone = true },
		"source key":     func(s *Snapshot) { s.Messages[0].SourceKey = "other" },
		"not draft":      func(s *Snapshot) { s.States[0].Keywords = []string{"$seen"} },
	} {
		t.Run(name, func(t *testing.T) {
			snapshot := cloneOfficialEngineTestSnapshot(base)
			change(&snapshot)
			writer := newFakeOfficialWriter(target)
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(snapshot), nil })
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = engine.ReplaceDraft(t.Context(), DraftInput{RecipientDID: target.RepoDID, SourceKey: key, Raw: raw, Mutation: mutation})
			if !errors.Is(err, ErrConflict) || writer.uploadCalls != 0 || len(writer.batches) != 0 {
				t.Fatalf("err=%v uploads=%d batches=%v", err, writer.uploadCalls, writer.batchSizes())
			}
		})
	}
}

func TestDraftRequestDigestVector(t *testing.T) {
	input := DraftInput{RecipientDID: "did:plc:recipient", SourceKey: "native:draft", Raw: []byte("Subject: synthetic\r\n\r\nbody"), Mutation: StateMutation{SnapshotID: "sha256-snapshot", LogicalMessageID: "sha256-logical", OperationID: "save", ExpectedHeads: []string{"state-one"}, ExpectedHeadsDigest: "sha256-heads", ExpectedStateDigest: "sha256-state", ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: "sha256-version", MailboxIDs: []string{"folder-one"}, Keywords: []string{"$draft"}}}
	const want = "sha256-e7411cfb9d6b2536d4c50d19bb6436f120bce003bf5d1b1c8f2422ff13dd6800"
	if got := DraftRequestDigest(input); got != want {
		t.Fatalf("digest=%s", got)
	}
}

func TestDraftEndpointUnsupportedOnOlderEngine(t *testing.T) {
	target := testOfficialEngineTarget()
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: &fakeEngine{capabilities: fullCapabilities(target)}})
	response := performRequest(t, handler, "/v3/drafts", draftRequest{Version: ProtocolVersion, Target: target}, "relay-secret")
	if response.Code != http.StatusNotFound {
		t.Fatalf("status=%d", response.Code)
	}
}

func TestDraftUndoSelectsExistingVersionWithoutUpload(t *testing.T) {
	target := testOfficialEngineTarget()
	key := "undo"
	a, b := []byte("A"), []byte("B")
	av, bv := sourceFingerprint(target.RepoDID, key, a), sourceFingerprint(target.RepoDID, key, b)
	logical := mailbox.LogicalMessageID(target.RepoDID, key, av)
	folder := "folder-" + strings.Repeat("a", 64)
	snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	snapshot.Folders = []FolderState{{FolderID: folder, Name: "Drafts"}}
	snapshot.Messages = []MessageVersion{{RKey: av, LogicalMessageID: logical, SourceKey: key, Raw: a}, {RKey: bv, LogicalMessageID: logical, SourceKey: key, Raw: b}}
	snapshot.States = []MessageState{{LogicalMessageID: logical, SnapshotID: snapshot.SnapshotID, Version: bv, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}, Heads: []string{"state-" + strings.Repeat("2", 64)}, StateDigest: "sha256-" + strings.Repeat("3", 64), Height: 2, RevisionCount: 2}}
	snapshot.States[0].HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", snapshot.States[0].Heads)
	state := snapshot.States[0]
	mutation := StateMutation{SnapshotID: snapshot.SnapshotID, LogicalMessageID: logical, OperationID: "undo", ExpectedHeads: state.Heads, ExpectedHeadsDigest: state.HeadsDigest, ExpectedStateDigest: state.StateDigest, ExpectedHeight: 2, ExpectedRevisionCount: 2, Version: av, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}}
	writer := newFakeOfficialWriter(target)
	engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
		result := cloneOfficialEngineTestSnapshot(snapshot)
		if len(writer.batches) > 0 {
			result.SnapshotID = "sha256-" + strings.Repeat("4", 64)
			result.States[0].SnapshotID = result.SnapshotID
			result.States[0].Version = av
			result.States[0].Height = 3
			result.States[0].RevisionCount = 3
			result.States[0].Heads = []string{writer.batches[0][0].RKey}
		}
		return result, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, result, err := engine.ReplaceDraft(t.Context(), DraftInput{RecipientDID: target.RepoDID, SourceKey: key, Raw: a, Mutation: mutation})
	if err != nil || result.Version != av || writer.uploadCalls != 0 || len(writer.batches) != 1 || len(writer.batches[0]) != 2 {
		t.Fatalf("state=%+v err=%v uploads=%d batches=%v", result, err, writer.uploadCalls, writer.batchSizes())
	}
}

type draftHandlerEngine struct {
	*fakeEngine
	receipt Receipt
	result  MessageState
	err     error
	calls   int
}

func (e *draftHandlerEngine) ReplaceDraft(_ context.Context, _ DraftInput) (Receipt, MessageState, error) {
	e.calls++
	return e.receipt, e.result, e.err
}

func TestDraftHandlerAuthorizationCapabilityAndResponse(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("Subject: draft\r\n\r\nbody")
	key := "draft"
	version := sourceFingerprint(target.RepoDID, key, raw)
	folder := "folder-" + strings.Repeat("a", 64)
	heads := []string{"state-" + strings.Repeat("1", 64)}
	mutation := StateMutation{SnapshotID: "sha256-" + strings.Repeat("2", 64), LogicalMessageID: mailbox.LogicalMessageID(target.RepoDID, key, version), OperationID: "save", ExpectedHeads: heads, ExpectedHeadsDigest: headsDigest("comail-message-state-heads-v1\x00", heads), ExpectedStateDigest: "sha256-" + strings.Repeat("3", 64), ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: version, MailboxIDs: []string{folder}, Keywords: []string{"$draft"}}
	result := MessageState{LogicalMessageID: mutation.LogicalMessageID, SnapshotID: "sha256-" + strings.Repeat("4", 64), Version: version, MailboxIDs: mutation.MailboxIDs, Keywords: mutation.Keywords, Heads: []string{"state-" + strings.Repeat("5", 64)}, Height: 2, RevisionCount: 2}
	result.HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", result.Heads)
	result.StateDigest = messageStateDigest(result)
	caps := fullCapabilities(target)
	caps.NativeDraftReplace = true
	engine := &draftHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, receipt: Receipt{Target: target, Fingerprint: version, SHA256: rawSHA256(raw), Size: int64(len(raw)), Verified: true}, result: result}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	input := draftRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, SourceKey: key, Message: protocolMessage{Raw: raw}, Mutation: mutation}
	if response := performRequest(t, handler, "/v3/drafts", input, "wrong"); response.Code != http.StatusUnauthorized || engine.calls != 0 {
		t.Fatalf("unauthorized status=%d calls=%d", response.Code, engine.calls)
	}
	wrong := input
	wrong.Target.Epoch = "other"
	if response := performRequest(t, handler, "/v3/drafts", wrong, "relay-secret"); response.Code != http.StatusBadRequest || engine.calls != 0 {
		t.Fatalf("target status=%d calls=%d", response.Code, engine.calls)
	}
	engine.capabilities.NativeDraftReplace = false
	if response := performRequest(t, handler, "/v3/drafts", input, "relay-secret"); response.Code != http.StatusNotImplemented || engine.calls != 0 {
		t.Fatalf("capability status=%d calls=%d", response.Code, engine.calls)
	}
	engine.capabilities.NativeDraftReplace = true
	engine.err = ErrConflict
	if response := performRequest(t, handler, "/v3/drafts", input, "relay-secret"); response.Code != http.StatusConflict {
		t.Fatalf("conflict status=%d", response.Code)
	}
	engine.err = nil
	response := performRequest(t, handler, "/v3/drafts", input, "relay-secret")
	var output draftResponse
	if err := json.Unmarshal(response.Body.Bytes(), &output); err != nil || response.Code != http.StatusOK || output.OperationID != mutation.OperationID || !reflect.DeepEqual(output.State, result) || output.Receipt != engine.receipt {
		t.Fatalf("status=%d body=%s err=%v", response.Code, response.Body.String(), err)
	}
}
