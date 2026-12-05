package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type snapshotDeadlineResponse struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (response *snapshotDeadlineResponse) SetWriteDeadline(deadline time.Time) error {
	response.deadline = deadline
	return nil
}

func TestSnapshotReportsReauthorizationWithoutExposingProviderErrors(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		code   string
		status int
	}{
		{name: "owner consent", err: officialspaces.ErrReauthorizationRequired, code: "ReauthorizationRequired", status: http.StatusConflict},
		{name: "provider failure", err: errors.New("private provider details"), code: "SnapshotFailed", status: http.StatusBadGateway},
	} {
		t.Run(test.name, func(t *testing.T) {
			target, _ := validLimitSnapshot()
			engine := &OfficialEngine{target: target, readSnapshot: func(context.Context) (Snapshot, error) {
				return Snapshot{}, test.err
			}}
			handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
			body, err := json.Marshal(snapshotRequest{Version: ProtocolVersion, Target: target})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/v3/snapshot", bytes.NewReader(body))
			request.Header.Set("Authorization", "Bearer relay-secret")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			var result struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if response.Code != test.status || result.Error != test.code || strings.Contains(response.Body.String(), "private") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestSnapshotBoundsWorkAndExtendsWriteDeadline(t *testing.T) {
	for _, parentTimeout := range []time.Duration{0, 5 * time.Second} {
		t.Run(parentTimeout.String(), func(t *testing.T) {
			target, snapshot := validLimitSnapshot()
			var workDeadline time.Time
			var workContext context.Context
			engine := &OfficialEngine{target: target, readSnapshot: func(ctx context.Context) (Snapshot, error) {
				workContext = ctx
				var ok bool
				workDeadline, ok = ctx.Deadline()
				if !ok {
					t.Error("snapshot work has no deadline")
				}
				return snapshot, nil
			}}
			handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
			body, err := json.Marshal(snapshotRequest{Version: ProtocolVersion, Target: target})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/v3/snapshot", bytes.NewReader(body))
			request.Header.Set("Authorization", "Bearer relay-secret")
			request.Header.Set("Content-Type", "application/json")
			ctx := t.Context()
			if parentTimeout != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, parentTimeout)
				defer cancel()
			}
			response := &snapshotDeadlineResponse{ResponseRecorder: httptest.NewRecorder()}
			started := time.Now()
			handler.ServeHTTP(response, request.WithContext(ctx))
			if response.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			want := 2 * time.Minute
			if parentTimeout != 0 {
				want = parentTimeout
			}
			if budget := workDeadline.Sub(started); budget < want-time.Second || budget > want+time.Second {
				t.Errorf("work budget=%s; want about %s", budget, want)
			}
			if response.deadline.Sub(workDeadline) != 15*time.Second {
				t.Errorf("write deadline=%s; want 15s after work deadline %s", response.deadline, workDeadline)
			}
			if workContext == nil || !errors.Is(workContext.Err(), context.Canceled) {
				t.Error("snapshot context was not canceled after serving")
			}
		})
	}
}

func TestHandlerServesExactAppendOnlyV3ContractWithoutFlattening(t *testing.T) {
	target := testTarget()
	raw := []byte("Message-ID: <authority-v3@test>\r\nSubject: v3\r\n\r\nbody")
	fingerprint := sourceFingerprint(target.RepoDID, "jmap:email-1", raw)
	logicalID := logicalMessageID(target.RepoDID, "jmap:email-1", fingerprint)
	snapshotID := "sha256-" + strings.Repeat("5", 64)
	customFolderID := "folder-" + strings.Repeat("2", 64)
	mailboxIDs := []string{standardFolderID(target.RepoDID, "inbox"), customFolderID}
	slices.Sort(mailboxIDs)
	heads := []string{"state-" + strings.Repeat("3", 64), "state-" + strings.Repeat("4", 64)}
	currentState := MessageState{
		LogicalMessageID: logicalID, SnapshotID: snapshotID, Version: fingerprint,
		MailboxIDs: mailboxIDs, Keywords: []string{"$flagged", "$seen"}, Heads: heads,
		Height: 2, RevisionCount: 2,
	}
	currentState.HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", currentState.Heads)
	currentState.StateDigest = messageStateDigest(currentState)
	newState := MessageState{
		LogicalMessageID: logicalID, SnapshotID: "sha256-" + strings.Repeat("f", 64), Version: fingerprint,
		MailboxIDs: mailboxIDs, Keywords: []string{"$seen"}, Heads: []string{"state-" + strings.Repeat("a", 64)},
		Height: 3, RevisionCount: 3,
	}
	newState.HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", newState.Heads)
	newState.StateDigest = messageStateDigest(newState)
	engine := &fakeEngine{
		capabilities: fullCapabilities(target),
		receipt: Receipt{
			Target: target, Fingerprint: fingerprint, SHA256: rawSHA256(raw),
			Size: int64(len(raw)), Verified: true,
		},
		snapshot: Snapshot{
			Version: ProtocolVersion, Target: target, Revision: "commit-1",
			SnapshotID:     snapshotID,
			ManifestSHA256: "sha256-" + strings.Repeat("6", 64),
			Folders:        testFolders(target, snapshotID, customFolderID),
			Messages: []MessageVersion{{
				URI:  target.SpaceURI + "/" + target.RepoDID + "/email.atmos.message/" + fingerprint,
				RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: logicalID,
				SourceKey: "jmap:email-1", SHA256: rawSHA256(raw), Size: int64(len(raw)), Raw: raw,
			}},
			States: []MessageState{currentState},
		},
		state: newState,
	}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})

	capability := performRequest(t, handler, "/v3/capabilities", capabilityRequest{Version: ProtocolVersion, Target: target}, "relay-secret")
	var capabilityBody capabilityResponse
	decodeResponse(t, capability, &capabilityBody)
	if capability.Code != http.StatusOK || capabilityBody.Target != target || capabilityBody.Capabilities.AuthorityGeneration != AuthorityGeneration {
		t.Fatalf("capabilities status=%d body=%s", capability.Code, capability.Body.String())
	}

	placement := Placement{
		SourceKey: "jmap:email-1",
		Folders:   []FolderSelection{{SourceKey: "jmap:inbox", Name: "Inbox", Role: "inbox"}, {SourceKey: "jmap:project", Name: "Project"}},
		Keywords:  []string{"$flagged", "$seen"},
	}
	stored := performRequest(t, handler, "/v3/messages/store", storeRequest{
		Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID,
		Placement: placement, Message: protocolMessage{Raw: raw},
	}, "relay-secret")
	var storedBody storeResponse
	decodeResponse(t, stored, &storedBody)
	if stored.Code != http.StatusOK || storedBody.Receipt.Fingerprint != fingerprint || !reflect.DeepEqual(engine.gotStore.Placement, placement) {
		t.Fatalf("store status=%d body=%s input=%#v", stored.Code, stored.Body.String(), engine.gotStore)
	}

	read := performRequest(t, handler, "/v3/snapshot", snapshotRequest{Version: ProtocolVersion, Target: target}, "relay-secret")
	var readBody snapshotResponse
	decodeResponse(t, read, &readBody)
	if read.Code != http.StatusOK || !reflect.DeepEqual(readBody.Snapshot.States[0].MailboxIDs, mailboxIDs) ||
		!reflect.DeepEqual(readBody.Snapshot.States[0].Heads, heads) {
		t.Fatalf("snapshot flattened authority state: status=%d body=%s", read.Code, read.Body.String())
	}

	mutation := StateMutation{
		SnapshotID: engine.snapshot.SnapshotID, LogicalMessageID: engine.state.LogicalMessageID,
		OperationID: "jmap-state-2", ExpectedHeads: heads,
		ExpectedHeadsDigest: engine.snapshot.States[0].HeadsDigest,
		ExpectedStateDigest: engine.snapshot.States[0].StateDigest,
		ExpectedHeight:      2, ExpectedRevisionCount: 2, Version: fingerprint,
		MailboxIDs: mailboxIDs, Keywords: []string{"$seen"},
	}
	changed := performRequest(t, handler, "/v3/state/append", stateRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, "relay-secret")
	var changedBody stateResponse
	decodeResponse(t, changed, &changedBody)
	if changed.Code != http.StatusOK || changedBody.OperationID != mutation.OperationID ||
		!reflect.DeepEqual(engine.gotMutation.ExpectedHeads, heads) ||
		!reflect.DeepEqual(changedBody.State.MailboxIDs, mailboxIDs) {
		t.Fatalf("state append status=%d body=%s mutation=%#v", changed.Code, changed.Body.String(), engine.gotMutation)
	}
}

func TestHandlerRejectsUnauthorizedUnknownJSONAndWrongAuthorityBinding(t *testing.T) {
	target := testTarget()
	engine := &fakeEngine{capabilities: fullCapabilities(target)}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})

	unauthorized := performRequest(t, handler, "/v3/capabilities", capabilityRequest{Version: ProtocolVersion, Target: target}, "wrong")
	if unauthorized.Code != http.StatusUnauthorized || engine.capabilityCalls != 0 {
		t.Fatalf("unauthorized status=%d calls=%d", unauthorized.Code, engine.capabilityCalls)
	}

	unknown := performRawRequest(t, handler, "/v3/capabilities", []byte(`{"version":3,"target":{},"unexpected":true}`), "relay-secret")
	if unknown.Code != http.StatusBadRequest || engine.capabilityCalls != 0 {
		t.Fatalf("unknown field status=%d calls=%d", unknown.Code, engine.capabilityCalls)
	}

	wrong := target
	wrong.AuthorityCertificateGeneration = "legacy-v2"
	misbound := performRequest(t, handler, "/v3/capabilities", capabilityRequest{Version: ProtocolVersion, Target: wrong}, "relay-secret")
	if misbound.Code != http.StatusBadRequest || engine.capabilityCalls != 0 {
		t.Fatalf("misbound status=%d calls=%d", misbound.Code, engine.capabilityCalls)
	}
}

func TestHandlerMapsOnlyAppendConflictTo409(t *testing.T) {
	target := testTarget()
	engine := &fakeEngine{appendErr: ErrConflict}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	expectedHeads := []string{"state-" + strings.Repeat("3", 64)}
	mutation := StateMutation{
		SnapshotID: "sha256-" + strings.Repeat("1", 64), LogicalMessageID: "sha256-" + strings.Repeat("2", 64),
		OperationID: "op", ExpectedHeads: expectedHeads,
		ExpectedHeadsDigest: headsDigest("comail-message-state-heads-v1\x00", expectedHeads), ExpectedStateDigest: "sha256-" + strings.Repeat("5", 64),
		ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: "sha256-" + strings.Repeat("6", 64),
		MailboxIDs: []string{"folder-" + strings.Repeat("7", 64)}, Keywords: []string{},
	}
	response := performRequest(t, handler, "/v3/state/append", stateRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, "relay-secret")
	if response.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHandlerAppendsFolderOnlyWhenEngineSupportsIt(t *testing.T) {
	target := testTarget()
	folderID := "folder-" + strings.Repeat("a", 64)
	mutation := testFolderMutation(target, folderID)
	legacy := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: legacyEngine{Engine: &fakeEngine{}}})
	missing := performRequest(t, legacy, "/v3/folders/append", folderRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, "relay-secret")
	if missing.Code != http.StatusNotFound {
		t.Fatalf("legacy folder route status=%d body=%s", missing.Code, missing.Body.String())
	}

	result := testFolderMutationResult(mutation, "sha256-"+strings.Repeat("6", 64))
	engine := &fakeFolderEngine{fakeEngine: &fakeEngine{}, folder: result}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	unknownInput := struct {
		folderRequest
		Unexpected bool `json:"unexpected"`
	}{folderRequest: folderRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, Unexpected: true}
	unknownBody, err := json.Marshal(unknownInput)
	if err != nil {
		t.Fatal(err)
	}
	unknown := performRawRequest(t, handler, "/v3/folders/append", unknownBody, "relay-secret")
	if unknown.Code != http.StatusBadRequest || engine.folderCalls != 0 {
		t.Fatalf("unknown folder request status=%d calls=%d", unknown.Code, engine.folderCalls)
	}
	response := performRequest(t, handler, "/v3/folders/append", folderRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, "relay-secret")
	var body folderResponse
	decodeResponse(t, response, &body)
	if response.Code != http.StatusOK || body.OperationID != mutation.OperationID || !reflect.DeepEqual(body.Folder, result) || !reflect.DeepEqual(engine.gotFolder, mutation) {
		t.Fatalf("folder append status=%d body=%s mutation=%#v", response.Code, response.Body.String(), engine.gotFolder)
	}

	engine.folder.StateDigest = "sha256-" + strings.Repeat("0", 64)
	bad := performRequest(t, handler, "/v3/folders/append", folderRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, "relay-secret")
	if bad.Code != http.StatusBadGateway {
		t.Fatalf("malformed folder receipt status=%d body=%s", bad.Code, bad.Body.String())
	}
	engine.folder = result
	engine.folder.SnapshotID = "not-a-snapshot"
	badSnapshot := performRequest(t, handler, "/v3/folders/append", folderRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, "relay-secret")
	if badSnapshot.Code != http.StatusBadGateway {
		t.Fatalf("malformed folder snapshot status=%d body=%s", badSnapshot.Code, badSnapshot.Body.String())
	}
}

type fakeEngine struct {
	capabilities    Capabilities
	receipt         Receipt
	snapshot        Snapshot
	snapshotErr     error
	state           MessageState
	appendErr       error
	capabilityCalls int
	gotStore        StoreInput
	gotMutation     StateMutation
}

type legacyEngine struct{ Engine }

type fakeFolderEngine struct {
	*fakeEngine
	folder      FolderState
	folderErr   error
	folderCalls int
	gotFolder   FolderMutation
}

func (engine *fakeFolderEngine) AppendFolder(_ context.Context, mutation FolderMutation) (FolderState, error) {
	engine.folderCalls++
	engine.gotFolder = mutation
	if engine.folderErr != nil {
		return FolderState{}, engine.folderErr
	}
	return engine.folder, nil
}

func (engine *fakeEngine) Capabilities(context.Context) (Capabilities, error) {
	engine.capabilityCalls++
	return engine.capabilities, nil
}

func (engine *fakeEngine) Store(_ context.Context, input StoreInput) (Receipt, error) {
	engine.gotStore = input
	return engine.receipt, nil
}

func (engine *fakeEngine) Snapshot(context.Context) (Snapshot, error) {
	return engine.snapshot, engine.snapshotErr
}

func (engine *fakeEngine) AppendState(_ context.Context, mutation StateMutation) (MessageState, error) {
	engine.gotMutation = mutation
	if engine.appendErr != nil {
		return MessageState{}, engine.appendErr
	}
	return engine.state, nil
}

func testFolderMutation(target Target, folderID string) FolderMutation {
	heads := []string{"folder-state-" + strings.Repeat("1", 64)}
	return FolderMutation{
		FolderID: folderID, OperationID: "rename-projects", SnapshotID: "sha256-" + strings.Repeat("5", 64),
		ExpectedHeads: heads, ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", heads),
		ExpectedStateDigest: "sha256-" + strings.Repeat("2", 64), ExpectedHeight: 1, ExpectedRevisionCount: 1,
		Name: "Projects 2026",
	}
}

func testFolderMutationResult(mutation FolderMutation, snapshotID string) FolderState {
	result := FolderState{
		FolderID: mutation.FolderID, SnapshotID: snapshotID, Name: mutation.Name,
		Heads: []string{"folder-state-" + strings.Repeat("3", 64)}, Height: mutation.ExpectedHeight + 1,
		RevisionCount: mutation.ExpectedRevisionCount + 1,
	}
	result.HeadsDigest = headsDigest("comail-folder-state-heads-v1\x00", result.Heads)
	result.StateDigest = folderStateDigest(result)
	return result
}

func testTarget() Target {
	return Target{
		ProviderID: "official-spaces-alpha", Origin: "https://spaces-alpha.host.bsky.network",
		SpaceURI: "at://did:plc:spaceauthority/space/email.atmos.mailbox/primary",
		RepoDID:  "did:plc:mailboxmember", Epoch: "commit-epoch-1",
		AuthorityCertificateSHA256:     strings.Repeat("a", 64),
		AuthorityCertificateGeneration: AuthorityGeneration,
	}
}

func fullCapabilities(target Target) Capabilities {
	return Capabilities{
		PrivateRecords: true, ReferencedBlobs: true, AtomicCreateBatch: true,
		IdempotentOperationClaims: true, AuthenticatedStableRead: true, CompleteInventory: true,
		ConcurrentHeads: true, Tombstones: true, SourceVersioning: true,
		AuthorityCertificateSHA256: target.AuthorityCertificateSHA256, AuthorityGeneration: AuthorityGeneration,
	}
}

func testFolders(target Target, snapshotID, customFolderID string) []FolderState {
	roles := []struct {
		role string
		name string
	}{
		{role: "archive", name: "Archive"}, {role: "drafts", name: "Drafts"},
		{role: "important", name: "Important"}, {role: "inbox", name: "Inbox"},
		{role: "junk", name: "Junk"}, {role: "sent", name: "Sent"}, {role: "trash", name: "Trash"},
	}
	folders := make([]FolderState, 0, len(roles)+1)
	for index, role := range roles {
		folder := FolderState{
			FolderID: standardFolderID(target.RepoDID, role.role), SnapshotID: snapshotID,
			Name: role.name, Role: role.role,
			Heads:  []string{"folder-state-" + strings.Repeat(string(rune('1'+index)), 64)},
			Height: 1, RevisionCount: 1,
		}
		folder.HeadsDigest = headsDigest("comail-folder-state-heads-v1\x00", folder.Heads)
		folder.StateDigest = folderStateDigest(folder)
		folders = append(folders, folder)
	}
	custom := FolderState{
		FolderID: customFolderID, SnapshotID: snapshotID, Name: "Project",
		Heads: []string{"folder-state-" + strings.Repeat("a", 64)}, Height: 1, RevisionCount: 1,
	}
	custom.HeadsDigest = headsDigest("comail-folder-state-heads-v1\x00", custom.Heads)
	custom.StateDigest = folderStateDigest(custom)
	return append(folders, custom)
}

func mustHandler(t *testing.T, config Config) http.Handler {
	t.Helper()
	handler, err := NewHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func performRequest(t *testing.T, handler http.Handler, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return performRawRequest(t, handler, path, encoded, token)
}

func performRawRequest(t *testing.T, handler http.Handler, path string, body []byte, token string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decodeResponse(t *testing.T, response *httptest.ResponseRecorder, output any) {
	t.Helper()
	if err := json.Unmarshal(response.Body.Bytes(), output); err != nil {
		t.Fatalf("decode response: %v body=%s", err, response.Body.String())
	}
}

func TestEncodeBoundedSnapshotJSONCountsWholeResponseBeforeWriting(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	full := snapshotResponse{
		Version: ProtocolVersion, ProviderID: target.ProviderID,
		Target: target, Snapshot: snapshot,
	}
	nilInventories := full
	nilInventories.Snapshot.Messages = nil
	nilInventories.Snapshot.States = nil
	for name, value := range map[string]snapshotResponse{
		"full":            full,
		"nil inventories": nilInventories,
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := encodeBoundedSnapshotJSON(value, len(raw)+1)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := encoded.writeTo(&got); err != nil {
				t.Fatal(err)
			}
			if encoded.size != len(raw)+1 || got.Len() != len(raw)+1 || got.Bytes()[got.Len()-1] != '\n' {
				t.Fatalf("encoded=%q size=%d err=%v", got.Bytes(), encoded.size, err)
			}
			if !bytes.Equal(got.Bytes()[:got.Len()-1], raw) {
				t.Fatalf("bounded encoding drifted from encoding/json\ngot:  %s\nwant: %s", got.Bytes(), raw)
			}
			if _, err := encodeBoundedSnapshotJSON(value, len(raw)); err == nil {
				t.Fatal("whole-response transport cap accepted an oversized JSON payload")
			}
		})
	}
}

var _ Engine = (*fakeEngine)(nil)

func TestSnapshotLogsSafeFailureAndSuccessPerBinding(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	engine := &fakeEngine{snapshot: snapshot}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	var logs bytes.Buffer
	handler.(*Handler).logger = slog.New(slog.NewJSONHandler(&logs, nil))
	input := snapshotRequest{Version: ProtocolVersion, Target: target}
	success := performRequest(t, handler, "/v3/snapshot", input, "relay-secret")
	if success.Code != http.StatusOK {
		t.Fatalf("status=%d", success.Code)
	}
	engine.snapshotErr = errors.New("private-body-token-record-key")
	failure := performRequest(t, handler, "/v3/snapshot", input, "relay-secret")
	if failure.Code != http.StatusBadGateway || failure.Body.String() != "{\"error\":\"SnapshotFailed\"}\n" {
		t.Fatalf("status=%d body=%s", failure.Code, failure.Body.String())
	}
	for _, private := range []string{"private-body-token-record-key", "relay-secret", target.RepoDID, target.SpaceURI, target.Origin} {
		if strings.Contains(logs.String(), private) {
			t.Fatalf("private data logged: %q", private)
		}
	}
	decoder := json.NewDecoder(&logs)
	var first, last map[string]any
	if err := decoder.Decode(&first); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(&last); err != nil {
		t.Fatal(err)
	}
	if first["category"] != "ok" || last["category"] != "unknown" || first["binding_id"] == "" || first["binding_id"] != last["binding_id"] {
		t.Fatalf("events=%v %v", first, last)
	}
	if first["request_id"] != success.Header().Get("X-Request-ID") || last["request_id"] != failure.Header().Get("X-Request-ID") || first["request_id"] == last["request_id"] {
		t.Fatal("missing or reused request correlation")
	}
	if last["last_success_age_ms"].(float64) < 0 || last["duration_ms"].(float64) < 0 {
		t.Fatal("missing freshness or latency evidence")
	}
	logs.Reset()
	performRequest(t, handler, "/v3/snapshot", input, "wrong-token")
	if logs.Len() != 0 {
		t.Fatal("unauthorized request reached snapshot diagnostics")
	}
}

func TestRecoveredSnapshotLogsTheRetryCause(t *testing.T) {
	target := testOfficialEngineTarget()
	ready := testEngineSnapshot(target, "sha256-"+strings.Repeat("9", 64))
	ready.Folders = testFolders(target, ready.SnapshotID, "folder-"+strings.Repeat("2", 64))
	reads := 0
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) {
		reads++
		if reads == 1 {
			return Snapshot{}, officialspaces.ErrSourceChanged
		}
		return cloneOfficialEngineTestSnapshot(ready), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Config{Token: "relay-secret", Target: target, Engine: engine})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	handler.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	response := performRequest(t, handler, "/v3/snapshot", snapshotRequest{Version: ProtocolVersion, Target: target}, "relay-secret")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d", response.Code)
	}
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event["category"] != "ok" || event["attempts"] != float64(2) || event["retry_category"] != "source_changed" {
		t.Fatalf("event=%v", event)
	}
}

func TestSnapshotDiagnosticsDistinguishUnknownReadsFromIntegrityFailures(t *testing.T) {
	for _, test := range []struct {
		err      error
		category string
	}{
		{officialspaces.ErrReadFailed, "read_failed"},
		{officialspaces.ErrSnapshotVerification, "integrity"},
	} {
		target := testTarget()
		handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: &fakeEngine{snapshotErr: test.err}})
		var logs bytes.Buffer
		handler.(*Handler).logger = slog.New(slog.NewJSONHandler(&logs, nil))
		response := performRequest(t, handler, "/v3/snapshot", snapshotRequest{Version: ProtocolVersion, Target: target}, "relay-secret")
		var event map[string]any
		if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusBadGateway || event["category"] != test.category {
			t.Fatalf("status=%d event=%v", response.Code, event)
		}
	}
}

func TestNativeCreateCapabilityIsNegotiatedForStrictOlderClients(t *testing.T) {
	target := testOfficialEngineTarget()
	capabilities := fullCapabilities(target)
	capabilities.NativeMessageCreate = true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: &fakeEngine{capabilities: capabilities}})
	body, err := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	for _, native := range []bool{false, true} {
		request := httptest.NewRequest(http.MethodPost, "/v3/capabilities", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer relay-secret")
		request.Header.Set("Content-Type", "application/json")
		if native {
			request.Header.Set("X-Comail-Native-Mail", "1")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != 200 {
			t.Fatalf("status=%d", response.Code)
		}
		var result struct {
			Capabilities map[string]any `json:"capabilities"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		_, present := result.Capabilities["nativeMessageCreate"]
		if present != native {
			t.Fatalf("native requested=%t, native capability present=%t", native, present)
		}
	}
}

func TestNativeCreateReturnsConflictForUnavailableFolder(t *testing.T) {
	target := testOfficialEngineTarget()
	snapshot := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(snapshot), nil })
	if err != nil {
		t.Fatal(err)
	}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	body, err := json.Marshal(storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{SourceKey: "native:test", MailboxIDs: []string{"folder-" + strings.Repeat("a", 64)}}, Message: protocolMessage{Raw: []byte("Subject: synthetic\r\n\r\nbody")}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v3/messages/store", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer relay-secret")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("status=%d, want conflict", response.Code)
	}
}

func TestFolderRouteReportsReaderCompatibilityRefusal(t *testing.T) {
	target := testTarget()
	mutation := testFolderMutation(target, "folder-"+strings.Repeat("a", 64))
	engine := &fakeFolderEngine{fakeEngine: &fakeEngine{}, folderErr: officialspaces.ErrReaderCompatibilityRequired}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	response := performRequest(t, handler, "/v3/folders/append", folderRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}, "relay-secret")
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"ReaderCompatibilityRequired"`) {
		t.Fatalf("reader compatibility refusal: status=%d body=%s", response.Code, response.Body.String())
	}
}
