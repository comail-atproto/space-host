package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type selectedHandlerEngine struct {
	*fakeEngine
	result MessageSelection
	err    error
}

func (e *selectedHandlerEngine) ReadMessage(context.Context, string, string) (MessageSelection, error) {
	return e.result, e.err
}

func TestReadMessageUsesTargetedReader(t *testing.T) {
	target := testOfficialEngineTarget()
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) {
		t.Fatal("full recovery reader called")
		return Snapshot{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := "sha256-" + strings.Repeat("1", 64)
	logical := "sha256-" + strings.Repeat("2", 64)
	engine.readStoreSnapshot = func(_ context.Context, got string) (Snapshot, error) {
		if got != fingerprint {
			t.Fatalf("wrong fingerprint %s", got)
		}
		return testEngineSnapshot(target, "sha256-"+strings.Repeat("3", 64)), nil
	}
	_, err = engine.ReadMessage(t.Context(), logical, fingerprint)
	if err == nil {
		t.Fatal("missing message accepted")
	}
}

func TestReadMessageReturnsOnlySelectedLiveMessage(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("Subject: synthetic\r\n\r\nbody")
	source := "native:example"
	fingerprint := sourceFingerprint(target.RepoDID, source, raw)
	logical := logicalMessageID(target.RepoDID, source, fingerprint)
	snapshotID := "sha256-" + strings.Repeat("1", 64)
	folderID := standardFolderID(target.RepoDID, "drafts")
	folder := FolderState{FolderID: folderID, SnapshotID: snapshotID, Name: "Drafts", Role: "drafts", Heads: []string{"folder-state-" + strings.Repeat("2", 64)}, Height: 1, RevisionCount: 1}
	folder.HeadsDigest = headsDigest("comail-folder-state-heads-v1\x00", folder.Heads)
	folder.StateDigest = folderStateDigest(folder)
	state := MessageState{LogicalMessageID: logical, SnapshotID: snapshotID, Version: fingerprint, MailboxIDs: []string{folderID}, Keywords: []string{"$draft"}, Heads: []string{"state-" + strings.Repeat("3", 64)}, Height: 1, RevisionCount: 1}
	state.HeadsDigest = headsDigest("comail-message-state-heads-v1\x00", state.Heads)
	state.StateDigest = messageStateDigest(state)
	message := MessageVersion{URI: target.SpaceURI + "/" + target.RepoDID + "/email.atmos.message/" + fingerprint, RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: logical, SourceKey: source, SHA256: rawSHA256(raw), Size: int64(len(raw)), Raw: raw}
	base := testEngineSnapshot(target, snapshotID)
	base.Folders = []FolderState{folder}
	base.States = []MessageState{state}
	base.Messages = []MessageVersion{message, {RKey: "sha256-" + strings.Repeat("4", 64)}}
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) { t.Fatal("full reader called"); return Snapshot{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	engine.readStoreSnapshot = func(_ context.Context, got string) (Snapshot, error) {
		if got != fingerprint {
			t.Fatalf("fingerprint=%s", got)
		}
		return cloneOfficialEngineTestSnapshot(base), nil
	}
	result, err := engine.ReadMessage(t.Context(), logical, fingerprint)
	input := messageReadRequest{Version: ProtocolVersion, Target: target, LogicalMessageID: logical, Fingerprint: fingerprint}
	if err != nil || !validMessageSelection(target, input, result, false) || !bytes.Equal(result.Message.Raw, raw) || len(result.Folders) != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	caps := fullCapabilities(target)
	caps.NativeMessageRead = true
	fake := &selectedHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, result: result}
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: fake})
	body, err := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	for _, requested := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "/v3/capabilities", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer relay-secret")
		req.Header.Set("Content-Type", "application/json")
		if requested {
			req.Header.Set("X-Comail-Native-Message-Read", "1")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		var output struct {
			Capabilities map[string]any `json:"capabilities"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &output); err != nil {
			t.Fatal(err)
		}
		_, present := output.Capabilities["nativeMessageRead"]
		if response.Code != 200 || present != requested {
			t.Fatalf("status=%d capabilities=%v", response.Code, output.Capabilities)
		}
	}
	response := performRequest(t, handler, "/v3/messages/read", input, "relay-secret")
	if response.Code != http.StatusOK {
		t.Fatalf("read status=%d", response.Code)
	}
	wrong := input
	wrong.Target.Epoch = "other"
	if response := performRequest(t, handler, "/v3/messages/read", wrong, "relay-secret"); response.Code != http.StatusBadRequest {
		t.Fatalf("target status=%d", response.Code)
	}
	fake.capabilities.NativeMessageRead = false
	if response := performRequest(t, handler, "/v3/messages/read", input, "relay-secret"); response.Code != http.StatusNotImplemented {
		t.Fatalf("disabled status=%d", response.Code)
	}
	fake.capabilities.NativeMessageRead = true
	fake.err = ErrConflict
	if response := performRequest(t, handler, "/v3/messages/read", input, "relay-secret"); response.Code != http.StatusConflict {
		t.Fatalf("conflict status=%d", response.Code)
	}
	if response := performRequest(t, handler, "/v3/messages/read", input, "wrong"); response.Code != http.StatusUnauthorized {
		t.Fatalf("auth status=%d", response.Code)
	}
	for name, change := range map[string]func(*Snapshot){"wrong selected version": func(s *Snapshot) { s.States[0].Version = "sha256-" + strings.Repeat("5", 64) }, "tombstone": func(s *Snapshot) { s.States[0].Tombstone = true }, "delete pending": func(s *Snapshot) { s.States[0].DeletePending = true }, "wrong account": func(s *Snapshot) { s.Messages[0].LogicalMessageID = "sha256-" + strings.Repeat("6", 64) }} {
		t.Run(name, func(t *testing.T) {
			changed := cloneOfficialEngineTestSnapshot(base)
			change(&changed)
			engine.readStoreSnapshot = func(context.Context, string) (Snapshot, error) { return cloneOfficialEngineTestSnapshot(changed), nil }
			if _, err := engine.ReadMessage(t.Context(), logical, fingerprint); !errors.Is(err, ErrConflict) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
