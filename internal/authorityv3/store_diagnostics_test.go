package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type storeFailureEngine struct {
	*fakeEngine
	cause error
	calls int
	delay time.Duration
}

func (e *storeFailureEngine) Store(context.Context, StoreInput) (Receipt, error) {
	e.calls++
	time.Sleep(e.delay)
	return e.receipt, e.cause
}

type storeDiagnosticWriter struct {
	*fakeOfficialWriter
	uploadErr error
}

func (w *storeDiagnosticWriter) UploadMessageBlob(ctx context.Context, raw []byte) (mailbox.BlobRef, error) {
	if w.uploadErr != nil {
		w.uploadCalls++
		return mailbox.BlobRef{}, w.uploadErr
	}
	return w.fakeOfficialWriter.UploadMessageBlob(ctx, raw)
}

type storeTimeout struct{}

func (storeTimeout) Error() string { return "private-timeout-response" }
func (storeTimeout) Timeout() bool { return true }

func TestStoreHandlerDiagnosticsKeepOutcomesAndPrivateValuesSeparate(t *testing.T) {
	target := testTarget()
	raw := []byte("From: sender-private@example.test\r\nMessage-ID: <private-message-id@example.test>\r\n\r\nprivate-mail-body")
	fingerprint := sourceFingerprint(target.RepoDID, "private-source-key", raw)
	receipt := Receipt{Target: target, Fingerprint: fingerprint, SHA256: rawSHA256(raw), Size: int64(len(raw)), Verified: true}
	for _, tt := range []struct {
		name, stage, category, outcome, causeStage string
		cause                                      error
		mutate                                     func(*Receipt)
		upstream                                   int
		status                                     int
	}{
		{name: "unknown backend", stage: "backend", category: "unknown", outcome: "unknown", cause: errors.New("private-provider-response")},
		{name: "provider response", stage: "backend", category: "upstream_http", outcome: "unknown", cause: &officialspaces.ProviderError{Status: 503, Code: "private-provider-response"}, upstream: 503},
		{name: "invalid provider status", stage: "backend", category: "unknown", outcome: "unknown", cause: &officialspaces.ProviderError{Status: 700, Code: "private-provider-response"}},
		{name: "read transport", stage: "backend", category: "read_failed", causeStage: "transport", outcome: "unknown", cause: officialspaces.ErrReadTransport},
		{name: "response verification", stage: "backend", category: "integrity", causeStage: "response_verification", outcome: "unknown", cause: officialspaces.ErrReadResponseVerification},
		{name: "deadline", stage: "backend", category: "deadline", outcome: "unknown", cause: context.DeadlineExceeded},
		{name: "transport timeout", stage: "backend", category: "timeout", outcome: "unknown", cause: storeTimeout{}},
		{name: "unverified receipt", stage: "receipt_verification", category: "invalid_response", outcome: "unknown", mutate: func(r *Receipt) { r.Verified = false }},
		{name: "wrong receipt target", stage: "receipt_verification", category: "invalid_response", outcome: "unknown", mutate: func(r *Receipt) { r.Target.RepoDID = "did:plc:private-receipt-identity" }},
		{name: "wrong receipt bytes", stage: "receipt_verification", category: "invalid_response", outcome: "unknown", mutate: func(r *Receipt) { r.SHA256 = strings.Repeat("9", 64) }},
		{name: "wrong receipt fingerprint", stage: "receipt_verification", category: "invalid_response", outcome: "unknown", mutate: func(r *Receipt) { r.Fingerprint = "private-fingerprint" }},
		{name: "wrong receipt size", stage: "receipt_verification", category: "invalid_response", outcome: "unknown", mutate: func(r *Receipt) { r.Size++ }},
		{name: "success", status: 200},
		{name: "conflict", cause: ErrConflict, status: 409},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(old) })
			r := receipt
			if tt.mutate != nil {
				tt.mutate(&r)
			}
			engine := &storeFailureEngine{fakeEngine: &fakeEngine{receipt: r}, cause: tt.cause}
			handler := mustHandler(t, Config{Token: "private-authority-token", Target: target, Engine: engine})
			response := performRequest(t, handler, "/v3/messages/store", storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{SourceKey: "private-source-key", Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: raw}}, "private-authority-token")
			status := tt.status
			if status == 0 {
				status = 502
			}
			if response.Code != status || engine.calls != 1 {
				t.Fatalf("status=%d calls=%d", response.Code, engine.calls)
			}
			if status == 502 && response.Body.String() != "{\"error\":\"StoreFailed\"}\n" {
				t.Fatalf("response changed: %s", response.Body.String())
			}
			events := storeDiagnosticEvents(t, logs.Bytes())
			if status != 502 {
				if len(events) != 0 {
					t.Fatal("success/conflict added a store warning")
				}
				return
			}
			if len(events) != 1 {
				t.Fatalf("store events=%d; want one", len(events))
			}
			event := events[0]
			causeStage := tt.causeStage
			if causeStage == "" {
				causeStage = "unknown"
			}
			if event["cause_stage"] != causeStage {
				t.Errorf("cause_stage=%v; want %v", event["cause_stage"], causeStage)
			}
			for key, want := range map[string]any{"stage": tt.stage, "category": tt.category, "commit_outcome": tt.outcome, "upstream_status": float64(tt.upstream), "status": float64(502), "code": "StoreFailed", "read_attempts": float64(0), "read_retries": float64(0)} {
				if event[key] != want {
					t.Errorf("%s=%v; want %v", key, event[key], want)
				}
			}
			assertStoreDiagnosticsPrivate(t, logs.String(), target, raw)
		})
	}
}

func TestOfficialStoreHandlerReportsReadbackAndExistingReadRetries(t *testing.T) {
	target := testOfficialEngineTarget()
	raw := []byte("Message-ID: <private-message-id@example.test>\r\n\r\nprivate-mail-body")
	fingerprint := sourceFingerprint(target.RepoDID, "", raw)
	base := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
	saved := testEngineSnapshot(target, "sha256-"+strings.Repeat("2", 64))
	saved.Messages = []MessageVersion{{URI: target.SpaceURI + "/" + target.RepoDID + "/" + mailbox.MessageCollection + "/" + fingerprint, RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: fingerprint, SHA256: rawSHA256(raw), Size: int64(len(raw)), Raw: raw}}
	saved.States = []MessageState{{LogicalMessageID: fingerprint, SnapshotID: saved.SnapshotID, Version: fingerprint, MailboxIDs: []string{standardFolderID(target.RepoDID, "inbox")}, Heads: []string{"state-" + strings.Repeat("3", 64)}, Height: 1, RevisionCount: 1}}
	for _, tt := range []struct {
		name, stage, category, outcome      string
		reason                              string
		readErr, uploadErr, commitErr       error
		retries, attempts, batches, uploads int
		corrupt, recover                    bool
		readErrorAt                         int
		repeatReadError                     bool
		allowReauthorization                bool
		wantStatus                          int
	}{
		{name: "mailbox refused", stage: "prepare", category: "reauthorization_required", outcome: "not_attempted", readErr: fmt.Errorf("private: %w", officialspaces.ErrReauthorizationRequired), readErrorAt: 1, attempts: 1, allowReauthorization: true, wantStatus: 409},
		{name: "legacy mailbox refusal", stage: "prepare", category: "reauthorization_required", outcome: "not_attempted", readErr: officialspaces.ErrReauthorizationRequired, readErrorAt: 1, attempts: 1},
		{name: "refused after commit", stage: "readback", category: "reauthorization_required", outcome: "unknown", readErr: officialspaces.ErrReauthorizationRequired, readErrorAt: 2, attempts: 2, batches: 1, uploads: 1, allowReauthorization: true},
		{name: "rate limit takes priority", stage: "prepare", category: "reauthorization_required", outcome: "not_attempted", readErr: errors.Join(officialspaces.ErrReauthorizationRequired, repository.NewRateLimitError(http.Header{"Retry-After": {"17"}})), readErrorAt: 1, attempts: 1, allowReauthorization: true, wantStatus: 429},
		{name: "preparation read failed", stage: "prepare", category: "unknown", outcome: "not_attempted", readErr: errors.New("private-provider-response"), readErrorAt: 1, attempts: 1},
		{name: "upload failed", stage: "upload", category: "unknown", outcome: "not_attempted", uploadErr: errors.New("private-provider-response"), attempts: 1, uploads: 1},
		{name: "commit reply lost", stage: "save", category: "deadline", outcome: "unknown", commitErr: context.DeadlineExceeded, attempts: 1, batches: 1, uploads: 1},
		{name: "write scope refused", stage: "save", category: "reauthorization_required", outcome: "not_attempted", commitErr: officialspaces.ErrReauthorizationRequired, attempts: 1, batches: 1, uploads: 1, allowReauthorization: true, wantStatus: 409},
		{name: "readback failed", stage: "readback", category: "unknown", outcome: "unknown", readErr: errors.New("private-provider-response"), readErrorAt: 2, attempts: 2, batches: 1, uploads: 1},
		// The error has the shape ReadOfficialSpacesStoredMessage returns after normalization.
		{name: "readback blob check", stage: "readback", category: "integrity", outcome: "unknown", reason: "blob_cid_mismatch", readErr: fmt.Errorf("%w: %w", mailboxstate.ErrContentVerification, officialspaces.BlobCheckFailure("blob_cid_mismatch", mailbox.MessageMIMEType, 20)), readErrorAt: 2, attempts: 2, batches: 1, uploads: 1},
		{name: "readback invalid", stage: "readback", category: "integrity", outcome: "unknown", corrupt: true, attempts: 2, batches: 1, uploads: 1},
		{name: "read retries exhausted", stage: "prepare", category: "upstream_http", outcome: "not_attempted", readErr: &officialspaces.ProviderError{Status: 503, Code: "private-provider-response"}, readErrorAt: 1, repeatReadError: true, attempts: 3, retries: 2},
		{name: "read retry recovered", stage: "complete", category: "ok", outcome: "verified", readErr: &officialspaces.ProviderError{Status: 503, Code: "private-provider-response"}, recover: true, readErrorAt: 1, attempts: 3, retries: 1, batches: 1, uploads: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(old) })
			writer := &storeDiagnosticWriter{fakeOfficialWriter: newFakeOfficialWriter(target), uploadErr: tt.uploadErr}
			writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreiengine"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
			writer.afterCommitErr = tt.commitErr
			reads := 0
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
				reads++
				if tt.readErr != nil && (reads == tt.readErrorAt || (tt.repeatReadError && reads >= tt.readErrorAt)) {
					return Snapshot{}, tt.readErr
				}
				if len(writer.batches) == 0 {
					return cloneOfficialEngineTestSnapshot(base), nil
				}
				snapshot := cloneOfficialEngineTestSnapshot(saved)
				if tt.corrupt {
					snapshot.Messages[0].Raw = []byte("private-corrupt-message")
				}
				return snapshot, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			handler := mustHandler(t, Config{Token: "private-authority-token", Target: target, Engine: engine})
			requestHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.allowReauthorization {
					r.Header.Set("X-Comail-Store-Reauthorization", "1")
				}
				handler.ServeHTTP(w, r)
			})
			response := performRequest(t, requestHandler, "/v3/messages/store", storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: raw}}, "private-authority-token")
			wantStatus := tt.wantStatus
			if wantStatus == 0 {
				wantStatus = 502
			}
			if tt.recover {
				wantStatus = 200
			}
			if response.Code != wantStatus || reads != tt.attempts || len(writer.batches) != tt.batches || writer.uploadCalls != tt.uploads {
				t.Fatalf("status=%d reads=%d batches=%d uploads=%d", response.Code, reads, len(writer.batches), writer.uploadCalls)
			}
			if tt.commitErr != nil && len(writer.records) != 3 {
				t.Fatal("lost-reply fixture did not retain the committed message and state")
			}
			if wantStatus == 502 && response.Body.String() != "{\"error\":\"StoreFailed\"}\n" {
				t.Fatal("public failure changed")
			}
			if wantStatus == 409 && response.Body.String() != "{\"error\":\"ReauthorizationRequired\"}\n" {
				t.Fatalf("unexpected mailbox refusal: %s", response.Body)
			}
			events := storeDiagnosticEvents(t, logs.Bytes())
			if len(events) != 1 {
				t.Fatalf("store events=%d; want one", len(events))
			}
			for key, want := range map[string]any{"stage": tt.stage, "category": tt.category, "commit_outcome": tt.outcome, "read_attempts": float64(tt.attempts), "read_retries": float64(tt.retries), "reason": tt.reason} {
				if events[0][key] != want {
					t.Errorf("%s=%v; want %v", key, events[0][key], want)
				}
			}
			if tt.retries > 0 && (events[0]["retry_category"] != "upstream_http" || events[0]["retry_upstream_status"] != float64(503)) {
				t.Errorf("retry cause lost: %v", events[0])
			}
			assertStoreDiagnosticsPrivate(t, logs.String(), target, raw)
		})
	}
}

func storeDiagnosticEvents(t *testing.T, logs []byte) []map[string]any {
	t.Helper()
	var result []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(logs), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event["msg"] != "mailbox store" {
			continue
		}
		for k := range event {
			switch k {
			case "time", "level", "msg", "status", "code", "stage", "category", "cause_stage", "commit_outcome", "upstream_status", "duration_ms", "read_attempts", "read_retries", "retry_category", "retry_upstream_status", "reason", "blob_media_type", "blob_bytes":
			default:
				t.Errorf("unexpected store field %q", k)
			}
		}
		elapsed, ok := event["duration_ms"].(float64)
		if !ok || elapsed < 0 || elapsed > 300000 {
			t.Errorf("unbounded duration: %v", event["duration_ms"])
		}
		result = append(result, event)
	}
	return result
}
func assertStoreDiagnosticsPrivate(t *testing.T, logs string, target Target, raw []byte) {
	t.Helper()
	for _, private := range []string{target.RepoDID, target.SpaceURI, target.Origin, "private-provider-response", "private-authority-token", "private-source-key", "private-message-id@example.test", "sender-private@example.test", "private-mail-body", "private-timeout-response", "private-receipt-identity", "private-fingerprint", "private-corrupt-message", sourceFingerprint(target.RepoDID, "", raw), rawSHA256(raw)} {
		if strings.Contains(logs, private) {
			t.Errorf("private value logged: %q", private)
		}
	}
}

func TestStoreHandlerKeepsRejectedRequestsQuiet(t *testing.T) {
	target := testTarget()
	input := storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: []byte("private-mail-body")}}
	for _, tt := range []struct {
		name, token string
		invalid     bool
		status      int
	}{
		{"authentication", "private-wrong-token", false, 401},
		{"validation", "private-authority-token", true, 400},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(old) })
			engine := &storeFailureEngine{fakeEngine: &fakeEngine{}, cause: errors.New("private-provider-response")}
			handler := mustHandler(t, Config{Token: "private-authority-token", Target: target, Engine: engine})
			request := input
			if tt.invalid {
				request.RecipientDID = "did:plc:private-wrong-recipient"
			}
			response := performRequest(t, handler, "/v3/messages/store", request, tt.token)
			if response.Code != tt.status || engine.calls != 0 || logs.Len() != 0 {
				t.Fatalf("status=%d calls=%d logs=%s", response.Code, engine.calls, logs.String())
			}
		})
	}
}

func TestStoreHandlerCapsElapsedTimeWithoutChangingDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		old := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		t.Cleanup(func() { slog.SetDefault(old) })
		target := testTarget()
		engine := &storeFailureEngine{fakeEngine: &fakeEngine{}, cause: context.DeadlineExceeded, delay: 301 * time.Second}
		handler := mustHandler(t, Config{Token: "private-authority-token", Target: target, Engine: engine})
		response := performRequest(t, handler, "/v3/messages/store", storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: []byte("private-mail-body")}}, "private-authority-token")
		events := storeDiagnosticEvents(t, logs.Bytes())
		if response.Code != 502 || len(events) != 1 || events[0]["duration_ms"] != float64(300000) || engine.calls != 1 {
			t.Fatalf("status=%d events=%v calls=%d", response.Code, events, engine.calls)
		}
	})
}
