package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type namedRefreshError struct{}

func (namedRefreshError) Error() string          { return "private-provider-response" }
func (namedRefreshError) OAuthErrorName() string { return "invalid_request" }

type failingSubmissionInventoryEngine struct {
	*submissionTestEngine
	cause error
}

func (engine *failingSubmissionInventoryEngine) SubmissionInventory(context.Context, string, string, int) (SubmissionPage, error) {
	return SubmissionPage{}, engine.cause
}

func TestAuthorityFailureCausesRemainActionableAndPrivate(t *testing.T) {
	target := testOfficialEngineTarget()
	caps := fullCapabilities(target)
	caps.NativeInventory = true
	sourceEngine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) { return Snapshot{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	sourceEngine.readInventory = func(context.Context) (Snapshot, error) {
		return Snapshot{}, errors.New("private-source-record-and-credential")
	}
	acquisition := spacecredential.AcquisitionFailure("credential_exchange", "http_status", 503, errors.New("private-source-record-and-credential"))
	var acquisitionDetails *spacecredential.AcquisitionError
	if !errors.As(acquisition, &acquisitionDetails) {
		t.Fatal("missing acquisition fixture")
	}
	redactedAcquisition := acquisitionDetails.Redacted(officialspaces.ErrReadCredential)
	refresh := spacecredential.AcquisitionFailure("credential_delegation", "token_refresh", 400, namedRefreshError{})
	if !errors.As(refresh, &acquisitionDetails) {
		t.Fatal("missing refresh fixture")
	}
	redactedRefresh := acquisitionDetails.Redacted(officialspaces.ErrReadCredential)
	for _, test := range []struct {
		name                                     string
		config                                   Config
		route, token                             string
		input                                    any
		code, category, stage, reason, causeType string
		upstream                                 int
		upstreamError                            string
	}{
		{name: "submission token refresh", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: redactedRefresh}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "read_failed", stage: "credential_delegation", reason: "token_refresh", causeType: "*spacecredential.AcquisitionError", upstream: 400, upstreamError: "invalid_request"},
		{name: "source read", config: Config{Token: "authority", Target: target, Engine: sourceEngine}, route: "/v3/inventory", token: "authority", input: inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "InventoryFailed", category: "unknown", stage: "source", causeType: "*errors.errorString"},
		{name: "invalid response", config: Config{Token: "authority", Target: target, Engine: &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, page: InventoryPage{SnapshotID: "sha256-" + strings.Repeat("1", 64)}}}, route: "/v3/inventory", token: "authority", input: inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "InventoryFailed", category: "invalid_response", stage: "validation", reason: "standard_folders", causeType: "authorityv3.inventoryValidationError"},
		{name: "submission provider", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: &officialspaces.ProviderError{Status: 503, Code: "private-provider-response"}}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "upstream_http", stage: "handler", causeType: "*officialspaces.ProviderError", upstream: 503},
		{name: "submission credential exchange", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: redactedAcquisition}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "read_failed", stage: "credential_exchange", reason: "http_status", causeType: "*spacecredential.AcquisitionError", upstream: 503},
		{name: "submission credential", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: officialspaces.ErrReadCredential}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "read_failed", stage: "credential", causeType: "*fmt.wrapError"},
		{name: "submission transport", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: officialspaces.ErrReadTransport}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "read_failed", stage: "transport", causeType: "*fmt.wrapError"},
		{name: "submission connection reset", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: officialspaces.TransportFailure("connection_reset")}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "read_failed", stage: "transport", reason: "connection_reset", causeType: "*officialspaces.TransportError"},
		{name: "submission target mismatch", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: repository.ErrTarget}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "target", stage: "handler", causeType: "*errors.errorString"},
		{name: "submission repo PDS endpoint malformed", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: repository.TargetMismatch("repo_pds_endpoint")}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "target", stage: "handler", reason: "repo_pds_endpoint", causeType: "*repository.TargetMismatchError"},
		{name: "submission response verification", config: Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: officialspaces.ErrReadResponseVerification}}, route: "/v3/submissions/inventory", token: "inbox", input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, code: "SubmissionFailed", category: "integrity", stage: "response_verification", causeType: "*fmt.wrapError"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, test.config)
			response := performRequest(t, handler, test.route, test.input, test.token)
			wantBody := "{\"error\":\"" + test.code + "\"}\n"
			if test.category == "target" {
				wantBody = "{\"category\":\"target\",\"error\":\"" + test.code + "\"}\n"
			}
			if response.Code != http.StatusBadGateway || response.Body.String() != wantBody {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if id, _ := event["binding_id"].(string); id == "" {
				t.Error("failure log has no binding_id")
			}
			if got, _ := event["upstream_error"].(string); got != test.upstreamError {
				t.Errorf("upstream_error=%q; want %q", got, test.upstreamError)
			}
			for key, want := range map[string]any{"code": test.code, "category": test.category, "stage": test.stage, "reason": test.reason, "cause_type": test.causeType, "upstream_status": float64(test.upstream)} {
				if event[key] != want {
					t.Errorf("%s=%v; want %v", key, event[key], want)
				}
			}
			for _, private := range []string{"private-source-record-and-credential", "private-provider-response", target.RepoDID, target.SpaceURI, target.Origin} {
				if strings.Contains(logs.String(), private) {
					t.Errorf("private data logged: %q", private)
				}
			}
		})
	}
}

type movedStoreEngine struct{ *fakeEngine }

func (movedStoreEngine) Store(context.Context, StoreInput) (Receipt, error) {
	return Receipt{}, repository.TargetMismatch("repo_pds_origin")
}

func TestMovedMemberPDSIsAConflictLoggedOnce(t *testing.T) {
	target := testOfficialEngineTarget()
	moved := repository.TargetMismatch("repo_pds_origin")
	caps := fullCapabilities(target)
	imapCaps := caps
	imapCaps.NativeIMAPMailbox = true
	raw := []byte("Message-ID: <moved@test>\r\nSubject: moved\r\n\r\nbody")
	for _, test := range []struct {
		name, route, token, oldCode string
		engine                      func(t *testing.T) Engine
		input                       any
	}{
		{name: "outgoing queue", route: "/v3/submissions/inventory", token: "inbox", oldCode: "SubmissionFailed",
			engine: func(*testing.T) Engine {
				return &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: moved}
			},
			input: submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}},
		{name: "inventory", route: "/v3/inventory", token: "authority", oldCode: "InventoryFailed",
			engine: func(t *testing.T) Engine {
				engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) { return Snapshot{}, nil })
				if err != nil {
					t.Fatal(err)
				}
				engine.readInventory = func(context.Context) (Snapshot, error) { return Snapshot{}, moved }
				return engine
			},
			input: inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}},
		{name: "snapshot", route: "/v3/snapshot", token: "authority", oldCode: "SnapshotFailed",
			engine: func(*testing.T) Engine { return &fakeEngine{capabilities: caps, snapshotErr: moved} },
			input:  snapshotRequest{Version: ProtocolVersion, Target: target}},
		{name: "IMAP subscriptions", route: "/v3/imap/subscriptions/read", token: "authority", oldCode: "ReadFailed",
			engine: func(*testing.T) Engine {
				return &imapSubscriptionTestEngine{fakeEngine: &fakeEngine{capabilities: imapCaps}, readErr: moved}
			},
			input: imapSubscriptionsRequest{Version: ProtocolVersion, Target: target}},
		{name: "store", route: "/v3/messages/store", token: "authority", oldCode: "StoreFailed",
			engine: func(*testing.T) Engine { return movedStoreEngine{&fakeEngine{capabilities: caps}} },
			input: storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID,
				Placement: Placement{SourceKey: "jmap:email-1", Folders: []FolderSelection{{SourceKey: "jmap:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: raw}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: test.engine(t)})
			for range 3 {
				for _, understands := range []bool{true, false} {
					body, err := json.Marshal(test.input)
					if err != nil {
						t.Fatal(err)
					}
					request := httptest.NewRequest(http.MethodPost, test.route, bytes.NewReader(body))
					request.Header.Set("Authorization", "Bearer "+test.token)
					request.Header.Set("Content-Type", "application/json")
					status, code := http.StatusBadGateway, test.oldCode
					if understands {
						request.Header.Set("X-Comail-PDS-Moved", "1")
						status, code = http.StatusConflict, "PDSMoved"
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					if response.Code != status || strings.TrimSpace(response.Body.String()) != `{"error":"`+code+`"}` {
						t.Fatalf("understands=%v status=%d body=%s", understands, response.Code, response.Body.String())
					}
				}
			}
			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			if len(lines) != 1 {
				t.Fatalf("want one log line, got %d: %s", len(lines), logs.String())
			}
			var event map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &event); err != nil {
				t.Fatal(err)
			}
			if event["level"] != "WARN" || event["msg"] != "member PDS moved; reads refused until an operator rebinds" || event["binding_id"] == "" {
				t.Fatalf("log=%v", event)
			}
			for _, private := range []string{target.RepoDID, target.SpaceURI, target.Origin} {
				if strings.Contains(logs.String(), private) {
					t.Errorf("private data logged: %q", private)
				}
			}
		})
	}
}

func TestSubmissionReadsReportReauthorizationAndCallerCancellation(t *testing.T) {
	target := testOfficialEngineTarget()
	caps := fullCapabilities(target)
	for _, test := range []struct {
		name     string
		cause    error
		canceled bool
		status   int
		body     string
		level    string
		msg      string
	}{
		{name: "member grant no longer covers the Space", cause: fmt.Errorf("officialspaces: acquire read credential failed: %w", officialspaces.ErrReauthorizationRequired), status: http.StatusConflict, body: `{"error":"ReauthorizationRequired"}`},
		{name: "caller gave up", cause: context.Canceled, canceled: true, status: statusClientClosedRequest, body: `{"error":"SubmissionFailed"}`, level: "INFO", msg: "authority request canceled by caller"},
		{name: "internal deadline with live caller", cause: context.DeadlineExceeded, status: http.StatusBadGateway, body: `{"error":"SubmissionFailed"}`, level: "WARN", msg: "authority request failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &failingSubmissionInventoryEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, cause: test.cause}})
			body, err := json.Marshal(submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.canceled {
				cancel()
			}
			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v3/submissions/inventory", bytes.NewReader(body))
			request.Header.Set("Authorization", "Bearer inbox")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status || strings.TrimSpace(response.Body.String()) != test.body {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if test.level == "" {
				if logs.Len() != 0 {
					t.Fatalf("unexpected log: %s", logs.String())
				}
				return
			}
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("want exactly one %s event: %v; logs=%s", test.level, err, logs.String())
			}
			if event["level"] != test.level || event["msg"] != test.msg || event["code"] != "SubmissionFailed" {
				t.Fatalf("event = %v", event)
			}
			if id, _ := event["binding_id"].(string); id == "" {
				t.Fatal("event has no binding_id")
			}
		})
	}
}

func TestMailboxFailuresLogTheirCause(t *testing.T) {
	target := testOfficialEngineTarget()
	caps := fullCapabilities(target)
	caps.NativeIMAPMailbox, caps.NativeDraftReplace = true, true
	private := errors.New("private-provider-detail")
	heads := []string{"state-" + strings.Repeat("3", 64)}
	mutation := StateMutation{
		SnapshotID: "sha256-" + strings.Repeat("1", 64), LogicalMessageID: "sha256-" + strings.Repeat("2", 64),
		OperationID: "op", ExpectedHeads: heads,
		ExpectedHeadsDigest: headsDigest("comail-message-state-heads-v1\x00", heads), ExpectedStateDigest: "sha256-" + strings.Repeat("5", 64),
		ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: "sha256-" + strings.Repeat("6", 64),
		MailboxIDs: []string{"folder-" + strings.Repeat("7", 64)}, Keywords: []string{},
	}
	raw := []byte("Subject: draft\r\n\r\nbody")
	draftVersion := sourceFingerprint(target.RepoDID, "draft", raw)
	draftMutation := StateMutation{SnapshotID: mutation.SnapshotID, LogicalMessageID: mailbox.LogicalMessageID(target.RepoDID, "draft", draftVersion), OperationID: "save", ExpectedHeads: heads, ExpectedHeadsDigest: mutation.ExpectedHeadsDigest, ExpectedStateDigest: mutation.ExpectedStateDigest, ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: draftVersion, MailboxIDs: mutation.MailboxIDs, Keywords: []string{"$draft"}}
	folderID := "folder-" + strings.Repeat("a", 64)
	stateInput := stateRequest{Version: ProtocolVersion, Target: target, Mutation: mutation}
	imapInput := imapMailboxRequest{Version: ProtocolVersion, Target: target, FolderID: folderID, Limit: 1}
	snapshotInput := snapshotRequest{Version: ProtocolVersion, Target: target}
	subscribed := true
	for _, test := range []struct {
		name, route                              string
		engine                                   Engine
		input                                    any
		canceled                                 bool
		status                                   int
		code, category, stage, reason, causeType string
	}{
		{name: "snapshot provider failure", route: "/v3/snapshot", engine: &fakeEngine{capabilities: caps, snapshotErr: private}, input: snapshotInput, status: 502, code: "SnapshotFailed", category: "unknown", stage: "handler", causeType: "*errors.errorString"},
		{name: "snapshot internal deadline", route: "/v3/snapshot", engine: &fakeEngine{capabilities: caps, snapshotErr: context.DeadlineExceeded}, input: snapshotInput, status: 502, code: "SnapshotFailed", category: "deadline", stage: "handler", causeType: "context.deadlineExceededError"},
		{name: "snapshot caller gave up", route: "/v3/snapshot", engine: &fakeEngine{capabilities: caps, snapshotErr: context.Canceled}, input: snapshotInput, canceled: true, status: statusClientClosedRequest, code: "SnapshotFailed"},
		{name: "snapshot invalid", route: "/v3/snapshot", engine: &fakeEngine{capabilities: caps}, input: snapshotInput, status: 502, code: "SnapshotFailed", category: "invalid_response", stage: "validation", reason: "snapshot", causeType: "authorityv3.inventoryValidationError"},
		{name: "snapshot invalid after caller gave up", route: "/v3/snapshot", engine: &fakeEngine{capabilities: caps}, input: snapshotInput, canceled: true, status: statusClientClosedRequest, code: "SnapshotFailed"},
		{name: "append failure", route: "/v3/state/append", engine: &fakeEngine{capabilities: caps, appendErr: private}, input: stateInput, status: 502, code: "AppendFailed", category: "unknown", stage: "handler", causeType: "*errors.errorString"},
		{name: "append caller gave up", route: "/v3/state/append", engine: &fakeEngine{capabilities: caps, appendErr: context.Canceled}, input: stateInput, canceled: true, status: statusClientClosedRequest, code: "AppendFailed"},
		{name: "append invalid result", route: "/v3/state/append", engine: &fakeEngine{capabilities: caps}, input: stateInput, status: 502, code: "AppendFailed", category: "invalid_response", stage: "validation", reason: "message_state", causeType: "authorityv3.inventoryValidationError"},
		{name: "draft failure", route: "/v3/drafts", engine: &draftHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: private}, input: draftRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, SourceKey: "draft", Message: protocolMessage{Raw: raw}, Mutation: draftMutation}, status: 502, code: "AppendFailed", category: "unknown", stage: "handler", causeType: "*errors.errorString"},
		{name: "folder failure", route: "/v3/folders/append", engine: &fakeFolderEngine{fakeEngine: &fakeEngine{capabilities: caps}, folderErr: private}, input: folderRequest{Version: ProtocolVersion, Target: target, Mutation: testFolderMutation(target, folderID)}, status: 502, code: "AppendFailed", category: "unknown", stage: "handler", causeType: "*errors.errorString"},
		{name: "imap mailbox failure", route: "/v3/imap/mailbox", engine: &imapTestEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: private}, input: imapInput, status: 502, code: "IMAPMailboxFailed", category: "unknown", stage: "handler", causeType: "*errors.errorString"},
		{name: "imap mailbox caller gave up", route: "/v3/imap/mailbox", engine: &imapTestEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: context.Canceled}, input: imapInput, canceled: true, status: statusClientClosedRequest, code: "IMAPMailboxFailed"},
		{name: "imap copy failure", route: "/v3/imap/copy", engine: &failingCopyEngine{fakeEngine: &fakeEngine{capabilities: caps}, err: private}, input: imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy", SnapshotID: mutation.SnapshotID, SourceFolderID: folderID, SourceUIDValidity: 2, DestinationFolderID: mutation.MailboxIDs[0], Items: []imapCopyItem{{UID: 3, LogicalMessageID: mutation.LogicalMessageID, Version: mutation.Version}}}, status: 502, code: "CopyFailed", category: "unknown", stage: "handler", causeType: "*errors.errorString"},
		{name: "imap subscription failure", route: "/v3/imap/subscriptions/set", engine: &imapSubscriptionTestEngine{fakeEngine: &fakeEngine{capabilities: caps}, setErr: private}, input: imapSubscriptionSetRequest{Version: ProtocolVersion, Target: target, OperationID: "subscribe", MailboxName: "inbox", Subscribed: &subscribed}, status: 502, code: "SetFailed", category: "unknown", stage: "handler", causeType: "*errors.errorString"},
		{name: "imap mailbox invalid view", route: "/v3/imap/mailbox", engine: &imapTestEngine{fakeEngine: &fakeEngine{capabilities: caps}}, input: imapInput, status: 502, code: "IMAPMailboxFailed", category: "invalid_response", stage: "validation", reason: "imap_mailbox_view", causeType: "authorityv3.inventoryValidationError"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: test.engine})
			body, err := json.Marshal(test.input)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.canceled {
				cancel()
			}
			request := httptest.NewRequestWithContext(ctx, http.MethodPost, test.route, bytes.NewReader(body))
			request.Header.Set("Authorization", "Bearer authority")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status || strings.TrimSpace(response.Body.String()) != `{"error":"`+test.code+`"}` {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var failure map[string]any
			for _, line := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n")) {
				var event map[string]any
				if err := json.Unmarshal(line, &event); err != nil {
					t.Fatalf("log line %q: %v", line, err)
				}
				if test.canceled && event["level"] != "INFO" {
					t.Errorf("canceled request logged %v", event)
				}
				if event["code"] == test.code {
					failure = event
				}
			}
			if failure == nil {
				t.Fatalf("no event for %s; logs=%s", test.code, logs.String())
			}
			if id, _ := failure["binding_id"].(string); id == "" {
				t.Error("event has no binding_id")
			}
			if test.canceled {
				if failure["msg"] != "authority request canceled by caller" {
					t.Errorf("event = %v", failure)
				}
				return
			}
			if failure["level"] != "WARN" || failure["msg"] != "authority request failed" {
				t.Errorf("event = %v", failure)
			}
			for key, want := range map[string]any{"category": test.category, "stage": test.stage, "reason": test.reason, "cause_type": test.causeType} {
				if failure[key] != want {
					t.Errorf("%s=%v; want %v", key, failure[key], want)
				}
			}
			for _, value := range []string{"private-provider-detail", target.RepoDID, target.SpaceURI, folderID} {
				if strings.Contains(logs.String(), value) {
					t.Errorf("private data logged: %q", value)
				}
			}
		})
	}
}

type failingCopyEngine struct {
	*fakeEngine
	err error
}

func (engine *failingCopyEngine) CopyIMAP(context.Context, imapCopyRequest) (imapCopyResult, error) {
	return imapCopyResult{}, engine.err
}

type failingStoreEngine struct {
	*fakeEngine
	cause error
}

func (engine failingStoreEngine) Store(context.Context, StoreInput) (Receipt, error) {
	return Receipt{}, engine.cause
}

func TestStoreFailureLogsItsCause(t *testing.T) {
	target := testOfficialEngineTarget()
	caps := fullCapabilities(target)
	raw := []byte("Message-ID: <store@test>\r\nSubject: store\r\n\r\nbody")
	for _, test := range []struct {
		name                               string
		engine                             Engine
		category, stage, reason, causeType string
	}{
		{"transport", failingStoreEngine{&fakeEngine{capabilities: caps}, officialspaces.TransportFailure("connection_reset")}, "read_failed", "transport", "connection_reset", "*officialspaces.TransportError"},
		{"receipt", &fakeEngine{capabilities: caps}, "invalid_response", "validation", "store_receipt", "authorityv3.inventoryValidationError"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: test.engine})
			response := performRequest(t, handler, "/v3/messages/store", storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID,
				Placement: Placement{SourceKey: "jmap:email-1", Folders: []FolderSelection{{SourceKey: "jmap:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: raw}}, "authority")
			if response.Code != http.StatusBadGateway || strings.TrimSpace(response.Body.String()) != `{"error":"StoreFailed"}` {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var event map[string]any
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				var candidate map[string]any
				if json.Unmarshal([]byte(line), &candidate) == nil && candidate["msg"] == "authority request failed" {
					event = candidate
				}
			}
			if id, _ := event["binding_id"].(string); id == "" {
				t.Fatalf("no authority failure log with a binding_id: %s", logs.String())
			}
			for key, want := range map[string]any{"code": "StoreFailed", "category": test.category, "stage": test.stage, "reason": test.reason, "cause_type": test.causeType} {
				if event[key] != want {
					t.Errorf("%s=%v; want %v", key, event[key], want)
				}
			}
			for _, private := range []string{target.RepoDID, target.SpaceURI, target.Origin, "store@test"} {
				if strings.Contains(logs.String(), private) {
					t.Errorf("private data logged: %q", private)
				}
			}
		})
	}
}

func TestCanceledStoreLogsOnlyAtInfo(t *testing.T) {
	target := testOfficialEngineTarget()
	caps := fullCapabilities(target)
	raw := []byte("Message-ID: <store@test>\r\nSubject: store\r\n\r\nbody")
	for _, test := range []struct {
		name   string
		engine Engine
	}{
		{"engine failure", failingStoreEngine{&fakeEngine{capabilities: caps}, context.Canceled}},
		{"invalid receipt", &fakeEngine{capabilities: caps}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: test.engine})
			body, err := json.Marshal(storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID,
				Placement: Placement{SourceKey: "jmap:email-1", Folders: []FolderSelection{{SourceKey: "jmap:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: raw}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			request := httptest.NewRequest(http.MethodPost, "/v3/messages/store", bytes.NewReader(body)).WithContext(ctx)
			request.Header.Set("Authorization", "Bearer authority")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != statusClientClosedRequest {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			stored := false
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				var event map[string]any
				if err := json.Unmarshal([]byte(line), &event); err != nil {
					t.Fatal(err)
				}
				if event["level"] != "INFO" {
					t.Errorf("canceled store logged above INFO: %s", line)
				}
				if event["msg"] == "mailbox store" {
					stored = event["status"] == float64(statusClientClosedRequest)
				}
			}
			if !stored {
				t.Fatalf("no mailbox store line with status 499: %s", logs.String())
			}
		})
	}
}

func TestInventorySourceFailureLogsTheProviderErrorName(t *testing.T) {
	target := testOfficialEngineTarget()
	engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) { return Snapshot{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	engine.readInventory = func(context.Context) (Snapshot, error) {
		return Snapshot{}, &officialspaces.ProviderError{Status: http.StatusBadRequest, Code: "FutureRev", Method: "com.atproto.space.listRepoOps"}
	}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: engine})
	response := performRequest(t, handler, "/v3/inventory", inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}, "authority")
	if response.Code != http.StatusBadGateway {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{"stage": "source", "category": "upstream_http", "upstream_status": float64(400), "upstream_error": "FutureRev", "upstream_method": "com.atproto.space.listRepoOps"} {
		if event[key] != want {
			t.Errorf("%s=%v; want %v", key, event[key], want)
		}
	}
}

// A mailbox whose Space Host cannot send is an expected answer, not a broker
// fault, so it logs at INFO. Every other 5xx, including other 501 codes,
// stays WARN. The answer itself does not change.
func TestUnsupportedSendingLogsAtInfo(t *testing.T) {
	target := testOfficialEngineTarget()
	for _, test := range []struct {
		name, code, level, msg string
		status                 int
		viaInventory           bool
	}{
		{name: "sending unsupported", code: "NativeSubmissionUnsupported", status: http.StatusNotImplemented, viaInventory: true, level: "INFO", msg: "authority request refused: sending unsupported"},
		{name: "other 501", code: "NativeDraftUnsupported", status: http.StatusNotImplemented, level: "WARN", msg: "authority request failed"},
		{name: "unsupported code on another 5xx", code: "NativeSubmissionUnsupported", status: http.StatusBadGateway, level: "WARN", msg: "authority request failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			response := httptest.NewRecorder()
			if test.viaInventory {
				// The engine cannot send, as for a member without the submission grant.
				handler := mustHandler(t, Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: &fakeEngine{capabilities: fullCapabilities(target)}})
				body, err := json.Marshal(submissionInventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1})
				if err != nil {
					t.Fatal(err)
				}
				request := httptest.NewRequest(http.MethodPost, "/v3/submissions/inventory", bytes.NewReader(body))
				request.Header.Set("Authorization", "Bearer inbox")
				request.Header.Set("Content-Type", "application/json")
				handler.ServeHTTP(response, request)
			} else {
				writeError(response, test.status, test.code)
			}
			if response.Code != test.status || strings.TrimSpace(response.Body.String()) != `{"error":"`+test.code+`"}` {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("want exactly one %s event: %v; logs=%s", test.level, err, logs.String())
			}
			if event["level"] != test.level || event["msg"] != test.msg || event["code"] != test.code {
				t.Fatalf("event = %v", event)
			}
		})
	}
}
