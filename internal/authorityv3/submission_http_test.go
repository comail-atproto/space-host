package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type submissionReadFailure struct {
	unusedHabitatCredentials
	origin     string
	acquireErr error
	status     int
	code       string
}

func (f submissionReadFailure) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return f.origin, nil, nil
}

func (submissionReadFailure) SubmissionCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return true, nil
}

func (f submissionReadFailure) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return f, f.acquireErr
}

func (submissionReadFailure) Close() {}

func (f submissionReadFailure) Do(_ context.Context, req *http.Request, _ string) (*http.Response, error) {
	body, err := json.Marshal(map[string]string{"error": f.code, "message": "private-reply"})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		Request: req, StatusCode: f.status, Header: http.Header{"Retry-After": {"120"}},
		Body: io.NopCloser(bytes.NewReader(body)),
	}, nil
}

func TestSubmissionReadsKeepPDSResponses(t *testing.T) {
	target := testOfficialEngineTarget()
	body, err := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	provider := func(status int, code string) submissionReadFailure {
		return submissionReadFailure{origin: target.Origin, status: status, code: code}
	}
	for _, tc := range []struct {
		name     string
		reader   submissionReadFailure
		moved    bool
		status   int
		retry    string
		category string
		upstream int
		code     string
	}{
		{"forbidden", provider(403, "InvalidCredential"), false, 502, "", "unauthorized", 403, "InvalidCredential"},
		{"unauthorized", provider(401, "private-code"), false, 502, "", "unauthorized", 401, ""},
		{"not found", provider(404, "BlobNotFound"), false, 502, "", "not_found", 404, "BlobNotFound"},
		{"unwritten 400", provider(400, "RepoNotFound"), false, 502, "", "unwritten", 400, "RepoNotFound"},
		{"unwritten 404", provider(404, "RepoNotFound"), false, 502, "", "unwritten", 404, "RepoNotFound"},
		{"invalid request", provider(400, "InvalidRequest"), false, 502, "", "upstream_http", 400, "InvalidRequest"},
		{"unknown", provider(503, "private-code"), false, 502, "", "upstream_http", 503, ""},
		{"provider limit", provider(429, "RateLimitExceeded"), false, 429, "120", "upstream_http", 429, ""},
		{"reader limit", submissionReadFailure{origin: target.Origin, acquireErr: repository.NewRateLimitError(http.Header{"Retry-After": {"42"}})}, false, 429, "42", "upstream_http", 429, ""},
		{"moved", submissionReadFailure{origin: "https://other.example"}, true, 409, "", "", 0, ""},
		{"legacy moved", submissionReadFailure{origin: "https://other.example"}, false, 502, "", "", 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := officialspaces.New(officialspaces.Config{
				Origin: target.Origin, SpaceAuthorityDID: inventoryPDSDID, RepoDID: target.RepoDID,
				SpaceKey: "primary", Epoch: target.Epoch, RepoSigningKeys: tc.reader,
				ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate,
			}, tc.reader, tc.reader)
			if err != nil {
				t.Fatal(err)
			}
			engine, err := NewOfficialEngine(client, target)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := NewHandler(Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			for _, action := range []string{"claim", "message"} {
				logs.Reset()
				req := httptest.NewRequest(http.MethodPost, "/v3/submissions/"+action, bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer relay")
				req.Header.Set("Content-Type", "application/json")
				if tc.moved {
					req.Header.Set("X-Comail-PDS-Moved", "1")
				}
				resp := httptest.NewRecorder()
				handler.ServeHTTP(resp, req)
				if resp.Code != tc.status || resp.Header().Get("Retry-After") != tc.retry || bytes.Contains(resp.Body.Bytes(), []byte("PDSMoved")) != tc.moved {
					t.Errorf("%s: status=%d retry=%q body=%s", action, resp.Code, resp.Header().Get("Retry-After"), resp.Body)
				}
				if strings.Contains(logs.String(), "private-") || strings.Contains(resp.Body.String(), "private-") {
					t.Errorf("%s: provider details leaked", action)
				}
				if tc.category != "" {
					var event map[string]any
					if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
						t.Fatal(err)
					}
					code, _ := event["upstream_error"].(string)
					if event["category"] != tc.category || event["upstream_status"] != float64(tc.upstream) || code != tc.code {
						t.Errorf("%s: category=%v upstream_status=%v upstream_error=%q", action, event["category"], event["upstream_status"], code)
					}
				}
			}
		})
	}
}

func TestSubmissionRolesAreSeparateAndOldCapabilitiesShapeIsUnchanged(t *testing.T) {
	target := testTarget()
	engine := &fakeEngine{capabilities: fullCapabilities(target)}
	handler, err := NewHandler(Config{
		Token: "ordinary-authority-secret", SubmissionInboxToken: "inbox-submission-secret",
		SubmissionRelayToken: "relay-submission-secret", Target: target, Engine: engine,
	})
	if err != nil {
		t.Fatal(err)
	}

	capabilitiesBody, err := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	capabilities := serveSubmissionRequest(handler, "/v3/capabilities", "ordinary-authority-secret", capabilitiesBody)
	if capabilities.Code != http.StatusOK {
		t.Fatalf("ordinary capability status=%d body=%s", capabilities.Code, capabilities.Body.String())
	}
	var oldShape map[string]json.RawMessage
	if err := json.Unmarshal(capabilities.Body.Bytes(), &oldShape); err != nil {
		t.Fatal(err)
	}
	if _, present := oldShape["nativeSubmission"]; present {
		t.Fatalf("old capabilities response gained a field: %s", capabilities.Body.String())
	}

	requestBody, err := json.Marshal(submissionIntentRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, token string
		want        int
	}{
		{"/v3/submissions/intent", "ordinary-authority-secret", http.StatusUnauthorized},
		{"/v3/submissions/intent", "relay-submission-secret", http.StatusUnauthorized},
		{"/v3/submissions/claim", "inbox-submission-secret", http.StatusUnauthorized},
		{"/v3/submissions/message", "inbox-submission-secret", http.StatusUnauthorized},
	} {
		response := serveSubmissionRequest(handler, test.path, test.token, requestBody)
		if response.Code != test.want {
			t.Fatalf("%s with wrong role status=%d, want %d", test.path, response.Code, test.want)
		}
	}
	roleRequest := serveSubmissionRequest(handler, "/v3/submissions/intent", "inbox-submission-secret", requestBody)
	if roleRequest.Code != http.StatusNotImplemented {
		t.Fatalf("valid Inbox role passed auth but unsupported engine had status=%d, want 501", roleRequest.Code)
	}
}

func TestSubmissionReadRequiresRelayRoleAndMatchingAttemptToken(t *testing.T) {
	target := testTarget()
	engine := &fakeEngine{capabilities: fullCapabilities(target)}
	handler, err := NewHandler(Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: engine})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(submissionMessageRequest{Version: ProtocolVersion, Target: target, SubmissionMessageInput: SubmissionMessageInput{
		OperationID: "send-1", RequestDigest: "sha256-" + string(bytes.Repeat([]byte("a"), 64)), Attempt: 1, ClaimToken: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}})
	if err != nil {
		t.Fatal(err)
	}
	response := serveSubmissionRequest(handler, "/v3/submissions/message", "relay", body)
	if response.Code != http.StatusNotImplemented {
		t.Fatalf("Relay role with no submission engine status=%d, want 501", response.Code)
	}
}

func TestSubmissionInventoryRequiresSnapshotForCursor(t *testing.T) {
	target := testTarget()
	engine := &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}}
	handler, err := NewHandler(Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: engine})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(submissionInventoryRequest{Version: ProtocolVersion, Target: target, After: "operation-1", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	response := serveSubmissionRequest(handler, "/v3/submissions/inventory", "inbox", body)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("cursor without snapshot status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRelayResolvesOnlyAnExactRegisteredActorTarget(t *testing.T) {
	first := testTarget()
	engine := &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(first)}}
	mux, err := NewMultiplexerWithSubmissionTokens("authority", "inbox", "relay", []Binding{{Target: first, Engine: engine}})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(submissionTargetRequest{Version: ProtocolVersion, ActorDID: first.RepoDID})
	if err != nil {
		t.Fatal(err)
	}
	wrongRole := serveSubmissionRequest(mux, "/v3/submissions/resolve", "inbox", body)
	if wrongRole.Code != http.StatusUnauthorized {
		t.Fatalf("Inbox resolver status=%d", wrongRole.Code)
	}
	resolved := serveSubmissionRequest(mux, "/v3/submissions/resolve", "relay", body)
	if resolved.Code != http.StatusOK {
		t.Fatalf("Relay resolver status=%d body=%s", resolved.Code, resolved.Body.String())
	}
	var response submissionTargetResponse
	if err := json.Unmarshal(resolved.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Target != first || !response.Supported {
		t.Fatalf("resolved target=%+v supported=%t", response.Target, response.Supported)
	}

	missing, err := json.Marshal(submissionTargetRequest{Version: ProtocolVersion, ActorDID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"})
	if err != nil {
		t.Fatal(err)
	}
	if result := serveSubmissionRequest(mux, "/v3/submissions/resolve", "relay", missing); result.Code != http.StatusNotFound {
		t.Fatalf("unregistered actor status=%d", result.Code)
	}

	second := first
	second.Origin = "https://other-spaces.example"
	second.SpaceURI = strings.Replace(second.SpaceURI, "/primary", "/other", 1)
	mux, err = NewMultiplexerWithSubmissionTokens("authority", "inbox", "relay", []Binding{
		{Target: first, Engine: engine}, {Target: second, Engine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(second)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result := serveSubmissionRequest(mux, "/v3/submissions/resolve", "relay", body); result.Code != http.StatusConflict {
		t.Fatalf("ambiguous actor target status=%d", result.Code)
	}
}

func TestMultiplexerDispatchesSubmissionRoutesByRoleToken(t *testing.T) {
	target := testTarget()
	engine := &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}}
	mux, err := NewMultiplexerWithSubmissionTokens("authority", "inbox", "relay", []Binding{{Target: target, Engine: engine}})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(submissionIntentRequest{Version: ProtocolVersion, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, token string
		want        int
	}{
		{"ordinary token is denied", "authority", http.StatusUnauthorized},
		{"Relay token is denied", "relay", http.StatusUnauthorized},
		{"Inbox token reaches handler", "inbox", http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := serveSubmissionRequest(mux, "/v3/submissions/intent", test.token, body)
			if response.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

type submissionTestEngine struct{ *fakeEngine }

func (*submissionTestEngine) SubmissionCollectionsGranted(context.Context) (bool, error) {
	return true, nil
}

type legacySubmissionTestEngine struct{ *submissionTestEngine }

func (*legacySubmissionTestEngine) SubmissionCollectionsGranted(context.Context) (bool, error) {
	return false, nil
}
func (*legacySubmissionTestEngine) SubmissionReauthorizationRequired(context.Context) (bool, error) {
	return true, nil
}

type submissionGrantOutageTestEngine struct{ *legacySubmissionTestEngine }

func (*submissionGrantOutageTestEngine) SubmissionCollectionsGranted(context.Context) (bool, error) {
	return false, errors.New("synthetic authority read failure")
}

func (*submissionTestEngine) CreateSubmission(context.Context, SubmissionIntentInput) (SubmissionState, error) {
	return SubmissionState{}, nil
}
func (*submissionTestEngine) ClaimSubmission(context.Context, SubmissionClaimInput) (SubmissionState, error) {
	return SubmissionState{}, nil
}
func (*submissionTestEngine) CancelSubmission(context.Context, SubmissionCancelInput) (SubmissionState, error) {
	return SubmissionState{}, nil
}
func (*submissionTestEngine) RecordSubmissionResult(context.Context, SubmissionResultInput) (SubmissionState, error) {
	return SubmissionState{}, nil
}
func (*submissionTestEngine) SubmissionInventory(context.Context, string, string, int) (SubmissionPage, error) {
	return SubmissionPage{}, nil
}
func (*submissionTestEngine) SubmissionByOperation(context.Context, string) (SubmissionPage, error) {
	return SubmissionPage{}, nil
}
func (*submissionTestEngine) ReadSubmissionMessage(context.Context, SubmissionMessageInput) (SubmissionMessage, error) {
	return SubmissionMessage{}, nil
}

func TestLegacyMailboxGrantCannotAdvertiseOrResolveSubmission(t *testing.T) {
	target := testTarget()
	legacy := &legacySubmissionTestEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}}}
	handler, err := NewHandler(Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: legacy})
	if err != nil {
		t.Fatal(err)
	}
	capabilityBody, _ := json.Marshal(submissionCapabilitiesRequest{Version: ProtocolVersion, Target: target})
	response := serveSubmissionRequest(handler, "/v3/submissions/capabilities", "inbox", capabilityBody)
	if response.Code != http.StatusOK || bytes.Contains(response.Body.Bytes(), []byte(`"supported":true`)) || !bytes.Contains(response.Body.Bytes(), []byte(`"reauthorizationRequired":true`)) {
		t.Fatalf("legacy grant capability response=%d %s", response.Code, response.Body.String())
	}
	intentBody, _ := json.Marshal(submissionIntentRequest{Version: ProtocolVersion, Target: target})
	if response := serveSubmissionRequest(handler, "/v3/submissions/intent", "inbox", intentBody); response.Code != http.StatusNotImplemented {
		t.Fatalf("legacy grant mutation status=%d body=%s", response.Code, response.Body.String())
	}
	mux, err := NewMultiplexerWithSubmissionTokens("authority", "inbox", "relay", []Binding{{Target: target, Engine: legacy}})
	if err != nil {
		t.Fatal(err)
	}
	resolveBody, _ := json.Marshal(submissionTargetRequest{Version: ProtocolVersion, ActorDID: target.RepoDID})
	if response := serveSubmissionRequest(mux, "/v3/submissions/resolve", "relay", resolveBody); response.Code != http.StatusNotFound {
		t.Fatalf("legacy grant resolve status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSubmissionCapabilityOutageDoesNotRequestReauthorization(t *testing.T) {
	target := testTarget()
	engine := &submissionGrantOutageTestEngine{legacySubmissionTestEngine: &legacySubmissionTestEngine{submissionTestEngine: &submissionTestEngine{fakeEngine: &fakeEngine{capabilities: fullCapabilities(target)}}}}
	handler, err := NewHandler(Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: engine})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(submissionCapabilitiesRequest{Version: ProtocolVersion, Target: target})
	response := serveSubmissionRequest(handler, "/v3/submissions/capabilities", "inbox", body)
	if response.Code != http.StatusOK || bytes.Contains(response.Body.Bytes(), []byte(`"reauthorizationRequired":true`)) {
		t.Fatalf("authority outage capability response=%d %s", response.Code, response.Body.String())
	}
}

func serveSubmissionRequest(handler http.Handler, path, token string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}
