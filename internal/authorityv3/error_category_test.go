package authorityv3

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestStoreErrorResponseCategories(t *testing.T) {
	target := testTarget()
	for _, test := range []struct {
		name, category string
		cause          error
		status         int
	}{
		{name: "confirmed target", category: "target", cause: repository.ErrConfirmedTargetMismatch},
		{name: "uncertain target", cause: repository.ErrTarget},
		{name: "invalid endpoint", cause: repository.TargetMismatch("repo_pds_endpoint")},
		{name: "unexpected response", cause: repository.TargetMismatch("response_url")},
		{name: "revoked", category: "revoked", cause: repository.ErrRevoked},
		{name: "reauthorization", category: "reauthorization_required", cause: officialspaces.ErrReauthorizationRequired},
		{name: "unknown", cause: errors.New("target revoked private-provider-body https://private.example.test/path did:plc:private")},
		{name: "unauthorized", cause: repository.ErrUnauthorized},
		{name: "not found", cause: repository.ErrNotFound},
		{name: "unwritten", cause: officialspaces.ErrUnwrittenRepository},
		{name: "invalid record", cause: mailbox.ErrInvalidRecord},
		{name: "message size", cause: mailbox.ErrMessageTooLarge},
		{name: "resource limit", cause: mailboxstate.ErrResourceLimit},
		{name: "integrity", cause: mailbox.ErrIntegrity},
		{name: "reduction", cause: mailboxstate.ErrSourceReduction},
		{name: "source changed", cause: officialspaces.ErrSourceChanged},
		{name: "unavailable", cause: officialspaces.ErrReadUnavailable},
		{name: "read failed", cause: officialspaces.ErrReadFailed},
		{name: "snapshot verification", cause: officialspaces.ErrSnapshotVerification},
		{name: "content verification", cause: mailboxstate.ErrContentVerification},
		{name: "deadline", cause: context.DeadlineExceeded},
		{name: "canceled", cause: context.Canceled},
		{name: "timeout", cause: storeTimeout{}},
		{name: "provider", cause: &officialspaces.ProviderError{Status: 503, Code: "target"}},
		{name: "rate limited", cause: &officialspaces.ProviderError{Status: 429, Code: "revoked"}, status: http.StatusTooManyRequests},
		{name: "rate limited write and target read", cause: errors.Join(repository.NewRateLimitError(http.Header{"Retry-After": {"17"}}), repository.ErrConfirmedTargetMismatch), status: http.StatusTooManyRequests},
		{name: "target and rate limit reversed", cause: errors.Join(repository.ErrConfirmedTargetMismatch, &officialspaces.ProviderError{Status: 429}), status: http.StatusTooManyRequests},
		{name: "rate limited write and revoked read", cause: errors.Join(&officialspaces.ProviderError{Status: 429}, repository.ErrRevoked), status: http.StatusTooManyRequests},
		{name: "rate limited write and reauthorization read", cause: errors.Join(&officialspaces.ProviderError{Status: 429}, officialspaces.ErrReauthorizationRequired), status: http.StatusTooManyRequests},
		{name: "unknown write and target read", cause: errors.Join(errors.New("write failed"), repository.ErrConfirmedTargetMismatch)},
		{name: "single joined target", cause: errors.Join(repository.ErrConfirmedTargetMismatch)},
		{name: "multiple wrapped causes", cause: fmt.Errorf("%w: %w", officialspaces.ErrReadFailed, repository.ErrConfirmedTargetMismatch)},
		{name: "deadline and target", cause: errors.Join(context.DeadlineExceeded, repository.ErrConfirmedTargetMismatch)},
		{name: "invalid receipt"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cause := test.cause
			if cause != nil {
				cause = fmt.Errorf("private wrapper https://private.example.test/path did:plc:private: %w", cause)
			}
			engine := &storeFailureEngine{fakeEngine: &fakeEngine{}, cause: cause}
			handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: engine})
			response := performRequest(t, handler, "/v3/messages/store", storeRequest{
				Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID,
				Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}},
				Message:   protocolMessage{Raw: []byte("synthetic mail")},
			}, "authority")
			status := test.status
			if status == 0 {
				status = http.StatusBadGateway
			}
			want := "{\"error\":\"StoreFailed\"}\n"
			if test.category != "" {
				want = "{\"category\":\"" + test.category + "\",\"error\":\"StoreFailed\"}\n"
			}
			if response.Code != status || response.Body.String() != want || engine.calls != 1 {
				t.Fatalf("status=%d body=%s calls=%d; want status=%d body=%s and one call", response.Code, response.Body.String(), engine.calls, status, want)
			}
		})
	}
}

func TestReadErrorResponseCategories(t *testing.T) {
	target := testTarget()
	caps := fullCapabilities(target)
	caps.NativeInventory = true
	for _, test := range []struct {
		name, route, code, category string
		cause                       error
		input                       any
	}{
		{"snapshot target", "/v3/snapshot", "SnapshotFailed", "target", repository.ErrConfirmedTargetMismatch, snapshotRequest{Version: ProtocolVersion, Target: target}},
		{"inventory revoked", "/v3/inventory", "InventoryFailed", "revoked", repository.ErrRevoked, inventoryRequest{Version: ProtocolVersion, Target: target, Limit: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine := &inventoryHandlerEngine{fakeEngine: &fakeEngine{capabilities: caps, snapshotErr: test.cause}, err: test.cause}
			handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: engine})
			response := performRequest(t, handler, test.route, test.input, "authority")
			want := "{\"category\":\"" + test.category + "\",\"error\":\"" + test.code + "\"}\n"
			if response.Code != http.StatusBadGateway || response.Body.String() != want {
				t.Fatalf("status=%d body=%s; want 502 %s", response.Code, response.Body.String(), want)
			}
		})
	}
}

func TestErrorCategoryRequiresMatchingFailureStatus(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusGatewayTimeout, statusClientClosedRequest} {
		response := httptest.NewRecorder()
		writeFailure(response, status, "ReadFailed", repository.ErrConfirmedTargetMismatch, "")
		if response.Code != status || response.Body.String() != "{\"error\":\"ReadFailed\"}\n" {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
	}
}

func TestSnapshotTargetCategoryRequiresCompletedComparison(t *testing.T) {
	target := testOfficialEngineTarget()
	for _, test := range []struct {
		name     string
		mutate   func(*Snapshot)
		category string
	}{
		{"different target", func(snapshot *Snapshot) { snapshot.Target.Epoch = "another-epoch" }, "target"},
		{"invalid version", func(snapshot *Snapshot) { snapshot.Version = ProtocolVersion + 1 }, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine, err := newOfficialEngine(newFakeOfficialWriter(target), target, func(context.Context) (Snapshot, error) {
				snapshot := Snapshot{Version: ProtocolVersion, Target: target}
				test.mutate(&snapshot)
				return snapshot, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := engine.Snapshot(t.Context()); !errors.Is(err, repository.ErrTarget) || errors.Is(err, repository.ErrConfirmedTargetMismatch) != (test.category == "target") {
				t.Fatalf("unexpected target classification: %v", err)
			}
			handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: engine})
			response := performRequest(t, handler, "/v3/snapshot", snapshotRequest{Version: ProtocolVersion, Target: target}, "authority")
			want := "{\"error\":\"SnapshotFailed\"}\n"
			if test.category != "" {
				want = "{\"category\":\"target\",\"error\":\"SnapshotFailed\"}\n"
			}
			if response.Code != http.StatusBadGateway || response.Body.String() != want {
				t.Fatalf("status=%d body=%s; want 502 %s", response.Code, response.Body.String(), want)
			}
		})
	}
}
