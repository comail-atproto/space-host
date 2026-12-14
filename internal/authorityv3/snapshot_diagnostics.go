package authorityv3

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func snapshotFailureDetails(err error) (stage, category string, upstreamStatus int) {
	stage, category = "snapshot", "unknown"
	var staged *mailboxstate.ContentReadError
	if errors.As(err, &staged) {
		stage = staged.Stage()
	}
	switch {
	case errors.Is(err, officialspaces.ErrReadCredential):
		stage = "credential"
	case errors.Is(err, officialspaces.ErrReadTransport):
		stage = "transport"
	case errors.Is(err, officialspaces.ErrReadResponseVerification):
		stage = "response_verification"
	}
	var limited *repository.RateLimitError
	if errors.As(err, &limited) {
		upstreamStatus = limited.HTTPStatus()
	}
	var provider *officialspaces.ProviderError
	if errors.As(err, &provider) && provider.Status >= 100 && provider.Status <= 599 {
		upstreamStatus = provider.Status
	}
	var acquisition *spacecredential.AcquisitionError
	if errors.As(err, &acquisition) {
		stage, upstreamStatus = acquisition.Stage(), acquisition.HTTPStatus()
	}
	for _, failure := range []struct {
		cause    error
		category string
	}{
		{context.Canceled, "canceled"},
		{context.DeadlineExceeded, "deadline"},
		{repository.ErrRevoked, "revoked"},
		{officialspaces.ErrReauthorizationRequired, "reauthorization_required"},
		{repository.ErrUnauthorized, "unauthorized"},
		{repository.ErrTarget, "target"},
		{mailbox.ErrInvalidRecord, "invalid_record"},
		{mailbox.ErrMessageTooLarge, "resource_limit"},
		{mailboxstate.ErrResourceLimit, "resource_limit"},
		{mailbox.ErrIntegrity, "integrity"},
		{mailboxstate.ErrSourceReduction, "integrity"},
		{officialspaces.ErrSourceChanged, "source_changed"},
		{officialspaces.ErrReadUnavailable, "upstream_unavailable"},
		{officialspaces.ErrReadFailed, "read_failed"},
		{officialspaces.ErrSnapshotVerification, "integrity"},
		{officialspaces.ErrUnwrittenRepository, "unwritten"},
		{repository.ErrNotFound, "not_found"},
	} {
		if errors.Is(err, failure.cause) {
			return stage, failure.category, upstreamStatus
		}
	}
	if upstreamStatus != 0 {
		return stage, "upstream_http", upstreamStatus
	}
	if errors.Is(err, mailboxstate.ErrContentVerification) {
		category = "integrity"
	}
	return stage, category, upstreamStatus
}

type snapshotObservation struct {
	attempts            int
	retryStage          string
	retryCategory       string
	retryUpstreamStatus int
}

type snapshotObservationKey struct{}

func recordSnapshotAttempt(ctx context.Context, err error) {
	observation, ok := ctx.Value(snapshotObservationKey{}).(*snapshotObservation)
	if !ok {
		return
	}
	observation.attempts++
	if err != nil && retryableSnapshotRead(err) {
		observation.retryStage, observation.retryCategory, observation.retryUpstreamStatus = snapshotFailureDetails(err)
	}
}

func (handler *Handler) logSnapshot(request *http.Request, requestID string, started time.Time, stage, category string, upstreamStatus, status int, observation *snapshotObservation) {
	lastSuccessAge := int64(-1)
	if last := handler.lastSnapshotSuccess.Load(); last != 0 {
		lastSuccessAge = max(int64(0), time.Now().UnixMilli()-last)
	}
	level := slog.LevelInfo
	if status != http.StatusOK && status != statusClientClosedRequest {
		level = slog.LevelWarn
	}
	// Binding IDs are random and process-local. Mailbox identity and raw errors
	// never enter request diagnostics.
	handler.logger.Log(request.Context(), level, "mailbox snapshot",
		"request_id", requestID, "binding_id", handler.bindingID, "stage", stage,
		"category", category, "upstream_status", upstreamStatus, "status", status,
		"duration_ms", time.Since(started).Milliseconds(), "last_success_age_ms", lastSuccessAge,
		"attempts", observation.attempts, "retry_stage", observation.retryStage, "retry_category", observation.retryCategory, "retry_upstream_status", observation.retryUpstreamStatus)
}
