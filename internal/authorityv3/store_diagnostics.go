package authorityv3

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

type storeObservation struct {
	stage, commitOutcome string
	reads, retries       int
	retryCategory        string
	retryUpstreamStatus  int
}

type storeObservationKey struct{}

func recordStorePhase(ctx context.Context, stage, commitOutcome string) {
	if observation, ok := ctx.Value(storeObservationKey{}).(*storeObservation); ok {
		observation.stage, observation.commitOutcome = stage, commitOutcome
	}
}

func (observation *storeObservation) log(ctx context.Context, logger *slog.Logger, started time.Time, status int, cause error) {
	if status == http.StatusOK && observation.retries == 0 {
		return
	}
	causeStage, category, upstreamStatus := snapshotFailureDetails(cause)
	switch causeStage {
	case "credential", "transport", "response_verification", "repository", "verification", "reduction", "blobs":
	default:
		causeStage = "unknown"
	}
	level, code := slog.LevelWarn, "StoreFailed"
	if status == http.StatusOK {
		level, code, category = slog.LevelInfo, "", "ok"
		observation.stage, observation.commitOutcome = "complete", "verified"
	} else if cause == nil {
		category = "invalid_response"
	} else {
		var timeout interface{ Timeout() bool }
		if category == "unknown" && errors.As(cause, &timeout) && timeout.Timeout() {
			category = "timeout"
		}
	}
	if status == statusClientClosedRequest {
		level = slog.LevelInfo
	}
	if status == http.StatusConflict && category == "reauthorization_required" {
		level, code = slog.LevelInfo, "ReauthorizationRequired"
	}
	reason, blobFields := blobCheckDetails(cause)
	// A failed commit or read-back can follow a durable write. No error category
	// alone proves that the message is absent; not_attempted describes this call.
	logger.Log(ctx, level, "mailbox store", append([]any{
		"status", status, "code", code, "stage", observation.stage,
		"category", category, "cause_stage", causeStage, "upstream_status", upstreamStatus,
		"commit_outcome", observation.commitOutcome,
		"duration_ms", min(max(time.Since(started).Milliseconds(), 0), int64(300000)),
		"read_attempts", min(observation.reads, 65535), "read_retries", min(observation.retries, 65535),
		"retry_category", observation.retryCategory, "retry_upstream_status", observation.retryUpstreamStatus,
		"reason", reason}, blobFields...)...)
}

// blobCheckDetails names the getBlob check that rejected a message blob, with
// its media type and byte count.
func blobCheckDetails(cause error) (string, []any) {
	var blob *officialspaces.BlobCheckError
	if !errors.As(cause, &blob) {
		return "", nil
	}
	return blob.Reason(), []any{"blob_media_type", blob.MediaType(), "blob_bytes", blob.Size()}
}
