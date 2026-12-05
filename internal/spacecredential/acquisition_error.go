package spacecredential

import "errors"

// AcquisitionError keeps bounded diagnostics while callers classify the cause.
// Redacted replaces that cause before the error crosses the provider boundary.
type AcquisitionError struct {
	stage, reason string
	status        int
	// upstreamError is a known OAuth or DPoP error code, "other" or empty.
	upstreamError string
	cause         error
}

func (*AcquisitionError) Error() string           { return "spacecredential: credential acquisition failed" }
func (e *AcquisitionError) Unwrap() error         { return e.cause }
func (e *AcquisitionError) Stage() string         { return e.stage }
func (e *AcquisitionError) Reason() string        { return e.reason }
func (e *AcquisitionError) HTTPStatus() int       { return e.status }
func (e *AcquisitionError) UpstreamError() string { return e.upstreamError }

// Redacted preserves only bounded metadata and the caller's safe public cause.
func (e *AcquisitionError) Redacted(cause error) error {
	result := *e
	result.cause = cause
	return &result
}

// AcquisitionFailure preserves the innermost fixed step and bounded HTTP result.
// Raw causes stay internal until the provider replaces them with a public cause.
func AcquisitionFailure(stage, reason string, status int, cause error) error {
	if cause == nil {
		return nil
	}
	upstreamError := ""
	var named interface{ OAuthErrorName() string }
	if errors.As(cause, &named) {
		// Only known codes reach the log; a broken server could echo a token here.
		switch upstreamError = named.OAuthErrorName(); upstreamError {
		case "", "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
			"invalid_dpop_proof", "use_dpop_nonce", "invalid_token", "server_error", "temporarily_unavailable":
		default:
			upstreamError = "other"
		}
	}
	var earlier *AcquisitionError
	if errors.As(cause, &earlier) {
		stage, reason, status, upstreamError = earlier.stage, earlier.reason, earlier.status, earlier.upstreamError
	}
	if status == 0 {
		var response interface{ HTTPStatus() int }
		if errors.As(cause, &response) {
			status = response.HTTPStatus()
		}
	}
	if status < 100 || status > 599 {
		status = 0
	}
	switch stage {
	case "credential_ready", "credential_session", "credential_issuer", "credential_identity", "credential_delegation", "credential_exchange", "credential_validation", "credential_key", "credential_configuration":
	default:
		stage = "credential"
	}
	switch reason {
	case "ready_record", "resume_session", "issue_reader", "missing_reader", "repo_host", "space_host", "key", "delegation", "delegation_reuse", "network", "dpop", "token_refresh", "request", "response", "http_status", "schema", "space_revision", "claims", "credential_shape", "signing_key", "verification", "configuration":
	default:
		reason = "unknown"
	}
	return &AcquisitionError{stage: stage, reason: reason, status: status, upstreamError: upstreamError, cause: cause}
}
