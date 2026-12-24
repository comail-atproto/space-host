package spacecredential

import "errors"

// AcquisitionError keeps bounded diagnostics while callers classify the cause.
// Redacted replaces that cause before the error crosses the provider boundary.
type AcquisitionError struct {
	stage, reason string
	status        int
	// upstreamError is a known OAuth, DPoP or XRPC error name, "other" or empty.
	upstreamError string
	// challenge describes a 401's WWW-Authenticate header in fixed words.
	challenge string
	// rateLimit holds a 429's Retry-After and window seconds plus one; 0 is absent.
	rateLimit [2]int
	// transport is TransportKind of a network failure's cause, or empty.
	transport string
	cause     error
}

func (*AcquisitionError) Error() string               { return "spacecredential: credential acquisition failed" }
func (e *AcquisitionError) Unwrap() error             { return e.cause }
func (e *AcquisitionError) Stage() string             { return e.stage }
func (e *AcquisitionError) Reason() string            { return e.reason }
func (e *AcquisitionError) HTTPStatus() int           { return e.status }
func (e *AcquisitionError) UpstreamError() string     { return e.upstreamError }
func (e *AcquisitionError) UpstreamChallenge() string { return e.challenge }
func (e *AcquisitionError) Transport() string         { return e.transport }
func (e *AcquisitionError) RetryAfterSeconds() (int, bool) {
	return e.rateLimit[0] - 1, e.rateLimit[0] > 0
}
func (e *AcquisitionError) RateLimitWindowSeconds() (int, bool) {
	return e.rateLimit[1] - 1, e.rateLimit[1] > 0
}

// WithRetryAfterSeconds keeps diagnostics while reporting a cached deadline's remainder.
func (e *AcquisitionError) WithRetryAfterSeconds(seconds int) error {
	result := *e
	result.rateLimit[0] = min(max(seconds, 0), 86400) + 1
	return &result
}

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
	upstreamError, challenge := "", ""
	var named interface{ OAuthErrorName() string }
	var xrpc interface{ XRPCErrorName() string }
	if errors.As(cause, &named) {
		upstreamError = knownName(named.OAuthErrorName())
	} else if errors.As(cause, &xrpc) {
		upstreamError = knownName(xrpc.XRPCErrorName())
	}
	var challenged interface{ AuthChallenge() string }
	if errors.As(cause, &challenged) {
		challenge = knownName(challenged.AuthChallenge())
	}
	var rateLimit [2]int
	var limited interface {
		RetryAfterSeconds() int
		RateLimitWindowSeconds() int
	}
	if errors.As(cause, &limited) {
		rateLimit = [2]int{min(max(limited.RetryAfterSeconds(), -1), 86400) + 1, min(max(limited.RateLimitWindowSeconds(), -1), 86400) + 1}
	}
	var retry interface{ RetryAfterSeconds() (int, bool) }
	if errors.As(cause, &retry) {
		if seconds, ok := retry.RetryAfterSeconds(); ok {
			rateLimit[0] = min(max(seconds, 0), 86400) + 1
		}
	}
	transport := ""
	if reason == "network" {
		transport = TransportKind(cause)
	}
	var earlier *AcquisitionError
	if errors.As(cause, &earlier) {
		stage, reason, status, upstreamError, challenge = earlier.stage, earlier.reason, earlier.status, earlier.upstreamError, earlier.challenge
		rateLimit, transport = earlier.rateLimit, earlier.transport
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
	return &AcquisitionError{stage: stage, reason: reason, status: status, upstreamError: upstreamError, challenge: challenge, rateLimit: rateLimit, transport: transport, cause: cause}
}

// knownName keeps only fixed error names; a broken server could echo a token
// or an identifier in its reply. The XRPC names come from the reference PDS
// proof (scripts/testdata/official-spaces-alpha-prepare-proof.mjs), the Space
// errors in officialspaces, the @atproto/space 0.1.0 token errors, and the
// reference PDS auth errors (packages/pds auth-verifier).
func knownName(name string) string {
	switch name {
	case "", "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
		"invalid_dpop_proof", "use_dpop_nonce", "invalid_token", "server_error", "temporarily_unavailable",
		"none", "present",
		"InvalidRequest", "InvalidDelegationToken", "JwtReplayed", "InvalidCredential", "DpopKeyMismatch", "AuthenticationRequired", "ScopeMissing", "ScopeMissingError",
		"InvalidSpaceUri", "SpaceNotFound", "SpaceDeleted", "RepoNotFound", "RepoDeactivated", "RepoSuspended", "RepoTakendown",
		"BadJwt", "BadJwtType", "BadJwtIss", "BadJwtSub", "BadJwtAudience", "BadJwtCnf", "BadJwtSignature", "JwtExpired",
		"AuthMissing", "AccountTakedown", "AccountDeactivated", "InvalidToken", "ExpiredToken", "RateLimitExceeded":
		return name
	}
	return "other"
}
