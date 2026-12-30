package onboardingbroker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

// errAppsDeclined is a member who said no to a sign-in that asked for all apps.
// Inbox then offers a sign-in for Mail only.
var errAppsDeclined = errors.New("onboardingbroker: member declined all apps")

// Inbox owns the recovery UI. Only fixed reasons cross the browser redirect;
// account data, OAuth state and provider errors stay in the broker.
func (h *Handler) redirectBrowserError(w http.ResponseWriter, status int, causes ...error) {
	reason := "unavailable"
	switch status {
	case http.StatusNotFound:
		reason = "invalid"
	case http.StatusGone:
		reason = "expired"
	case http.StatusBadRequest:
		reason = "access"
	}
	if len(causes) > 0 && errors.Is(causes[0], spaceprovision.ErrUnsupported) {
		reason = "unsupported"
	}
	if len(causes) > 0 && errors.Is(causes[0], errAppsDeclined) {
		reason = "declined"
	}
	w.Header().Set("Location", h.returnURL+"?onboarding_error="+reason)
	w.WriteHeader(http.StatusSeeOther)
}

// Older Inbox clients resume automatically on return, so keep their failures local.
func (h *Handler) writeBrowserError(flow flowRecord, w http.ResponseWriter, status int, causes ...error) {
	if !flow.InboxErrorUI {
		writeProblem(w, status, "unable to complete authorization; return to Inbox and try again")
		return
	}
	h.redirectBrowserError(w, status, causes...)
}

// The redirect intentionally hides the cause. Only fixed stage and category names reach the log.
func logCallbackFailure(stage, category string) {
	log.Printf("Spaces callback failed stage=%s category=%s", stage, category)
}

func logOAuthFinishFailure(values url.Values, err error, provisioning bool) {
	stage := "oauth_finish"
	oauthError := callbackOAuthErrorName(values.Get("error"))
	switch {
	case oauthError != "":
		stage = "provider_error_reply"
	case provisioning:
		stage = "provisioning"
	case errors.Is(err, oauthclient.ErrInvalidCallback):
		stage = "oauth_callback"
	case errors.Is(err, repository.ErrTarget):
		stage = "oauth_target"
	case errors.Is(err, repository.ErrUnauthorized):
		stage = "oauth_session_or_grant"
	}
	logCallbackFailureCause(stage, err, oauthError)
}

func callbackOAuthErrorName(code string) string {
	switch code {
	case "", "access_denied", "invalid_request", "invalid_scope", "invalid_client", "invalid_client_metadata",
		"unauthorized_client", "unsupported_response_type", "login_required", "consent_required",
		"interaction_required", "server_error", "temporarily_unavailable":
		return code
	default:
		return "other"
	}
}

func callbackErrorStatus(values url.Values, err error) int {
	switch values.Get("error") {
	case "server_error", "temporarily_unavailable":
		return http.StatusBadGateway
	}
	if errors.Is(err, errCallbackUnavailable) {
		return http.StatusBadGateway
	}
	return http.StatusBadRequest
}

// logCallbackFailureCause adds fixed words, a status code, a Go type name,
// scope counts and forms, and a bounded provider error name. It never logs account data,
// OAuth state, tokens or error descriptions.
func logCallbackFailureCause(stage string, err error, oauthError string) {
	category, step, status := callbackFailureDetails(err)
	root := err
	for next := errors.Unwrap(root); next != nil; next = errors.Unwrap(root) {
		root = next
	}
	line := fmt.Sprintf("Spaces callback failed stage=%s category=%s step=%s upstream_status=%d cause_type=%T",
		stage, category, step, status, root)
	var grant *oauthclient.GrantShapeError
	if errors.As(err, &grant) {
		line += fmt.Sprintf(" scopes=%d atproto=%d space=%d blob=%d other=%d",
			grant.Total, grant.Atproto, grant.Space, grant.Blob, grant.Other)
		if len(grant.Forms) > 0 {
			line += " space_forms=" + strings.Join(grant.Forms, ";")
		}
	}
	var provider *spaceprovision.StatusError
	if errors.As(err, &provider) && provider.Code != "" {
		line += " upstream_error=" + provider.Code
	}
	if provider != nil && provider.NonceMissing {
		line += " dpop_nonce=missing"
	}
	if oauthError != "" {
		line += " oauth_error=" + oauthError
	}
	log.Print(line)
}

func callbackFailureDetails(err error) (category, step string, status int) {
	step = "none"
	var provider *spaceprovision.StatusError
	if errors.As(err, &provider) {
		step = provider.Step
	}
	var withStatus interface{ HTTPStatus() int }
	if errors.As(err, &withStatus) {
		status = withStatus.HTTPStatus()
	}
	var grant *oauthclient.GrantShapeError
	var network net.Error
	switch {
	case errors.Is(err, context.Canceled):
		category = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		category = "deadline"
	case errors.Is(err, spaceprovision.ErrUnsupported):
		category = "unsupported"
	case errors.As(err, &grant):
		category = "grant_mismatch"
	case errors.Is(err, oauthclient.ErrReauthorizationRequired):
		category = "reauthorization_required"
	case errors.Is(err, repository.ErrUnauthorized):
		category = "unauthorized"
	case errors.Is(err, repository.ErrTarget):
		category = "target"
	case status != 0:
		category = "upstream_http"
	case errors.As(err, &network) && network.Timeout():
		category = "timeout"
	case network != nil:
		category = "network"
	default:
		category = "unknown"
	}
	return category, step, status
}
