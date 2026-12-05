package calendaradmission

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

// HandlerConfig uses a distinct server bearer for one owner-prepared offer.
// The caller must authorize the owner before relaying either owner operation;
// this bearer belongs to that service and must never reach the browser.
type HandlerConfig struct {
	Browser    calendarinvite.BrowserConfig
	OwnerToken string
}

func (HandlerConfig) String() string     { return "calendaradmission.HandlerConfig(redacted)" }
func (c HandlerConfig) GoString() string { return c.String() }

type offerRuntime interface {
	Offer() calendarinvite.Config
	CreateOnce(context.Context) (calendarinvite.Invitation, error)
	ExistingInvitation(context.Context) (calendarinvite.Invitation, error)
}
type admissionRuntime interface {
	Install(context.Context, string) (Result, error)
}

// Handler serves owner issuance/admission and the separate member-consent API.
// It binds one configured offer. Request input cannot choose accounts or roles.
// Its mutex serializes these owner operations only. All other owner writers must
// share the same mutex (via NewHandlerWithOwnerLock), as required by Installer.
type Handler struct {
	config         HandlerConfig
	host           string
	offer          offerRuntime
	owner          ownerRuntime
	installer      admissionRuntime
	browserFactory func(calendarinvite.Invitation) (http.Handler, error)
	mu             *sync.Mutex
}

func NewHandler(config HandlerConfig, consent *calendarinvite.Coordinator, owner *officialspaces.CalendarClient, provider *calendarmembership.Client) (*Handler, error) {
	return NewHandlerWithOwnerLock(config, consent, owner, provider, new(sync.Mutex))
}

// NewHandlerWithOwnerLock lets canonical calendar commands share one local
// writer lock with offer issuance and admission.
func NewHandlerWithOwnerLock(config HandlerConfig, consent *calendarinvite.Coordinator, owner *officialspaces.CalendarClient, provider *calendarmembership.Client, ownerLock *sync.Mutex) (*Handler, error) {
	if ownerLock == nil {
		return nil, calendarinvite.ErrInvalid
	}
	if calendarinvite.ValidateBrowserProfile(config.Browser, consent) != nil {
		return nil, calendarinvite.ErrInvalid
	}
	installer, err := New(consent, owner, provider)
	if err != nil {
		return nil, err
	}
	return newHandlerWithOwnerLock(config, consent, calendarOwner{owner}, installer, func(inv calendarinvite.Invitation) (http.Handler, error) {
		return calendarinvite.NewBrowserHandler(config.Browser, consent, inv)
	}, ownerLock)
}
func newHandler(config HandlerConfig, offer offerRuntime, owner ownerRuntime, installer admissionRuntime, factory func(calendarinvite.Invitation) (http.Handler, error)) (*Handler, error) {
	return newHandlerWithOwnerLock(config, offer, owner, installer, factory, new(sync.Mutex))
}
func newHandlerWithOwnerLock(config HandlerConfig, offer offerRuntime, owner ownerRuntime, installer admissionRuntime, factory func(calendarinvite.Invitation) (http.Handler, error), ownerLock *sync.Mutex) (*Handler, error) {
	origin, err := url.Parse(config.Browser.BrokerOrigin)
	if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" || origin.Scheme != "https" && !(config.Browser.AllowHTTP && origin.Scheme == "http") || offer == nil || owner == nil || installer == nil || factory == nil || ownerLock == nil {
		return nil, calendarinvite.ErrInvalid
	}
	if len(config.OwnerToken) < 32 || len(config.OwnerToken) > 512 || strings.IndexFunc(config.OwnerToken, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return nil, calendarinvite.ErrInvalid
	}
	return &Handler{config: config, host: origin.Host, offer: offer, owner: owner, installer: installer, browserFactory: factory, mu: ownerLock}, nil
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	if r.Host != h.host || r.URL.RawPath != "" || r.URL.Fragment != "" {
		handlerProblem(w, http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if r.URL.Path == "/calendar/owner/invitation" || r.URL.Path == "/calendar/owner/admission" {
		h.ownerRequest(w, r)
		return
	}
	inv, err := h.offer.ExistingInvitation(ctx)
	if err != nil {
		handlerFailure(w, err)
		return
	}
	browser, err := h.browserFactory(inv)
	if err != nil {
		handlerProblem(w, http.StatusServiceUnavailable)
		return
	}
	browser.ServeHTTP(w, r)
}
func (h *Handler) ownerRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery {
		handlerProblem(w, http.StatusNotFound)
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte("Bearer "+h.config.OwnerToken)) != 1 {
		handlerProblem(w, http.StatusUnauthorized)
		return
	}
	// Owner operations are backend requests, never browser form/fetch calls.
	if len(r.Header.Values("Origin")) != 0 || r.Header.Get("Sec-Fetch-Site") != "" {
		handlerProblem(w, http.StatusForbidden)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		handlerProblem(w, http.StatusUnsupportedMediaType)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 257))
	var compact bytes.Buffer
	if err != nil || len(data) > 256 || json.Compact(&compact, data) != nil || compact.String() != "{}" {
		handlerProblem(w, http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.URL.Path == "/calendar/owner/invitation" {
		offer := h.offer.Offer()
		plan, err := h.owner.prepare(r.Context(), calendarinvite.Acceptance{SpaceURI: offer.SpaceURI, MemberDID: offer.MemberDID, Role: offer.Role, PolicyID: offer.PolicyID})
		if err != nil {
			handlerFailure(w, preparationError(err))
			return
		}
		if plan.committed {
			handlerProblem(w, http.StatusConflict)
			return
		}
		inv, err := h.offer.CreateOnce(r.Context())
		if err != nil {
			handlerFailure(w, err)
			return
		}
		if _, err := h.browserFactory(inv); err != nil {
			handlerProblem(w, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			InvitationURL string `json:"invitationUrl"`
		}{h.config.Browser.BrokerOrigin + "/calendar/invitations/" + inv.Token})
		return
	}
	inv, err := h.offer.ExistingInvitation(r.Context())
	if errors.Is(err, calendarinvite.ErrNotIssued) {
		handlerProblem(w, http.StatusConflict)
		return
	}
	if err != nil {
		handlerFailure(w, err)
		return
	}
	result, err := h.installer.Install(r.Context(), inv.Token)
	if err != nil {
		handlerFailure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Status   string `json:"status"`
		PolicyID string `json:"policyId"`
	}{"admitted", result.PolicyID})
}
func handlerFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, calendarinvite.ErrNotIssued):
		handlerProblem(w, http.StatusNotFound)
	case errors.Is(err, calendarinvite.ErrExpired):
		handlerProblem(w, http.StatusGone)
	case errors.Is(err, calendarinvite.ErrConflict), errors.Is(err, ErrConflict):
		handlerProblem(w, http.StatusConflict)
	case errors.Is(err, calendarinvite.ErrUnavailable), errors.Is(err, ErrUnavailable):
		handlerProblem(w, http.StatusServiceUnavailable)
	default:
		handlerProblem(w, http.StatusBadRequest)
	}
}
func handlerProblem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "Calendar invitation unavailable.\n")
}
