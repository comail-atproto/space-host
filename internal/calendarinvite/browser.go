package calendarinvite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

// BrowserConfig binds consent routes to one configured origin. AllowHTTP is
// restricted to loopback tests and must remain false in production.
type BrowserConfig struct {
	BrokerOrigin string
	AllowHTTP    bool
}

// BrowserHandler serves one explicitly prepared invitation and its opaque OAuth
// profile. It neither creates offers nor grants membership. Callers compose its
// exact routes into the broker and keep the calendar vault separate from mail.
type BrowserHandler struct {
	coordinator  *Coordinator
	invitation   Invitation
	origin       string
	entryPath    string
	metadataPath string
	callbackPath string
	cookieName   string
	metadata     []byte
	secure       bool
}

// NewBrowserHandler requires metadata and callback URLs with the same opaque
// 32-byte profile ID. Client request input cannot select an OAuth target.
func NewBrowserHandler(config BrowserConfig, coordinator *Coordinator, invitation Invitation) (*BrowserHandler, error) {
	if _, err := secretBytes(invitation.Token); err != nil {
		return nil, ErrInvalid
	}
	h, err := newBrowserProfile(config, coordinator)
	if err != nil {
		return nil, err
	}
	h.invitation, h.entryPath = invitation, "/calendar/invitations/"+invitation.Token
	return h, nil
}

// ValidateBrowserProfile checks the immutable metadata, callback and origin
// before an owner service issues a link. It performs no storage or HTTP writes.
func ValidateBrowserProfile(config BrowserConfig, coordinator *Coordinator) error {
	_, err := newBrowserProfile(config, coordinator)
	return err
}
func newBrowserProfile(config BrowserConfig, coordinator *Coordinator) (*BrowserHandler, error) {
	if coordinator == nil || !validOrigin(config.BrokerOrigin, config.AllowHTTP) {
		return nil, ErrInvalid
	}
	metadata := coordinator.oauth.ClientMetadata()
	authority, _ := calendar.ParseSpaceURI(coordinator.config.SpaceURI)
	parts := strings.Split(coordinator.config.SpaceURI, "/")
	if oauthclient.ValidateCalendarGrant(strings.Fields(metadata.Scope), authority, parts[len(parts)-1], false) != nil {
		return nil, ErrInvalid
	}
	clientURL, err := url.Parse(metadata.ClientID)
	if err != nil || clientURL.User != nil || clientURL.RawQuery != "" || clientURL.ForceQuery || clientURL.Fragment != "" || clientURL.RawPath != "" || clientURL.Opaque != "" || clientURL.Scheme+"://"+clientURL.Host != config.BrokerOrigin {
		return nil, ErrInvalid
	}
	profile := strings.TrimSuffix(strings.TrimPrefix(clientURL.Path, "/oauth/calendar/client/"), "/metadata.json")
	if _, err := secretBytes(profile); err != nil || clientURL.Path != "/oauth/calendar/client/"+profile+"/metadata.json" {
		return nil, ErrInvalid
	}
	callbackPath := "/oauth/calendar/callback/" + profile
	if len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != config.BrokerOrigin+callbackPath {
		return nil, ErrInvalid
	}
	// Metadata is public OAuth configuration. Snapshot it so later caller edits
	// cannot change the served profile after route validation.
	encoded, err := json.Marshal(metadata)
	if err != nil || len(encoded) > 16384 {
		return nil, ErrInvalid
	}
	secure := strings.HasPrefix(config.BrokerOrigin, "https://")
	cookieName := "__Host-comail-calendar-" + profile
	if !secure {
		cookieName = "comail-calendar-test-" + profile
	}
	return &BrowserHandler{coordinator: coordinator, origin: config.BrokerOrigin, metadataPath: clientURL.Path, callbackPath: callbackPath, cookieName: cookieName, metadata: encoded, secure: secure}, nil
}

func (h *BrowserHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	expected, _ := url.Parse(h.origin)
	if r.Host != expected.Host || r.URL.RawPath != "" || r.URL.Fragment != "" || len(r.URL.RawQuery) > 8192 {
		browserProblem(w, http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == h.metadataPath && r.URL.RawQuery == "" && !r.URL.ForceQuery:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(h.metadata)
	case r.URL.Path == h.entryPath && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.Method == http.MethodGet:
		h.entry(w, r)
	case r.URL.Path == h.entryPath && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.Method == http.MethodPost:
		h.start(w, r)
	case r.Method == http.MethodGet && r.URL.Path == h.callbackPath:
		h.accept(w, r)
	default:
		browserProblem(w, http.StatusNotFound)
	}
}

func (h *BrowserHandler) nonce(r *http.Request) (string, error) {
	var value string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == h.cookieName {
			value = cookie.Value
			count++
		}
	}
	if count != 1 {
		return "", ErrAuthentication
	}
	if _, err := secretBytes(value); err != nil {
		return "", ErrAuthentication
	}
	return value, nil
}
func (h *BrowserHandler) entry(w http.ResponseWriter, r *http.Request) {
	if _, _, _, err := h.coordinator.load(r.Context(), h.invitation.Token); err != nil {
		browserProblem(w, http.StatusGone)
		return
	}
	remaining := h.coordinator.config.ExpiresAt.Sub(h.coordinator.now().UTC())
	if remaining <= 0 {
		browserProblem(w, http.StatusGone)
		return
	}
	nonce, err := h.nonce(r)
	if err != nil {
		// Invalid or duplicate existing cookies cannot silently start another flow.
		for _, cookie := range r.Cookies() {
			if cookie.Name == h.cookieName {
				browserProblem(w, http.StatusForbidden)
				return
			}
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			browserProblem(w, http.StatusServiceUnavailable)
			return
		}
		nonce = base64.RawURLEncoding.EncodeToString(raw)
	}
	ttl := 15 * time.Minute
	if remaining < ttl {
		ttl = remaining
	}
	if ttl < time.Second {
		browserProblem(w, http.StatusGone)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: h.cookieName, Value: nonce, Path: "/", MaxAge: int(ttl / time.Second), Expires: h.coordinator.now().UTC().Add(ttl), Secure: h.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	challenge, _ := browserChallenge(nonce)
	config := h.coordinator.config
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Status    string `json:"status"`
		SpaceURI  string `json:"spaceUri"`
		MemberDID string `json:"memberDid"`
		Role      string `json:"role"`
		PolicyID  string `json:"policyId"`
		Challenge string `json:"challenge"`
	}{"authorization_required", config.SpaceURI, config.MemberDID, config.Role, config.PolicyID, challenge})
}
func (h *BrowserHandler) start(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != h.origin {
		browserProblem(w, http.StatusForbidden)
		return
	}
	nonce, err := h.nonce(r)
	if err != nil {
		browserProblem(w, http.StatusForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		browserProblem(w, http.StatusUnsupportedMediaType)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 257))
	var input struct {
		Challenge string `json:"challenge"`
	}
	if err != nil || len(data) > 256 || json.Unmarshal(data, &input) != nil {
		browserProblem(w, http.StatusBadRequest)
		return
	}
	canonical, _ := json.Marshal(input)
	var compact bytes.Buffer
	if json.Compact(&compact, data) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		browserProblem(w, http.StatusBadRequest)
		return
	}
	challenge, _ := browserChallenge(nonce)
	if subtle.ConstantTimeCompare([]byte(input.Challenge), []byte(challenge)) != 1 {
		browserProblem(w, http.StatusForbidden)
		return
	}
	started, err := h.coordinator.Start(r.Context(), h.invitation.Token, nonce)
	if err != nil {
		browserFailure(w, err)
		return
	}
	// Inbox navigates to this URL after its same-origin confirmation request.
	// Redirecting a JSON fetch would not navigate the signing-in browser.
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Status           string `json:"status"`
		AuthorizationURL string `json:"authorizationUrl"`
	}{"authorization_required", started.AuthorizationURL})
}
func (h *BrowserHandler) accept(w http.ResponseWriter, r *http.Request) {
	nonce, err := h.nonce(r)
	if err != nil {
		browserProblem(w, http.StatusForbidden)
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		browserProblem(w, http.StatusBadRequest)
		return
	}
	if _, err := h.coordinator.Accept(r.Context(), h.invitation.Token, nonce, values); err != nil {
		browserFailure(w, err)
		return
	}
	// Retain the cookie until its original expiry so a lost HTTP response can
	// return the persisted receipt without exchanging the callback code again.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "Calendar invitation consent recorded.\n")
}
func browserFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrExpired):
		browserProblem(w, http.StatusGone)
	case errors.Is(err, ErrConflict):
		browserProblem(w, http.StatusConflict)
	case errors.Is(err, ErrUnavailable):
		browserProblem(w, http.StatusServiceUnavailable)
	default:
		browserProblem(w, http.StatusBadRequest)
	}
}
func browserProblem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "Calendar authorization unavailable.\n")
}
