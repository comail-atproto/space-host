package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
)

// Calendar initialization is request-driven and isolated from mail startup.
// Failed initialization is retried only on a subsequent explicit request.
type calendarRuntime struct {
	host      string
	config    calendarConfig
	readToken func() (string, error)
	build     func(context.Context, string) (http.Handler, func(), error)
	mu        sync.Mutex
	token     string
	handler   http.Handler
	cleanup   func()
	closed    bool
	metadata  map[string][]byte
}

func newCalendarRuntime(origin string, c *calendarConfig, readToken func() (string, error), build func(context.Context, string) (http.Handler, func(), error)) *calendarRuntime {
	u, _ := url.Parse(origin)
	return &calendarRuntime{host: u.Host, config: *c, readToken: readToken, build: build, metadata: calendarOAuthMetadata(origin, *c)}
}
func (c *calendarRuntime) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if c.cleanup != nil {
		c.cleanup()
	}
	c.token = ""
}
func (c *calendarRuntime) knownPath(path string) bool {
	if calendarapi.KnownPath(path) {
		return true
	}
	if _, exists := c.metadata[path]; exists {
		return true
	}
	switch path {
	case "/calendar/owner/invitation", "/calendar/owner/admission":
		return true
	}
	if strings.HasPrefix(path, "/oauth/calendar/tickets/") {
		return calendaroauth.ValidTicket(strings.TrimPrefix(path, "/oauth/calendar/tickets/"))
	}
	if strings.HasPrefix(path, "/oauth/calendar/owner/callback/") || strings.HasPrefix(path, "/oauth/calendar/callback/") {
		profile := strings.TrimPrefix(path, "/oauth/calendar/owner/callback/")
		if profile == path {
			profile = strings.TrimPrefix(path, "/oauth/calendar/callback/")
		}
		ownerCallback := strings.HasPrefix(path, "/oauth/calendar/owner/callback/")
		if ownerCallback && (profile == c.config.OwnerProfileID || profile == c.config.MembershipProfileID) || !ownerCallback && profile == c.config.MemberProfileID {
			return true
		}
		return c.config.Personal != nil && (ownerCallback && (profile == c.config.Personal.OwnerProfileID || profile == c.config.Personal.OwnerSourcesProfileID) || !ownerCallback && (profile == c.config.Personal.MemberProfileID || profile == c.config.Personal.MemberSourcesProfileID))
	}
	return strings.HasPrefix(path, "/calendar/invitations/") && validCalendarProfile(strings.TrimPrefix(path, "/calendar/invitations/"))
}
func (c *calendarRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	if r.Host != c.host || r.URL.RawPath != "" || r.URL.Fragment != "" || len(r.URL.RawQuery) > 8192 {
		calendarRuntimeProblem(w, http.StatusBadRequest)
		return
	}
	if !c.knownPath(r.URL.Path) {
		calendarRuntimeProblem(w, http.StatusNotFound)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/calendar/api/v1/") {
		if status := c.verifyAPIRequest(r); status != 0 {
			calendarRuntimeProblem(w, status)
			return
		}
	}
	if metadata, ok := c.metadata[r.URL.Path]; ok {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery {
			calendarRuntimeProblem(w, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(metadata)
		return
	}
	ownerOperation := r.URL.Path == "/calendar/owner/invitation" || r.URL.Path == "/calendar/owner/admission"
	if ownerOperation {
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery {
			calendarRuntimeProblem(w, http.StatusNotFound)
			return
		}
		if len(r.Header.Values("Authorization")) != 1 {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Sec-Fetch-Site")) != 0 {
			calendarRuntimeProblem(w, http.StatusForbidden)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	h, status := c.acquireHandler(ctx, r, ownerOperation)
	if status != 0 {
		calendarRuntimeProblem(w, status)
		return
	}
	h.ServeHTTP(w, r.WithContext(ctx))
}

func (c *calendarRuntime) verifyAPIRequest(r *http.Request) int {
	if len(r.Header.Values("Authorization")) != 1 {
		return http.StatusUnauthorized
	}
	if len(r.Header.Values("Origin")) != 0 || hasCalendarSecFetchHeader(r.Header) {
		return http.StatusForbidden
	}
	if r.Body == nil {
		r.Body = io.NopCloser(bytes.NewReader(nil))
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, calendarapi.MaxRequestBody+1))
	if err != nil || len(body) > calendarapi.MaxRequestBody {
		return http.StatusBadRequest
	}
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" || token == r.Header.Get("Authorization") {
		return http.StatusUnauthorized
	}
	key, err := readCalendarAssertionKey(c.config.InboxAssertionKeyFile)
	if err != nil {
		return http.StatusUnauthorized
	}
	space := "at://" + c.config.OwnerDID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(c.config.Epoch) + "/" + c.config.SpaceKey
	config := calendarapi.AssertionConfig{
		Issuer: c.config.InboxIssuer, Audience: calendarapi.CalendarAudience,
		CalendarID: calendarapi.CalendarID(space), SpaceURI: space,
		OwnerDID: c.config.OwnerDID, OwnerProfileID: c.config.OwnerProfileID,
		MemberDID: c.config.MemberDID, MemberProfileID: c.config.MemberProfileID, Epoch: c.config.Epoch,
	}
	if _, err := calendarapi.VerifyActorAssertion(token, key, config, r.Method, r.RequestURI, body, time.Now().UTC()); err != nil {
		return http.StatusUnauthorized
	}
	return 0
}

func hasCalendarSecFetchHeader(header http.Header) bool {
	for name := range header {
		if strings.HasPrefix(strings.ToLower(name), "sec-fetch-") {
			return true
		}
	}
	return false
}
func (c *calendarRuntime) acquireHandler(ctx context.Context, r *http.Request, owner bool) (http.Handler, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable
	}
	token := c.token
	if token == "" {
		var err error
		token, err = c.readToken()
		if err != nil || len(token) < 32 || len(token) > 512 || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return nil, http.StatusServiceUnavailable
		}
	}
	if owner && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
		return nil, http.StatusUnauthorized
	}
	if c.handler == nil {
		h, cleanup, err := c.build(ctx, token)
		if err != nil || h == nil || ctx.Err() != nil {
			if cleanup != nil {
				cleanup()
			}
			return nil, http.StatusServiceUnavailable
		}
		c.handler, c.cleanup = h, cleanup
		c.token = token
	}
	return c.handler, 0
}
func calendarRuntimeProblem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "Calendar unavailable.\n")
}
