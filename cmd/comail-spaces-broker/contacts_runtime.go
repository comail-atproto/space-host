package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/securefile"
)

type contactsRuntime struct {
	host                string
	config              contactsConfig
	metadata            map[string][]byte
	build               func(context.Context) (*contactapi.PersonalContacts, func(), error)
	consentBuild        func(context.Context) (*contactapi.PersonalContacts, *calendaroauth.Browser, func(), error)
	verifyConsentOrigin func(context.Context) error
	browser             *calendaroauth.Browser
	mu                  sync.Mutex
	authority           *contactapi.PersonalContacts
	cleanup             func()
	closed              bool
}

func newContactsRuntime(origin string, c *contactsConfig, build func(context.Context) (*contactapi.PersonalContacts, func(), error)) *contactsRuntime {
	u, _ := url.Parse(origin)
	return &contactsRuntime{host: u.Host, config: *c, metadata: contactsOAuthMetadata(origin, *c), build: build}
}

func newContactsConsentRuntime(origin string, c *contactsConfig, options contactBuildOptions) *contactsRuntime {
	runtime := newContactsRuntime(origin, c, nil)
	runtime.metadata = contactsOAuthMetadataFor(origin, *c, options.privateFixture)
	runtime.consentBuild = func(ctx context.Context) (*contactapi.PersonalContacts, *calendaroauth.Browser, func(), error) {
		return buildContactsConsent(ctx, origin, *c, options)
	}
	if c.replacementID != "" {
		runtime.verifyConsentOrigin = func(ctx context.Context) error {
			resolver, ok := options.signingKeys.(spaceHostResolver)
			if !ok {
				return contactapi.ErrUnavailable
			}
			return verifyMailboxReplacementPDS(ctx, onboardingbroker.Account{DID: c.ActorDID, PDSOrigin: c.PDSOrigin}, resolver)
		}
	}
	return runtime
}

func (c *contactsRuntime) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if c.cleanup != nil {
		c.cleanup()
	}
}

func (c *contactsRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contactRuntimeHeaders(w)
	if c == nil || r == nil || r.URL == nil || r.Host != c.host || r.URL.RawPath != "" || r.URL.Fragment != "" || len(r.URL.RawQuery) > 8192 {
		contactRuntimeProblem(w, http.StatusBadRequest)
		return
	}
	if metadata, ok := c.metadata[r.URL.Path]; ok {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body != nil && r.Body != http.NoBody {
			contactRuntimeProblem(w, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(metadata)
		return
	}
	if c.consentBuild != nil && r.Method == http.MethodGet && isResourceOAuthPath("contacts", contactsOAuthProfile(c.config), r.URL.Path) {
		if c.verifyConsentOrigin != nil && c.verifyConsentOrigin(r.Context()) != nil {
			contactRuntimeProblem(w, http.StatusServiceUnavailable)
			return
		}
		browser, err := c.authBrowser(r.Context())
		if err != nil {
			contactRuntimeProblem(w, http.StatusServiceUnavailable)
			return
		}
		browser.ServeHTTP(w, r)
		return
	}
	if !contactapi.KnownPath(r.Method, r.URL.Path) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		contactRuntimeProblem(w, http.StatusNotFound)
		return
	}
	key, err := readContactsAssertionKey(c.config.InboxAssertionKeyFile)
	if err != nil {
		contactRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	config := contactapi.HandlerConfig{Issuer: c.config.InboxIssuer, ActorDID: c.config.ActorDID, SpaceURI: contactsSpaceURI(c.config), ProfileID: c.config.ProfileID, AddressBookID: c.config.AddressBookID, Epoch: c.config.Epoch, Authorize: c.authorize}
	handler, err := contactapi.NewLazyHandler(config, key, c.acquire)
	if err != nil {
		contactRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	handler.ServeHTTP(w, r)
}

func (c *contactsRuntime) acquire(ctx context.Context) (*contactapi.PersonalContacts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || ctx.Err() != nil {
		return nil, contactapi.ErrUnavailable
	}
	if c.authority == nil {
		var h *contactapi.PersonalContacts
		var cleanup func()
		var err error
		if c.consentBuild != nil {
			h, c.browser, cleanup, err = c.consentBuild(ctx)
		} else {
			h, cleanup, err = c.build(ctx)
		}
		if err != nil || h == nil || ctx.Err() != nil {
			if cleanup != nil {
				cleanup()
			}
			return nil, contactapi.ErrUnavailable
		}
		c.authority, c.cleanup = h, cleanup
	}
	return c.authority, nil
}

func contactRuntimeHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
}

func contactRuntimeProblem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "Contacts unavailable.\n")
}

func readContactsAssertionKey(path string) (ed25519.PublicKey, error) {
	data, err := securefile.Read(path, 128)
	if err != nil {
		return nil, err
	}
	encoded := strings.TrimSuffix(string(data), "\n")
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != encoded {
		return nil, contactapi.ErrInvalid
	}
	return ed25519.PublicKey(key), nil
}

func (c *contactsRuntime) authBrowser(ctx context.Context) (*calendaroauth.Browser, error) {
	if _, err := c.acquire(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.browser == nil {
		return nil, contactapi.ErrUnavailable
	}
	return c.browser, nil
}

func (c *contactsRuntime) authorize(ctx context.Context) (string, error) {
	if c.consentBuild == nil {
		return "", contactapi.ErrUnavailable
	}
	browser, err := c.authBrowser(ctx)
	if err != nil {
		return "", err
	}
	return issueOwnerConsentFlow(ctx, browser)
}

func isResourceOAuthPath(kind, profile, path string) bool {
	prefix := "/oauth/" + kind + "/"
	if path == prefix+"callback/"+profile || path == prefix+"callback/"+oauthclient.SharedCallbackID {
		return true
	}
	ticket, ok := strings.CutPrefix(path, prefix+"tickets/")
	return ok && calendaroauth.ValidTicket(ticket)
}

func issueOwnerConsentFlow(ctx context.Context, browser *calendaroauth.Browser) (string, error) {
	if err := browser.RetireExpiredFlows(ctx); err != nil {
		return "", err
	}
	return issueOwnerConsent(ctx, browser)
}

func issueOwnerConsent(ctx context.Context, browser *calendaroauth.Browser) (string, error) {
	return issueOwnerConsentMode(ctx, browser, "")
}

func issueOwnerConsentMode(ctx context.Context, browser *calendaroauth.Browser, mode string) (string, error) {
	id := make([]byte, 24)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	return browser.Issue(ctx, "owner-data", base64.RawURLEncoding.EncodeToString(id), "", "", mode)
}
