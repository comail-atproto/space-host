package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/fileauthority"
)

type filesRuntime struct {
	host       string
	config     filesConfig
	metadata   map[string][]byte
	inboxLogin bool
	build      func(context.Context) (*filesServices, error)
	mu         sync.Mutex
	services   *filesServices
	closed     bool
}

func newFilesRuntime(origin string, c *filesConfig, options contactBuildOptions) *filesRuntime {
	u, _ := url.Parse(origin)
	runtime := &filesRuntime{host: u.Host, config: *c, metadata: filesOAuthMetadata(origin, *c), inboxLogin: options.inbox != nil}
	if runtime.inboxLogin {
		runtime.metadata = nil
	}
	runtime.build = func(ctx context.Context) (*filesServices, error) { return buildFilesServices(ctx, origin, *c, options) }
	return runtime
}

func (f *filesRuntime) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	if f.services != nil {
		f.services.cleanup()
	}
}

func (f *filesRuntime) acquire(ctx context.Context) (*filesServices, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || ctx.Err() != nil {
		return nil, fileauthority.ErrPrivateBytesUnavailable
	}
	if f.services == nil {
		services, err := f.build(ctx)
		if err != nil {
			return nil, err
		}
		f.services = services
	}
	return f.services, nil
}

func (f *filesRuntime) authorize(ctx context.Context) (string, error) {
	services, err := f.acquire(ctx)
	if err != nil {
		return "", err
	}
	if services.browser == nil {
		return "", fileapi.ErrAuthorizationRequired
	}
	if err := services.browser.RetireExpiredFlows(ctx); err != nil {
		return "", err
	}
	requestID := make([]byte, 24)
	if _, err := rand.Read(requestID); err != nil {
		return "", err
	}
	return services.browser.Issue(ctx, "owner-data", base64.RawURLEncoding.EncodeToString(requestID), "", "", "")
}

func (f *filesRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contactRuntimeHeaders(w)
	if f == nil || r == nil || r.URL == nil || r.Host != f.host || r.URL.RawPath != "" || r.URL.Fragment != "" || len(r.URL.RawQuery) > 8192 {
		filesRuntimeProblem(w, http.StatusBadRequest)
		return
	}
	if metadata, ok := f.metadata[r.URL.Path]; ok {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body != nil && r.Body != http.NoBody {
			filesRuntimeProblem(w, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(metadata)
		return
	}
	if !f.inboxLogin && r.Method == http.MethodGet && (r.URL.Path == "/oauth/files/callback/"+f.config.ProfileID || strings.HasPrefix(r.URL.Path, "/oauth/files/tickets/") && calendaroauth.ValidTicket(strings.TrimPrefix(r.URL.Path, "/oauth/files/tickets/"))) {
		services, err := f.acquire(r.Context())
		if err != nil {
			filesRuntimeProblem(w, http.StatusServiceUnavailable)
			return
		}
		services.browser.ServeHTTP(w, r)
		return
	}
	key, err := readContactsAssertionKey(f.config.InboxAssertionKeyFile)
	if err != nil {
		filesRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	handler, err := fileapi.NewLazyHandler(fileapi.HandlerConfig{Issuer: f.config.InboxIssuer, ActorDID: f.config.ActorDID, SpaceURI: filesSpaceURI(f.config), ProfileID: f.config.ProfileID, Epoch: f.config.Epoch, Authorize: f.authorize}, key, func(ctx context.Context) (*fileauthority.Authority, fileapi.Access, error) {
		if !f.config.PrivateByteTransportQualified {
			return nil, nil, fileapi.ErrProviderUnsupported
		}
		services, err := f.acquire(ctx)
		if err != nil {
			return nil, nil, err
		}
		if services.authority == nil {
			return nil, nil, fileauthority.ErrPrivateBytesUnavailable
		}
		return services.authority, services.access, nil
	})
	if err != nil {
		filesRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	handler.ServeHTTP(w, r)
}

func filesRuntimeProblem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"files_unavailable"}` + "\n"))
}
