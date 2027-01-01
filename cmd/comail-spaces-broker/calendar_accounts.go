package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/communitycalendar"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/golang-jwt/jwt/v5"
)

func calendarAccountConfig(c calendarConfig, account onboardingbroker.Account) calendarConfig {
	if account.ReplaceCalendar && account.MailboxReplacementID != "" {
		c.replacementID = account.MailboxReplacementID
	} else {
		account = account.GroupwareAccount()
	}
	c.OwnerDID, c.OwnerPDSOrigin, c.SpaceKey = account.DID, account.PDSOrigin, "primary"
	c.OwnerProfileID = calendarAccountProfile(c, "owner-data")
	return c
}

func calendarAccountProfile(c calendarConfig, name string) string {
	space := "at://" + c.OwnerDID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(c.Epoch) + "/" + c.SpaceKey
	key := "calendar-account-v1\x00" + space + "\x00" + name
	if c.replacementID != "" {
		key += "\x00" + c.replacementID
	}
	profile := sha256.Sum256([]byte(key))
	return base64.RawURLEncoding.EncodeToString(profile[:])
}

func calendarAccountAssertion(c calendarConfig) calendarapi.AssertionConfig {
	space := "at://" + c.OwnerDID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(c.Epoch) + "/" + c.SpaceKey
	return calendarapi.AssertionConfig{Issuer: c.InboxIssuer, Audience: calendarapi.CalendarAudience, CalendarID: calendarapi.CalendarID(space), SpaceURI: space, OwnerDID: c.OwnerDID, OwnerProfileID: c.OwnerProfileID, Epoch: c.Epoch}
}

type calendarAccountsRuntime struct {
	inboxLogin     bool
	origin         string
	config         calendarConfig
	directory      *onboardingbroker.AccountDirectory
	vault          *authvault.Store
	build          func(context.Context, calendarConfig, *authvault.Store) (http.Handler, error)
	mu             sync.Mutex
	handlers       map[string]http.Handler
	publicHandlers map[string]http.Handler
	closed         bool
	baseline       []calendarprofile.CalendarAccount
}

func newCalendarAccountsRuntime(origin string, c calendarConfig, directory *onboardingbroker.AccountDirectory, vault *authvault.Store, build func(context.Context, calendarConfig, *authvault.Store) (http.Handler, error)) *calendarAccountsRuntime {
	baseline := []calendarprofile.CalendarAccount{}
	for _, a := range directory.Snapshot() {
		baseline = append(baseline, calendarprofile.CalendarAccount{DID: a.DID, Origin: a.PDSOrigin})
	}
	return &calendarAccountsRuntime{origin: origin, config: c, directory: directory, vault: vault, build: build, handlers: map[string]http.Handler{}, publicHandlers: map[string]http.Handler{}, baseline: baseline}
}

func (c *calendarAccountsRuntime) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.handlers = nil
	c.publicHandlers = nil
	if c.vault != nil {
		_ = c.vault.Close()
		c.vault = nil
	}
}

func (c *calendarAccountsRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(c.origin)
	if r.Host != u.Host || r.URL.RawPath != "" || r.URL.Fragment != "" || len(r.URL.RawQuery) > 8192 {
		calendarRuntimeProblem(w, http.StatusBadRequest)
		return
	}
	if r.URL.Path == calendarapi.DiscoveryPath {
		c.discoverTarget(w, r)
		return
	}
	var account onboardingbroker.Account
	var found bool
	if calendarapi.KnownPath(r.URL.Path) {
		if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Origin")) != 0 || hasCalendarSecFetchHeader(r.Header) {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if raw == "" || raw == r.Header.Get("Authorization") || len(raw) > 8192 {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		// Unverified claims select only an admitted local target. Nothing is
		// built or sent to the PDS until exact request verification succeeds.
		claims := new(calendarapi.ActorClaims)
		if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		account, found = c.directory.Resolve(claims.Subject, "")
		if !found {
			calendarRuntimeProblem(w, http.StatusNotFound)
			return
		}
		if r.Body == nil {
			r.Body = http.NoBody
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, calendarapi.MaxRequestBody+1))
		if err != nil || len(body) > calendarapi.MaxRequestBody {
			calendarRuntimeProblem(w, http.StatusBadRequest)
			return
		}
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(body))
		key, err := readCalendarAssertionKey(c.config.InboxAssertionKeyFile)
		// Verify the candidate's exact signed binding before committing any
		// target selection. The stored selection is checked independently below.
		candidate := c.config
		candidate.Epoch = claims.Epoch
		if candidate.Epoch != officialspaces.CalendarPinnedEpoch && candidate.Epoch != officialspaces.CalendarCanonicalEpoch {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		candidate = calendarAccountConfig(candidate, account)
		if err != nil {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		if _, verifyErr := calendarapi.VerifyActorAssertion(raw, key, calendarAccountAssertion(candidate), r.Method, r.RequestURI, body, time.Now().UTC()); verifyErr != nil {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
		selected, selectErr := c.accountConfig(r.Context(), account)
		if selectErr != nil {
			calendarRuntimeProblem(w, http.StatusServiceUnavailable)
			return
		}
		cfg := calendarAccountAssertion(selected)
		if _, err := calendarapi.VerifyActorAssertion(raw, key, cfg, r.Method, r.RequestURI, body, time.Now().UTC()); err != nil {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
	} else if ticket, ok := strings.CutPrefix(r.URL.Path, "/oauth/calendar/tickets/"); ok || r.URL.Path == "/oauth/calendar/owner/callback/"+oauthclient.SharedCallbackID {
		vault, err := c.openVault()
		if err != nil {
			calendarRuntimeProblem(w, http.StatusServiceUnavailable)
			return
		}
		var actor string
		if ok {
			actor, err = calendaroauth.TicketOwner(r.Context(), vault, "calendar", ticket, time.Now().UTC())
		} else {
			actor, err = calendaroauth.FlowOwner(r.Context(), vault, "calendar", r.URL.Query().Get("state"))
		}
		if err != nil {
			calendarRuntimeProblem(w, http.StatusNotFound)
			return
		}
		account, found = c.directory.Resolve(actor, "")
	} else {
		for _, candidate := range c.directory.Snapshot() {
			for _, epoch := range []string{officialspaces.CalendarPinnedEpoch, officialspaces.CalendarCanonicalEpoch} {
				offer := c.config
				offer.Epoch = epoch
				expected := calendarAccountConfig(offer, candidate)
				profiles := []string{calendarAccountProfile(expected, "owner-public"), expected.OwnerProfileID}
				matched := false
				for _, profile := range profiles {
					metadata := "/oauth/calendar/owner/client/" + profile + "/metadata.json"
					callback := "/oauth/calendar/owner/callback/" + profile
					matched = matched || r.URL.Path == metadata || r.URL.Path == callback
				}
				if !matched {
					continue
				}
				selected, err := c.accountConfig(r.Context(), candidate)
				if err != nil {
					calendarRuntimeProblem(w, http.StatusServiceUnavailable)
					return
				}
				if selected.OwnerProfileID == expected.OwnerProfileID {
					account, found = candidate, true
				}
				break
			}
			if found {
				break
			}
		}
	}
	if !found {
		calendarRuntimeProblem(w, http.StatusNotFound)
		return
	}
	h, err := c.handler(r.Context(), account, account.ReplaceCalendar || calendarNeedsVaultPath(r.URL.Path) || c.hasExistingVault())
	if err != nil {
		calendarRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	h.ServeHTTP(w, r)
}

func calendarPublicStoragePath(path string) bool {
	if strings.HasPrefix(path, "/oauth/calendar/") {
		return true
	}
	switch path {
	case "/calendar/api/v1/public/rsvps", "/calendar/api/v1/public/events", "/calendar/api/v1/public/start":
		return true
	default:
		return false
	}
}

func calendarNeedsVaultPath(path string) bool {
	return calendarPublicStoragePath(path) || path == "/calendar/api/v1/owner/data/start"
}

func (c *calendarAccountsRuntime) hasExistingVault() bool {
	if c.config.VaultFile == "" || c.config.VaultKeyFile == "" {
		return false
	}
	_, err := os.Stat(c.config.VaultFile)
	return err == nil
}

func (c *calendarAccountsRuntime) handler(ctx context.Context, account onboardingbroker.Account, withPublicStorage bool) (http.Handler, error) {
	selected, err := c.accountConfig(ctx, account)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, calendarapi.ErrUnavailable
	}
	handlers := c.handlers
	if withPublicStorage {
		handlers = c.publicHandlers
	}
	key := account.DID + "\x00" + selected.OwnerPDSOrigin
	if h := handlers[key]; h != nil {
		return h, nil
	}
	if c.vault == nil && (!c.inboxLogin || withPublicStorage) {
		vault, err := openCalendarVault(c.config.VaultFile, c.config.VaultKeyFile)
		if err != nil {
			return nil, err
		}
		c.vault = vault
	}
	h, err := c.build(ctx, selected, c.vault)
	if err != nil {
		return nil, err
	}
	handlers[key] = h
	return h, nil
}

func (c *calendarAccountsRuntime) openVault() (*authvault.Store, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, calendarapi.ErrUnavailable
	}
	if c.vault == nil {
		vault, err := openCalendarVault(c.config.VaultFile, c.config.VaultKeyFile)
		if err != nil {
			return nil, err
		}
		c.vault = vault
	}
	return c.vault, nil
}

type calendarAccountAuthorization struct {
	browser *calendaroauth.Browser
	did     string
}

type calendarPublicWriterSource struct {
	manager *oauthclient.Manager
	vault   *authvault.Store
	profile string
}

func (s calendarPublicWriterSource) Acquire(ctx context.Context) (communitycalendar.AuthenticatedDoer, error) {
	id, err := calendarprofile.Resolve(ctx, s.vault, s.profile, "")
	if errors.Is(err, authvault.ErrNotFound) {
		return nil, communitycalendar.ErrAuthorizationRequired
	}
	if err != nil {
		return nil, err
	}
	doer, err := s.manager.AcquireDoer(ctx, id)
	if errors.Is(err, oauthclient.ErrReauthorizationRequired) || errors.Is(err, repository.ErrUnauthorized) {
		return nil, communitycalendar.ErrAuthorizationRequired
	}
	return doer, err
}

type calendarAccountCleanupBackend struct {
	*calendarapi.AccountBackend
	browser *calendaroauth.Browser
}

func (b calendarAccountCleanupBackend) RetireExpiredConsent(ctx context.Context) error {
	cleanupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return b.browser.RetireExpiredFlows(cleanupCtx)
}

func (s calendarAccountAuthorization) StartAuthorization(ctx context.Context, actor calendarapi.Actor, profile, requestID string) (calendarapi.AuthorizationResult, error) {
	if !actor.Owner || actor.DID != s.did || (profile != "owner-data" && profile != "owner-public") {
		return calendarapi.AuthorizationResult{}, calendarapi.ErrAccess
	}
	ticket, err := s.browser.Issue(ctx, profile, requestID, "", "", "")
	if err != nil {
		return calendarapi.AuthorizationResult{}, calendarapi.ErrUnavailable
	}
	return calendarapi.AuthorizationResult{Status: "authorization_required", Ticket: ticket}, nil
}

func buildCalendarAccountHandler(ctx context.Context, origin string, c calendarConfig, vault *authvault.Store, options calendarBuildOptions) (http.Handler, error) {
	if vault == nil && options.inbox == nil {
		return nil, calendarapi.ErrUnavailable
	}
	cfg := calendarOwnerOAuthConfigFor(origin, c, c.OwnerProfileID, options.privateFixture)
	cfg.AllowHTTP, cfg.Resolver = options.allowHTTP, options.network
	if cfg.CalendarNamespace == calendar.CanonicalSpaceType {
		options.inbox.shareClient(&cfg.Config)
	}
	var manager *oauthclient.Manager
	var err error
	if vault != nil {
		manager, err = oauthclient.NewCalendarAccount(cfg.Config, vault)
		if err != nil {
			return nil, err
		}
	}
	publicProfile := calendarAccountProfile(c, "owner-public")
	publicCfg := calendarOwnerOAuthConfigFor(origin, c, publicProfile, options.privateFixture)
	publicCfg.AllowHTTP, publicCfg.Resolver = options.allowHTTP, options.network
	options.inbox.shareClient(&publicCfg.Config)
	var publicManager *oauthclient.Manager
	if vault != nil {
		publicManager, err = oauthclient.NewCommunityCalendar(publicCfg.Config, vault)
		if err != nil {
			return nil, err
		}
	}
	assertion := calendarAccountAssertion(c)
	target := officialspaces.Target{Origin: c.OwnerPDSOrigin, SpaceURI: assertion.SpaceURI, RepoDID: c.OwnerDID, Epoch: c.Epoch}
	exchanger, err := spacecredential.NewCalendar(spacecredential.CalendarConfig{Config: spacecredential.Config{SpaceURI: target.SpaceURI, SpaceHostOrigin: c.OwnerPDSOrigin, SigningKeys: options.signingKeys, Resolver: options.network, AllowHTTP: options.allowHTTP, AppAccess: spacecredential.AppAccessOpen, PrivateFixture: options.privateFixture}, RepoDID: c.OwnerDID, RepoOrigin: c.OwnerPDSOrigin, RepoSigningKeys: options.repoKeys})
	if err != nil {
		return nil, err
	}
	acquireWithSource := func(ctx context.Context) (calendarOwnerSession, bool, error) {
		if options.inbox != nil && c.replacementID == "" {
			doer, err := options.inbox.acquire(ctx, c.OwnerDID, c.OwnerPDSOrigin, oauthclient.InboxCalendar)
			if err == nil {
				return doer, true, nil
			}
			if !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
				return nil, false, err
			}
		}
		if vault == nil || manager == nil {
			return nil, false, oauthclient.ErrReauthorizationRequired
		}
		id, err := calendarprofile.Resolve(ctx, vault, c.OwnerProfileID, "")
		if err != nil {
			return nil, false, oauthclient.ErrReauthorizationRequired
		}
		if err := validateCalendarActorSession(ctx, vault, c.OwnerDID, c.OwnerPDSOrigin, c.SpaceKey, id, oauthclient.ValidateCalendarAccountGrant, cfg.CalendarNamespace); err != nil {
			return nil, false, oauthclient.ErrReauthorizationRequired
		}
		doer, err := manager.AcquireDoer(ctx, id)
		return doer, false, err
	}
	acquire := func(ctx context.Context) (calendarOwnerSession, error) {
		doer, _, err := acquireWithSource(ctx)
		return doer, err
	}
	source := &calendarOwnerSource{target: target, acquire: func(ctx context.Context) (calendarOwnerSession, error) {
		viaInbox := false
		doer := calendarMembershipDoer{acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) {
			session, usedInbox, err := acquireWithSource(ctx)
			viaInbox = usedInbox
			return session, err
		}}
		private, err := spaceprovision.New(spaceprovision.Config{Origin: c.OwnerPDSOrigin, DID: c.OwnerDID, SpaceKey: c.SpaceKey, SpaceType: cfg.CalendarNamespace, AllowHTTP: options.allowHTTP}, doer)
		if err != nil {
			return nil, err
		}
		verifyErr := private.Verify(ctx)
		if viaInbox && spaceprovision.MayBeMissing(verifyErr) {
			_, verifyErr = private.Ensure(ctx)
		}
		if verifyErr != nil {
			return nil, verifyErr
		}
		return acquire(ctx)
	}, exchange: func(ctx context.Context, session spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		return exchanger.Acquire(ctx, session)
	}}
	owner, err := officialspaces.NewCalendar(officialspaces.Config{Origin: c.OwnerPDSOrigin, SpaceAuthorityDID: c.OwnerDID, RepoDID: c.OwnerDID, SpaceKey: c.SpaceKey, Epoch: c.Epoch, AllowHTTP: options.allowHTTP, RepoSigningKeys: options.repoKeys, ApplicationRecordValidator: calendarstate.ValidateCreate}, source, source)
	if err != nil {
		return nil, err
	}
	community, err := communitycalendar.New(options.repoKeys, options.allowHTTP, options.network)
	if err != nil {
		return nil, err
	}
	if options.privateFixture != nil {
		community.WithPrivateFixture(options.privateFixture)
	}
	if publicManager != nil {
		if err := community.WithWriter(c.OwnerDID, c.OwnerPDSOrigin, calendarPublicWriterSource{manager: publicManager, vault: vault, profile: publicProfile}); err != nil {
			return nil, err
		}
	}
	backend, err := calendarapi.NewAccountBackend(owner, c.TimestampedWrites, community)
	if err != nil {
		return nil, err
	}
	var browser *calendaroauth.Browser
	var apiBackend calendarapi.Backend = backend
	var starter calendarapi.AuthorizationStarter
	if vault != nil {
		browserConfig := calendaroauth.Config{BrokerOrigin: origin, ReturnURL: c.ReturnURL, OwnerDID: c.OwnerDID, Store: vault, Secure: !options.allowHTTP, AllowHTTP: options.allowHTTP, AllowFixtureReturn: options.privateFixture != nil,
			OwnerPublic: calendaroauth.Profile{ID: publicProfile, DID: c.OwnerDID, Origin: c.OwnerPDSOrigin, Manager: publicManager}}
		if manager != nil {
			browserConfig.OwnerData = calendaroauth.Profile{ID: c.OwnerProfileID, DID: c.OwnerDID, Origin: c.OwnerPDSOrigin, Manager: manager}
			browserConfig.PrepareOwner = manager.EnsureCalendar
		}
		browser, err = calendaroauth.New(browserConfig)
		if err != nil {
			return nil, err
		}
		apiBackend = calendarAccountCleanupBackend{AccountBackend: backend, browser: browser}
		starter = calendarAccountAuthorization{browser: browser, did: c.OwnerDID}
	}
	key, err := readCalendarAssertionKey(c.InboxAssertionKeyFile)
	if err != nil {
		return nil, err
	}
	api, err := calendarapi.NewHandler(assertion, key, apiBackend, starter)
	if err != nil {
		return nil, err
	}
	metadataOrigin := origin
	if options.privateFixture != nil {
		metadataOrigin = options.privateFixture.MetadataOrigin
	}
	metadata := map[string][]byte{}
	if publicManager != nil {
		publicMetadata, _ := json.Marshal(publicManager.ClientMetadata())
		metadata[strings.TrimPrefix(publicCfg.ClientID, metadataOrigin)] = publicMetadata
	}
	if manager != nil {
		privateMetadata, _ := json.Marshal(manager.ClientMetadata())
		metadata[strings.TrimPrefix(cfg.ClientID, metadataOrigin)] = privateMetadata
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := metadata[r.URL.Path]; ok {
			if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery {
				calendarRuntimeProblem(w, http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(body)
		} else if strings.HasPrefix(r.URL.Path, "/calendar/api/v1/") {
			api.ServeHTTP(w, r)
		} else if browser != nil {
			if c.replacementID != "" {
				resolver, ok := options.signingKeys.(spaceHostResolver)
				if !ok || verifyMailboxReplacementPDS(r.Context(), onboardingbroker.Account{DID: c.OwnerDID, PDSOrigin: c.OwnerPDSOrigin}, resolver) != nil {
					calendarRuntimeProblem(w, http.StatusServiceUnavailable)
					return
				}
			}
			browser.ServeHTTP(w, r)
		} else {
			calendarRuntimeProblem(w, http.StatusNotFound)
		}
	}), nil
}

func (c *calendarAccountsRuntime) Initialize(ctx context.Context) error {
	if c.inboxLogin {
		return ctx.Err()
	}
	vault, err := c.openVault()
	if err != nil {
		return err
	}
	return calendarprofile.InitializeTargets(ctx, vault, c.baseline, c.config.PermanentNames)
}

func (c *calendarAccountsRuntime) accountConfig(ctx context.Context, a onboardingbroker.Account) (calendarConfig, error) {
	if c.inboxLogin {
		selected := c.config
		selected.Epoch = officialspaces.CalendarCanonicalEpoch
		return calendarAccountConfig(selected, a), ctx.Err()
	}
	if err := c.Initialize(ctx); err != nil {
		return calendarConfig{}, err
	}
	vault, err := c.openVault()
	if err != nil {
		return calendarConfig{}, err
	}
	ns, err := calendarprofile.ResolveTarget(ctx, vault, calendarprofile.CalendarAccount{DID: a.DID, Origin: a.PDSOrigin}, c.config.PermanentNames)
	if err != nil {
		return calendarConfig{}, err
	}
	selected := c.config
	selected.Epoch = officialspaces.CalendarEpochForSpace("at://" + a.DID + "/space/" + ns + "/primary")
	if selected.Epoch == "" {
		return calendarConfig{}, calendarapi.ErrUnavailable
	}
	return calendarAccountConfig(selected, a), nil
}

func (c *calendarAccountsRuntime) discoverTarget(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Origin")) != 0 || hasCalendarSecFetchHeader(r.Header) {
		calendarRuntimeProblem(w, http.StatusUnauthorized)
		return
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(body) != 0 {
			calendarRuntimeProblem(w, http.StatusUnauthorized)
			return
		}
	}
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if raw == r.Header.Get("Authorization") || len(raw) > 8192 {
		calendarRuntimeProblem(w, http.StatusUnauthorized)
		return
	}
	claims := new(jwt.RegisteredClaims)
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		calendarRuntimeProblem(w, http.StatusUnauthorized)
		return
	}
	key, err := readCalendarAssertionKey(c.config.InboxAssertionKeyFile)
	if err != nil || calendarapi.VerifyDiscoveryAssertion(raw, key, c.config.InboxIssuer, claims.Subject, time.Now().UTC()) != nil {
		calendarRuntimeProblem(w, http.StatusUnauthorized)
		return
	}
	account, found := c.directory.Resolve(claims.Subject, "")
	if !found {
		calendarRuntimeProblem(w, http.StatusNotFound)
		return
	}
	selected, err := c.accountConfig(r.Context(), account)
	if err != nil {
		calendarRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	target := calendarAccountAssertion(selected)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		DID           string `json:"did"`
		OwnerDID      string `json:"ownerDid"`
		SpaceURI      string `json:"spaceUri"`
		CalendarID    string `json:"calendarId"`
		Epoch         string `json:"epoch"`
		ProfileID     string `json:"profileId"`
		ReplacementID string `json:"replacementId,omitempty"`
	}{account.DID, target.OwnerDID, target.SpaceURI, target.CalendarID, target.Epoch, target.OwnerProfileID, selected.replacementID})
}
