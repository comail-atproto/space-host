package oauthclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthcompat"
	"github.com/comail-atproto/space-host/internal/outboundmetrics"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidCallback         = errors.New("oauthclient: invalid OAuth callback")
	ErrReauthorizationRequired = errors.New("oauthclient: interactive reauthorization required")
	ErrCleanupRetained         = errors.New("oauthclient: encrypted OAuth session retained for retry")
)

const (
	maxDPoPNonceBytes     = 1024
	maxTokenResponseBytes = 1 << 20
)

type Config struct {
	GroupMail            bool
	PrivateFixture       *PrivateFixture
	ClientAssertionKey   atcrypto.PrivateKey `json:"-"`
	ClientAssertionKeyID string
	LegacyClientID       string
	SharedInboxKey       atcrypto.PrivateKey `json:"-"`
	StartWithSharedInbox bool
	// OptionalFileUploads lets a sign-in ask for FileUploadScope.
	OptionalFileUploads bool
	// CalendarNamespace selects the exact calendar Space type and collections.
	// Empty preserves existing sessions and exact legacy targets.
	CalendarNamespace string
	DID               string
	Handle            string
	Origin            string
	CallbackURL       string
	ClientID          string
	SpaceKey          string
	AllowHTTP         bool
	Resolver          IPResolver
}

type StartResult struct {
	AuthorizationURL string
	Issuer           string
	State            string
	// Apps says that the member is asked for all apps, not for Mail only.
	Apps bool
	// SharedApp says that an app started with the shared client. Its session gets
	// the ID SharedAppSessionID(State).
	SharedApp bool
}

// ProvisioningOutcome carries the exact space result plus an opaque cleanup
// handle only when the encrypted one-time session could not be fully revoked
// and deleted. Callers must persist the handle privately and never log it.
type ProvisioningOutcome struct {
	Result            spaceprovision.Result
	RetainedSessionID string
}

type retainedSessionError struct {
	sessionID string
	err       error
}

func (e *retainedSessionError) Error() string { return e.err.Error() }
func (e *retainedSessionError) Unwrap() error { return e.err }

// RetainedSessionID gives the broker an opaque cleanup handle when a rejected
// callback's remote revocation failed. It is never a browser response or log field.
func RetainedSessionID(err error) string {
	var retained *retainedSessionError
	if errors.As(err, &retained) {
		return retained.sessionID
	}
	return ""
}

type Manager struct {
	legacyConfig      *oauth.ClientConfig
	sharedApp         *oauth.ClientApp
	startWithShared   bool
	fileUploads       bool
	calendarNamespace string
	authorityDID      string
	app               *oauth.ClientApp
	did               syntax.DID
	handle            syntax.Handle
	// Mailbox sign-in uses the stable DID because the saved handle may have changed.
	loginIdentifier string
	origin          string
	spaceKey        string
	client          *http.Client
	newIssuerClient func(string) (*http.Client, error)
	now             func() time.Time
	supportMu       sync.Mutex
	supportUntil    time.Time
	profile         grantProfile
	allowHTTP       bool
	leaseOnce       sync.Once
	lease           chan struct{}
	unsavedMu       sync.Mutex
	// unsaved holds refreshed sessions by ID until the store takes them.
	unsaved map[string]unsavedSession
}

type grantProfile uint8

const (
	grantSteady grantProfile = iota
	grantProvisioning
	grantMailboxLogin
	grantCalendar
	grantCalendarMembership
	grantCalendarPersonal
	grantCalendarPersonalSources
	grantFilePersonal
	grantContactsPersonal
	grantCalendarAccount
	grantContactsAccount
	grantFilesAccount
	grantInboxLogin
	grantCommunityCalendar
	grantDropbat
	grantAtdrive
	grantAtmosphereMail
)

func persistentGrant(profile grantProfile) bool {
	return profile == grantDropbat || profile == grantAtdrive || profile == grantAtmosphereMail || profile == grantInboxLogin || profile == grantContactsAccount || profile == grantFilesAccount || profile == grantSteady || profile == grantMailboxLogin || profile == grantCalendar || profile == grantCalendarMembership || profile == grantCalendarPersonal || profile == grantCalendarPersonalSources || profile == grantFilePersonal || profile == grantContactsPersonal || profile == grantCalendarAccount || profile == grantCommunityCalendar
}

func New(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantSteady)
}

// NewMailboxLogin requests the combined grant on new callbacks while retaining
// compatibility with existing exact steady grants for background delivery.
func NewMailboxLogin(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantMailboxLogin)
}

func NewCalendarAccount(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantCalendarAccount)
}

func NewCommunityCalendar(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	return newManager(cfg, store, grantCommunityCalendar)
}

func newManager(cfg Config, store oauth.ClientAuthStore, profile grantProfile) (*Manager, error) {
	return newManagerForAuthority(cfg, store, profile, cfg.DID)
}

func newManagerForAuthority(cfg Config, store oauth.ClientAuthStore, profile grantProfile, authorityDID string) (*Manager, error) {
	if store == nil {
		return nil, errors.New("oauthclient: encrypted auth store is required")
	}
	did, err := syntax.ParseDID(cfg.DID)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: parse exact DID: %w", err)
	}
	handle := syntax.HandleInvalid
	loginIdentifier := did.String()
	var alsoKnownAs []string
	if cfg.Handle != "" {
		handle, err = syntax.ParseHandle(cfg.Handle)
		if err != nil {
			return nil, fmt.Errorf("oauthclient: parse exact handle: %w", err)
		}
		if profile != grantMailboxLogin && profile != grantInboxLogin {
			loginIdentifier = handle.String()
		}
		alsoKnownAs = []string{"at://" + handle.String()}
	}
	var publicClient bool
	if cfg.PrivateFixture == nil {
		publicClient, err = validateClientLocation(cfg.CallbackURL, cfg.ClientID)
	} else {
		publicClient, err = validateFixtureClientLocation(cfg.CallbackURL, cfg.ClientID, cfg.PrivateFixture.MetadataOrigin)
	}
	if err != nil {
		return nil, err
	}
	if publicClient {
		metadataURL, _ := url.Parse(cfg.ClientID)
		if metadataURL.RawQuery != "" {
			authority, key, err := ParseMetadataTarget(metadataURL.RawQuery)
			if err != nil || authority != authorityDID || key != cfg.SpaceKey {
				return nil, errors.New("oauthclient: public metadata target does not match the requested Space")
			}
		}
	}
	var client *http.Client
	var origin string
	if cfg.PrivateFixture == nil {
		client, origin, err = NewPinnedHTTPClientWithResolver(cfg.Origin, cfg.AllowHTTP, cfg.Resolver)
	} else {
		client, origin, err = cfg.PrivateFixture.ProviderClient(cfg.Origin)
	}
	if err != nil {
		return nil, err
	}
	var scopes []string
	outboundmetrics.MarkPDSOrigin(origin)
	if profile == grantCommunityCalendar {
		scopes = CommunityCalendarScopes()
	} else if profile == grantDropbat {
		scopes, err = dropbatClientScopes(did.String())
	} else if profile == grantAtdrive {
		scopes, err = AtdriveScopes(did.String())
	} else if profile == grantAtmosphereMail {
		scopes = atmosphereMailRequestScopes()
	} else if profile == grantInboxLogin {
		scopes, err = InboxLoginScopes(did.String(), cfg.SpaceKey)
	} else if kind := personalAccountKind(profile); kind != "" {
		scopes, err = PersonalAccountScopes(kind, did.String(), cfg.SpaceKey)
	} else if profile == grantCalendarAccount {
		scopes, err = CalendarAccountScopes(did.String(), cfg.SpaceKey, cfg.CalendarNamespace)
	} else if profile == grantCalendarPersonal {
		scopes, err = CalendarPersonalScopes(did.String(), cfg.SpaceKey, cfg.CalendarNamespace)
	} else if profile == grantCalendarPersonalSources {
		scopes, err = CalendarPersonalSourcesScopes(did.String(), cfg.SpaceKey, cfg.CalendarNamespace)
	} else if profile == grantFilePersonal {
		scopes, err = PrivateFileScopes(did.String(), cfg.SpaceKey)
	} else if profile == grantContactsPersonal {
		scopes, err = ContactsPersonalScopes(did.String(), cfg.SpaceKey)
	} else if profile == grantCalendarMembership {
		scopes, err = CalendarMembershipScopes(authorityDID, cfg.SpaceKey, cfg.CalendarNamespace)
	} else if profile == grantCalendar {
		scopes, err = CalendarScopes(authorityDID, cfg.SpaceKey, did.String() == authorityDID, cfg.CalendarNamespace)
	} else if profile == grantProvisioning {
		scopes, err = ProvisioningScopes(did.String(), cfg.SpaceKey)
	} else if profile == grantMailboxLogin {
		scopes, err = MailboxLoginScopes(did.String(), cfg.SpaceKey)
	} else {
		scopes, err = MailboxScopes(did.String(), cfg.SpaceKey)
	}
	if err != nil {
		return nil, err
	}
	var oauthConfig oauth.ClientConfig
	if publicClient {
		oauthConfig = oauth.NewPublicConfig(cfg.ClientID, cfg.CallbackURL, scopes)
	} else {
		oauthConfig = oauth.NewLocalhostConfig(cfg.CallbackURL, scopes)
	}
	if cfg.ClientAssertionKey != nil {
		if !publicClient || cfg.ClientAssertionKeyID == "" {
			return nil, errors.New("oauthclient: client authentication requires a web client and key ID")
		}
		if err := oauthConfig.SetClientSecret(cfg.ClientAssertionKey, cfg.ClientAssertionKeyID); err != nil {
			return nil, errors.New("oauthclient: invalid client assertion key")
		}
	} else if cfg.ClientAssertionKeyID != "" {
		return nil, errors.New("oauthclient: client assertion key is missing")
	}
	var legacyConfig *oauth.ClientConfig
	if cfg.LegacyClientID != "" {
		legacyWeb, err := validateClientLocation(cfg.CallbackURL, cfg.LegacyClientID)
		if profile != grantInboxLogin || !legacyWeb || err != nil || cfg.LegacyClientID == cfg.ClientID {
			return nil, errors.New("oauthclient: invalid legacy mail client identity")
		}
		legacy := oauth.NewPublicConfig(cfg.LegacyClientID, cfg.CallbackURL, nil)
		legacyConfig = &legacy
	}
	oauthClient := *client
	oauthClient.Transport = oauthcompat.Transport{Base: client.Transport, PublicGroupWriter: cfg.GroupMail && !oauthConfig.IsConfidential()}
	directory := identity.NewMockDirectory()
	directory.Insert(identity.Identity{
		DID: did, Handle: handle, AlsoKnownAs: alsoKnownAs,
		Services: map[string]identity.ServiceEndpoint{
			"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: origin},
		},
	})
	// NewClientApp creates a general identity cache with background workers.
	// This broker already has an exact directory and pinned transports.
	app := &oauth.ClientApp{Config: &oauthConfig, Store: store, Client: &oauthClient, Dir: directory, Resolver: &oauth.Resolver{UserAgent: oauthConfig.UserAgent}}
	manager := &Manager{
		legacyConfig: legacyConfig,
		authorityDID: authorityDID, calendarNamespace: cfg.CalendarNamespace,
		app: app, did: did, handle: handle, loginIdentifier: loginIdentifier, origin: origin, spaceKey: cfg.SpaceKey,
		client: client, now: time.Now, profile: profile, allowHTTP: cfg.AllowHTTP,
	}
	resolverClient := *client
	resolverClient.Transport = &metadataCacheTransport{base: client.Transport, now: func() time.Time { return manager.now() }}
	app.Resolver.Client = &resolverClient
	if cfg.StartWithSharedInbox && cfg.SharedInboxKey == nil {
		return nil, errors.New("oauthclient: shared Inbox sign-in requires the application key")
	}
	if cfg.SharedInboxKey != nil {
		var sharedConfig *oauth.ClientConfig
		prefix := sharedInboxSessionPrefix
		if profile == grantInboxLogin {
			origin, found := strings.CutSuffix(cfg.CallbackURL, sharedInboxCallbackPath)
			if !found || cfg.SpaceKey != "primary" {
				return nil, errors.New("oauthclient: shared Inbox client requires the primary mailbox and exact callback")
			}
			sharedConfig, err = sharedInboxConfig(origin, cfg.SharedInboxKey)
		} else {
			prefix = sharedAppSessionPrefix
			sharedConfig, err = sharedAppConfig(cfg, profile, cfg.SharedInboxKey)
		}
		if err != nil {
			return nil, err
		}
		shared := &oauth.ClientApp{Config: sharedConfig, Store: sharedInboxAuthStore{store, prefix}, Client: app.Client, Dir: app.Dir, Resolver: &oauth.Resolver{Client: app.Resolver.Client, UserAgent: sharedConfig.UserAgent}}
		manager.sharedApp = shared
		manager.startWithShared = cfg.StartWithSharedInbox
		manager.fileUploads = cfg.OptionalFileUploads
	}
	// Fixture mode recognizes only its PDS as the issuer and never creates
	// a new client for a different advertised origin.
	if cfg.PrivateFixture == nil {
		manager.newIssuerClient = func(issuer string) (*http.Client, error) {
			client, _, err := NewPinnedHTTPClientWithResolver(issuer, false, cfg.Resolver)
			if err != nil {
				return nil, err
			}
			client.Transport = oauthcompat.Transport{Base: client.Transport, PublicGroupWriter: cfg.GroupMail && !oauthConfig.IsConfidential()}
			return client, nil
		}
	}
	manager.initializeLease()
	return manager, nil
}

func (m *Manager) Start(ctx context.Context) (string, error) {
	started, err := m.StartDetailed(ctx)
	return started.AuthorizationURL, err
}

func (m *Manager) StartDetailed(ctx context.Context) (StartResult, error) {
	return m.start(ctx, LoginOptions{}, false)
}

// start also asks for the optional permission of this profile, if it has one.
func (m *Manager) start(ctx context.Context, options LoginOptions, dropbatChanges bool) (StartResult, error) {
	if m == nil || m.app == nil {
		return StartResult{}, errors.New("oauthclient: OAuth manager is required")
	}
	issuer, err := m.app.Resolver.ResolveAuthServerURL(ctx, m.origin)
	if err != nil {
		return StartResult{}, fmt.Errorf("oauthclient: discover issuer: %w", err)
	}
	client, err := m.oauthClientForIssuer(m.app.Client, issuer)
	if err != nil {
		return StartResult{}, fmt.Errorf("oauthclient: pin issuer: %w", err)
	}
	resolver := *m.app.Resolver
	if client != m.app.Client {
		resolver.Client = client
	}
	metadata, err := resolver.ResolveAuthServerMetadata(ctx, issuer)
	if err != nil {
		return StartResult{}, fmt.Errorf("oauthclient: fetch issuer metadata: %w", err)
	}
	if metadata.Issuer != issuer {
		return StartResult{}, oauth.ErrInvalidAuthServerMetadata
	}
	authorize, err := url.Parse(metadata.AuthorizationEndpoint)
	if err != nil || !sameOrigin(authorize, issuer) || authorize.ForceQuery || authorize.RawQuery != "" {
		return StartResult{}, fmt.Errorf("%w: authorization URL escaped pinned issuer", repository.ErrTarget)
	}
	for _, endpoint := range []string{metadata.PushedAuthorizationRequestEndpoint, metadata.TokenEndpoint} {
		if !sameOriginString(endpoint, issuer) {
			return StartResult{}, fmt.Errorf("%w: OAuth endpoint escaped pinned issuer", repository.ErrTarget)
		}
	}
	if metadata.RevocationEndpoint != "" && !sameOriginString(metadata.RevocationEndpoint, issuer) {
		return StartResult{}, fmt.Errorf("%w: revocation endpoint escaped pinned issuer", repository.ErrTarget)
	}
	app, info, err := m.sendAuthRequest(ctx, client, metadata, options, dropbatChanges)
	if err != nil {
		return StartResult{}, fmt.Errorf("oauthclient: send authorization request: %w", err)
	}
	info.AccountDID = &m.did
	if err := app.Store.SaveAuthRequestInfo(ctx, *info); err != nil {
		return StartResult{}, fmt.Errorf("oauthclient: save authorization request: %w", err)
	}
	params := url.Values{"client_id": {app.Config.ClientID}, "request_uri": {info.RequestURI}}
	return StartResult{
		AuthorizationURL: metadata.AuthorizationEndpoint + "?" + params.Encode(),
		Issuer:           issuer,
		State:            info.State,
		Apps:             asksForAllApps(info.Scopes),
		SharedApp:        m.sharedApp != nil && app.Config == m.sharedApp.Config && m.profile != grantInboxLogin,
	}, nil
}

// Start uses the issuer advertised by the pinned PDS. A callback or resumed
// session uses the issuer saved with that grant. PDS requests keep their own client.
func (m *Manager) oauthClientForIssuer(base *http.Client, issuer string) (*http.Client, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" {
		return nil, repository.ErrTarget
	}
	if sameOrigin(u, m.origin) {
		return base, nil
	}
	if u.Scheme != "https" || u.Port() != "" || m.newIssuerClient == nil {
		return nil, repository.ErrTarget
	}
	return m.newIssuerClient(issuer)
}

func (m *Manager) ClientMetadata() oauth.ClientMetadata {
	if m == nil || m.app == nil || m.app.Config == nil {
		return oauth.ClientMetadata{}
	}
	metadata := m.app.Config.ClientMetadata()
	if preferred := preferredIncludeScopes(m.profile, m.did.String(), m.spaceKey, m.calendarNamespace); len(preferred) > 0 {
		metadata.Scope = strings.Join(metadataScopesWithFallback(preferred, m.app.Config.Scopes), " ")
	}
	if m.app.Config.IsConfidential() {
		keys := m.app.Config.PublicJWKS()
		for index := range keys.Keys {
			keys.Keys[index].Use = "sig"
		}
		metadata.JWKS = &keys
	}
	return WithInboxBranding(metadata)
}

func (m *Manager) Finish(ctx context.Context, values url.Values) (*oauth.ClientSession, error) {
	if m == nil || !persistentGrant(m.profile) {
		return nil, errors.New("oauthclient: persistent OAuth manager is required")
	}
	return m.finishSession(ctx, values)
}

func (m *Manager) finishSession(ctx context.Context, values url.Values) (*oauth.ClientSession, error) {
	base, pending, err := m.callbackApp(ctx, values.Get("state"))
	if err != nil {
		return nil, err
	}
	if values.Get("error") == "" && pending.AuthServerURL != values.Get("iss") {
		return nil, ErrInvalidCallback
	}
	app := *base
	app.Client, err = m.oauthClientForIssuer(base.Client, pending.AuthServerURL)
	if err != nil {
		return nil, fmt.Errorf("%w: pin callback issuer: %v", ErrInvalidCallback, err)
	}
	data, err := app.ProcessCallback(ctx, values)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCallback, err)
	}
	if store, ok := base.Store.(sharedInboxAuthStore); ok {
		store.bind(data)
	}
	session, sessionErr := m.sessionFromCallbackData(data)
	if sessionErr != nil {
		rejection := fmt.Errorf("%w: reconstruct persisted OAuth session: %v", repository.ErrUnauthorized, sessionErr)
		return nil, m.rejectSession(ctx, data.AccountDID, data.SessionID, nil, rejection)
	}
	session.Client = app.Client
	if data.AccountDID != m.did || !sameOriginString(data.HostURL, m.origin) {
		rejection := fmt.Errorf("%w: OAuth subject or resource server mismatch", repository.ErrTarget)
		return nil, m.rejectSession(ctx, data.AccountDID, data.SessionID, session, rejection)
	}
	granted := data.Scopes
	data.Scopes = normalizeProfileGrant(granted, m.profile, m.did.String(), m.spaceKey, m.calendarNamespace)
	if err := m.validateGrant(data.Scopes); err != nil {
		rejection := fmt.Errorf("%w: %w", repository.ErrUnauthorized, newGrantShapeError(granted, err))
		return nil, m.rejectSession(ctx, data.AccountDID, data.SessionID, session, rejection)
	}
	// ProcessCallback stored the scopes as the host wrote them.
	if !slices.Equal(granted, data.Scopes) {
		if err := app.Store.SaveSession(ctx, *data); err != nil {
			return nil, m.rejectSession(ctx, data.AccountDID, data.SessionID, session, fmt.Errorf("oauthclient: save joined OAuth grant: %w", err))
		}
	}
	return session, nil
}

func (m *Manager) sessionFromCallbackData(data *oauth.ClientSessionData) (*oauth.ClientSession, error) {
	if data == nil {
		return nil, errors.New("oauthclient: callback supplied no session data")
	}
	app := m.sessionApp(data.SessionID)
	if app == nil {
		return nil, errors.New("oauthclient: shared Inbox application key is unavailable")
	}
	privateKey, err := atcrypto.ParsePrivateMultibase(data.DPoPPrivateKeyMultibase)
	if err != nil {
		return nil, err
	}
	session := &oauth.ClientSession{
		Client: app.Client, Config: app.Config, Data: data, DPoPPrivateKey: privateKey,
	}
	session.PersistSessionCallback = func(ctx context.Context, updated *oauth.ClientSessionData) {
		_ = app.Store.SaveSession(ctx, *updated)
	}
	return session, nil
}

func (m *Manager) Resume(ctx context.Context, sessionID string) (*oauth.ClientSession, error) {
	if m == nil || !persistentGrant(m.profile) {
		return nil, errors.New("oauthclient: persistent OAuth manager is required")
	}
	return m.resumeSession(ctx, sessionID)
}

// ErrNoRevocation means that the member's server has no way to end a session.
var ErrNoRevocation = errors.New("oauthclient: remote OAuth revocation unavailable; encrypted session retained for retry")

// RevokeAndDelete acquires the manager lease, loads and validates one exact
// persistent session without auto-rejecting it, confirms remote revocation, and
// only then deletes the encrypted local session. If validation, remote
// revocation, or local deletion fails, the encrypted session remains stored so
// an operator can retry instead of losing the revocation handle while a token
// may still be valid.
func (m *Manager) RevokeAndDelete(ctx context.Context, sessionID string) error {
	if m == nil || !persistentGrant(m.profile) {
		return errors.New("oauthclient: persistent OAuth manager is required")
	}
	release, err := m.acquireLease(ctx)
	if err != nil {
		return err
	}
	defer release()
	// Another process may be using this session; never revoke or delete it
	// under that process, or its later save could recreate the session.
	unlock, err := m.acquireAccountLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	session, err := m.loadValidatedSession(ctx, sessionID)
	if session != nil {
		defer ClearSessionSecrets(session)
	}
	if err != nil {
		return err
	}
	if session.Data == nil || session.Data.AuthServerRevocationEndpoint == "" {
		return ErrNoRevocation
	}
	revokeCtx, revokeCancel := context.WithTimeout(ctx, 10*time.Second)
	err = session.RevokeSession(revokeCtx)
	revokeCancel()
	if err != nil {
		return fmt.Errorf("oauthclient: remote OAuth revocation unconfirmed; encrypted session retained for retry: %w", err)
	}
	deleteCtx, deleteCancel := context.WithTimeout(ctx, 10*time.Second)
	err = m.app.Store.DeleteSession(deleteCtx, m.did, sessionID)
	deleteCancel()
	if err != nil {
		return fmt.Errorf("oauthclient: remote OAuth revocation confirmed but encrypted local session deletion failed: %w", err)
	}
	m.forgetUnsaved(sessionID)
	return nil
}

// RetryRejectedCleanup may revoke a grant whose scope was rejected at callback,
// but only after its account and pinned origin still validate. The broker calls
// this only for handles in the encrypted discarded queue, never ready sessions.
func (m *Manager) RetryRejectedCleanup(ctx context.Context, sessionID string) error {
	if m == nil || !persistentGrant(m.profile) {
		return repository.ErrUnauthorized
	}
	release, err := m.acquireLease(ctx)
	if err != nil {
		return err
	}
	defer release()
	// Another process may be using this session; never revoke or delete it
	// under that process, or its later save could recreate the session.
	unlock, err := m.acquireAccountLock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	session, err := m.loadValidatedSession(ctx, sessionID)
	if session != nil {
		defer ClearSessionSecrets(session)
	}
	if err != nil && (!errors.Is(err, repository.ErrUnauthorized) || session == nil) {
		return err
	}
	return m.cleanupSession(ctx, m.did, sessionID, session)
}

func (m *Manager) resumeSession(ctx context.Context, sessionID string) (*oauth.ClientSession, error) {
	session, err := m.loadValidatedSession(ctx, sessionID)
	if err == nil {
		return session, nil
	}
	if session == nil {
		return nil, err
	}
	// Only now, with cleanup next, ask whether the member moved; a healthy
	// resume never waits on a DID lookup.
	if m.keepMovedSession(ctx) {
		ClearSessionSecrets(session)
		return nil, err
	}
	return nil, m.rejectSession(ctx, m.did, sessionID, session, err)
}

// loadValidatedSession performs no cleanup. Explicit session revocation and
// provisioning cleanup retries use it so validation failures retain the
// encrypted handle for bounded operator recovery.
func (m *Manager) loadValidatedSession(ctx context.Context, sessionID string) (*oauth.ClientSession, error) {
	if sessionID == "" {
		return nil, errors.New("oauthclient: session ID is required")
	}
	app := m.sessionApp(sessionID)
	if app == nil && m.profile != grantInboxLogin {
		return nil, fmt.Errorf("%w: shared application key is unavailable", ErrReauthorizationRequired)
	}
	if app == nil {
		return nil, errors.New("oauthclient: shared Inbox application key is unavailable")
	}
	session, err := app.ResumeSession(ctx, m.did, sessionID)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: resume session: %w", err)
	}
	m.restoreUnsaved(ctx, session.Data)
	if session.Data.AccountDID != m.did || !sameOriginString(session.Data.HostURL, m.origin) {
		return session, fmt.Errorf("%w: resumed OAuth session target mismatch", repository.ErrTarget)
	}
	if session.Data.AuthServerURL != "" {
		client, err := m.oauthClientForIssuer(app.Client, session.Data.AuthServerURL)
		if err != nil {
			return session, fmt.Errorf("oauthclient: pin resumed issuer: %w", err)
		}
		session.Client = client
	}
	if err := m.validateResumedGrant(session.Data.Scopes); err != nil {
		return session, fmt.Errorf("%w: %v", repository.ErrUnauthorized, err)
	}
	if app == m.app && m.legacyConfig != nil && validateAllAppsInboxGrant(session.Data.Scopes, m.did.String(), m.spaceKey) != nil && !slices.Contains(session.Data.Scopes, PermissionMailboxScope) {
		legacy := *m.legacyConfig
		legacy.Scopes = append([]string(nil), session.Data.Scopes...)
		session.Config = &legacy
	}
	return session, nil
}

func (m *Manager) rejectSession(_ context.Context, storageDID syntax.DID, sessionID string, session *oauth.ClientSession, rejection error) error {
	var resumeErr error
	if app := m.sessionApp(sessionID); session == nil && app != nil {
		resumeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		session, resumeErr = app.ResumeSession(resumeCtx, storageDID, sessionID)
		cancel()
	}
	cleanupErr := m.cleanupSession(context.Background(), storageDID, sessionID, session)
	if resumeErr != nil {
		resumeErr = fmt.Errorf("oauthclient: resume rejected OAuth session for cleanup: %w", resumeErr)
	}
	combined := errors.Join(rejection, resumeErr, cleanupErr)
	if storageDID == m.did && validCleanupSessionID(sessionID) && errors.Is(cleanupErr, ErrCleanupRetained) {
		return &retainedSessionError{sessionID: sessionID, err: combined}
	}
	return combined
}

// AcquireDoer serializes all use of one manager's durable session. The lease
// is acquired before resuming so two ClientSession copies can never race token
// refresh or DPoP nonce persistence. Callers must Close the returned doer.
func (m *Manager) AcquireDoer(ctx context.Context, sessionID string) (*SessionDoer, error) {
	return m.acquireDoer(ctx, sessionID, true)
}

// acquireDoer with cleanup false returns a validation failure unchanged: it
// never revokes the grant or deletes the stored session.
func (m *Manager) acquireDoer(ctx context.Context, sessionID string, cleanup bool) (*SessionDoer, error) {
	if m == nil || !persistentGrant(m.profile) {
		return nil, repository.ErrUnauthorized
	}
	waitCtx, cancelWait := m.accountWaitContext(ctx)
	defer cancelWait()
	release, err := m.acquireLease(waitCtx)
	if err != nil {
		return nil, accountBusy(ctx, err)
	}
	unlock, err := m.acquireAccountLock(waitCtx)
	if err != nil {
		release()
		return nil, accountBusy(ctx, err)
	}
	release = func(lease func()) func() { return func() { unlock(); lease() } }(release)
	resume := m.resumeSession
	if !cleanup {
		resume = m.loadValidatedSession
	}
	session, err := resume(ctx, sessionID)
	if err != nil {
		if session != nil {
			ClearSessionSecrets(session)
		}
		release()
		return nil, err
	}
	doer, err := m.sessionDoer(session)
	if err != nil {
		release()
		return nil, err
	}
	doer.release = release
	return doer, nil
}

// EnsureMailbox uses only a newly authorized combined grant. Existing ready
// logins use a read proof instead and never recreate their mailbox.
func (m *Manager) EnsureMailbox(ctx context.Context, sessionID string) error {
	if m == nil || (m.profile != grantMailboxLogin && m.profile != grantInboxLogin) {
		return repository.ErrUnauthorized
	}
	doer, err := m.AcquireDoer(ctx, sessionID)
	if err != nil {
		return err
	}
	defer doer.Close()
	if doer.profile != grantMailboxLogin {
		return repository.ErrUnauthorized
	}
	client, err := spaceprovision.New(spaceprovision.Config{
		Origin: m.origin, DID: m.did.String(), SpaceKey: m.spaceKey, AllowHTTP: m.allowHTTP,
	}, doer)
	if err != nil {
		return err
	}
	_, err = client.Ensure(ctx)
	return err
}

func (m *Manager) sessionDoer(session *oauth.ClientSession) (*SessionDoer, error) {
	if session == nil || session.Data == nil || session.Data.AccountDID != m.did || !sameOriginString(session.Data.HostURL, m.origin) {
		return nil, repository.ErrTarget
	}
	if err := m.validateResumedGrant(session.Data.Scopes); err != nil {
		return nil, fmt.Errorf("%w: %v", repository.ErrUnauthorized, err)
	}
	profile := m.profile
	if (profile == grantMailboxLogin || profile == grantInboxLogin) && ValidateSteadyGrant(session.Data.Scopes, m.did.String(), m.spaceKey) == nil {
		profile = grantSteady
	}
	inboxKey := ""
	var inboxResource InboxResource
	if profile == grantInboxLogin {
		inboxKey, inboxResource = m.spaceKey, InboxMail
		profile = grantMailboxLogin
	}
	return &SessionDoer{
		inboxMailboxKey: inboxKey, inboxResource: inboxResource,
		authorityDID: m.authorityDID, calendarNamespace: m.calendarNamespace,
		session: session, client: m.client, origin: m.origin, did: m.did.String(),
		spaceKey: m.spaceKey, profile: profile,
		persist: m.saveSession, keepUnsaved: m.keepUnsaved,
	}, nil
}

type SessionDoer struct {
	inboxMailboxKey   string
	inboxResource     InboxResource
	calendarNamespace string
	authorityDID      string
	mu                sync.Mutex
	session           *oauth.ClientSession
	client            *http.Client
	origin            string
	did               string
	spaceKey          string
	profile           grantProfile
	persist           func(context.Context, oauth.ClientSessionData) error
	keepUnsaved       func(replaced string, data oauth.ClientSessionData)
	release           func()
}

// SubmissionCollectionsGranted reports the collections held by this resumed
// session's exact grant. It does not infer capability from server settings.
func (d *SessionDoer) SubmissionCollectionsGranted() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return SubmissionCollectionsGranted(d.mailboxScopesLocked(), d.did, d.spaceKey)
}

func (d *SessionDoer) IMAPCollectionsGranted() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return IMAPCollectionsGranted(d.mailboxScopesLocked(), d.did, d.spaceKey)
}

// Combined sign-in retains all scopes in the session. Inspect its mailbox
// grant only after validating the whole consent and the selected resource.
func (d *SessionDoer) mailboxScopesLocked() []string {
	if d.session == nil || d.session.Data == nil {
		return nil
	}
	scopes := d.session.Data.Scopes
	if d.inboxMailboxKey != "" {
		if d.inboxResource != InboxMail || d.spaceKey != d.inboxMailboxKey || validateInboxSessionGrant(scopes, d.did, d.inboxMailboxKey) != nil {
			return nil
		}
	} else {
		return scopes
	}
	for _, scope := range scopes {
		if strings.HasPrefix(scope, "space:"+mailbox.MailboxSpaceType+"?") {
			return []string{"atproto", "blob:" + mailbox.MessageMIMEType, scope}
		}
	}
	return nil
}

// SubmissionReauthorizationRequired reports an exact legacy mailbox grant
// that still permits mail access but lacks the send-journal collections.
func (d *SessionDoer) SubmissionReauthorizationRequired() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	scopes := d.mailboxScopesLocked()
	if SubmissionCollectionsGranted(scopes, d.did, d.spaceKey) {
		return false
	}
	return ValidateSteadyGrant(scopes, d.did, d.spaceKey) == nil || ValidateMailboxLoginGrant(scopes, d.did, d.spaceKey) == nil
}

// ClearSessionSecrets removes all bearer, refresh, nonce, callback, and DPoP
// key material from one transient ClientSession copy. The encrypted vault is
// the only durable owner and can resume a fresh per-operation copy later.
func ClearSessionSecrets(session *oauth.ClientSession) {
	if session == nil {
		return
	}
	if session.Data != nil {
		session.Data.AccessToken = ""
		session.Data.RefreshToken = ""
		session.Data.DPoPPrivateKeyMultibase = ""
		session.Data.DPoPAuthServerNonce = ""
		session.Data.DPoPHostNonce = ""
	}
	session.DPoPPrivateKey = nil
	session.PersistSessionCallback = nil
}

// Close clears the in-memory session secrets and persistence callback held by
// this per-operation doer and releases the manager lease. The encrypted store
// remains the durable owner of the session and can resume it again for a later
// operation.
func (d *SessionDoer) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.session != nil {
		ClearSessionSecrets(d.session)
		d.session = nil
	}
	d.persist, d.keepUnsaved = nil, nil
	release := d.release
	d.release = nil
	d.mu.Unlock()
	if release != nil {
		release()
	}
}

func (m *Manager) acquireLease(ctx context.Context) (func(), error) {
	if ctx == nil {
		return nil, errors.New("oauthclient: operation context is required")
	}
	m.initializeLease()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.lease:
		var once sync.Once
		return func() { once.Do(func() { m.lease <- struct{}{} }) }, nil
	}
}

func (m *Manager) initializeLease() {
	m.leaseOnce.Do(func() {
		m.lease = make(chan struct{}, 1)
		m.lease <- struct{}{}
	})
}

type hostStatusError struct {
	status int
	// code is the reply's raw XRPC error name. Callers must filter it before logging.
	code        string
	nonceAbsent bool
	// challenge is the raw 401 challenge; spacecredential filters it.
	challenge string
	// rateLimit holds a 429's seconds plus one; see rateLimitOf.
	rateLimit [2]int
	err       error
}

func (e *hostStatusError) AuthChallenge() string       { return e.challenge }
func (e *hostStatusError) RetryAfterSeconds() int      { return e.rateLimit[0] - 1 }
func (e *hostStatusError) RateLimitWindowSeconds() int { return e.rateLimit[1] - 1 }

func (e *hostStatusError) NonceAbsent() bool     { return e.nonceAbsent }
func (e *hostStatusError) Error() string         { return e.err.Error() }
func (e *hostStatusError) Unwrap() error         { return e.err }
func (e *hostStatusError) HTTPStatus() int       { return e.status }
func (e *hostStatusError) XRPCErrorName() string { return e.code }

// refreshStatusError keeps the auth server's status. It has no XRPC error
// name, so callers do not mistake it for a reply from the PDS method.
type refreshStatusError struct {
	status    int
	rateLimit [2]int
	// code is the raw OAuth error code. Callers must filter it before logging.
	code string
	err  error
}

func (e *refreshStatusError) Error() string               { return e.err.Error() }
func (e *refreshStatusError) Unwrap() error               { return e.err }
func (e *refreshStatusError) HTTPStatus() int             { return e.status }
func (e *refreshStatusError) OAuthErrorName() string      { return e.code }
func (e *refreshStatusError) RetryAfterSeconds() int      { return e.rateLimit[0] - 1 }
func (e *refreshStatusError) RateLimitWindowSeconds() int { return e.rateLimit[1] - 1 }

// RequestFailure names, in one fixed word, where a member PDS request failed.
type RequestFailure struct {
	reason string
	err    error
}

func (e *RequestFailure) Error() string         { return e.err.Error() }
func (e *RequestFailure) Unwrap() error         { return e.err }
func (e *RequestFailure) FailureReason() string { return e.reason }

func responseDPoPNonce(response *http.Response) (string, error) {
	if response == nil {
		return "", errors.New("oauthclient: response omitted a valid DPoP nonce")
	}
	values := response.Header.Values("DPoP-Nonce")
	if len(values) != 1 || !validDPoPNonce(values[0]) {
		return "", errors.New("oauthclient: response omitted a single valid DPoP nonce")
	}
	return values[0], nil
}

func validDPoPNonce(nonce string) bool {
	if nonce == "" || len(nonce) > maxDPoPNonceBytes {
		return false
	}
	for i := range len(nonce) {
		char := nonce[i]
		if char != 0x21 && (char < 0x23 || char > 0x5b) && (char < 0x5d || char > 0x7e) {
			return false
		}
	}
	return true
}

func (d *SessionDoer) persistHostDPoPNonce(ctx context.Context, nonce string) error {
	if d == nil || d.session == nil || d.session.Data == nil || d.persist == nil {
		return errors.New("oauthclient: PDS DPoP nonce has no durable store")
	}
	updated := *d.session.Data
	updated.DPoPHostNonce = nonce
	if err := d.persist(ctx, updated); err != nil {
		return fmt.Errorf("oauthclient: persist PDS DPoP nonce: %w", err)
	}
	*d.session.Data = updated
	return nil
}

func (d *SessionDoer) Do(ctx context.Context, req *http.Request, endpoint string) (*http.Response, error) {
	if req == nil || req.URL == nil || !sameOrigin(req.URL, d.origin) {
		return nil, repository.ErrTarget
	}
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		return nil, repository.ErrTarget
	}
	if _, err := syntax.ParseNSID(endpoint); err != nil || req.URL.EscapedPath() != "/xrpc/"+endpoint {
		return nil, repository.ErrTarget
	}
	if d.inboxMailboxKey != "" {
		req = req.Clone(ctx)
		if !d.validInboxRequest(req, endpoint) {
			return nil, repository.ErrTarget
		}
	}
	if d.profile == grantCommunityCalendar {
		req = req.Clone(ctx)
		if !validCommunityCalendarRequest(req, endpoint, d.did) {
			return nil, repository.ErrTarget
		}
	}
	if d.profile == grantDropbat {
		req = req.Clone(ctx)
		if !validDropbatRequest(req, endpoint, d.did) {
			return nil, repository.ErrTarget
		}
	}
	if d.profile == grantAtdrive {
		req = req.Clone(ctx)
		if !validAtdriveRequest(req, endpoint, d.did) {
			return nil, repository.ErrTarget
		}
	}
	if d.profile == grantAtmosphereMail {
		req = req.Clone(ctx)
		if !validAtmosphereMailRequest(req, endpoint, d.did) {
			return nil, repository.ErrTarget
		}
	}
	// validInboxRequest checked the Contacts and Files views of an Inbox sign-in.
	if kind := personalAccountKind(d.profile); kind != "" && d.inboxMailboxKey == "" {
		req = req.Clone(ctx)
		if !validPersonalAccountRequest(req, endpoint, d.did, d.spaceKey, kind) {
			return nil, repository.ErrTarget
		}
	}
	if d.profile == grantCalendarMembership {
		req = req.Clone(ctx)
		if !validCalendarMembershipRequest(req, endpoint, d.authorityDID, d.spaceKey, d.calendarNamespace) {
			return nil, repository.ErrTarget
		}
	}
	if d.profile == grantCalendarPersonal {
		req = req.Clone(ctx)
		if !validCalendarPersonalRequest(req, endpoint, d.did, d.spaceKey, d.calendarNamespace) {
			return nil, repository.ErrTarget
		}
	} else if d.profile == grantCalendarPersonalSources {
		req = req.Clone(ctx)
		if !validCalendarPersonalSourcesRequest(req, endpoint, d.did, d.spaceKey, d.calendarNamespace) {
			return nil, repository.ErrTarget
		}
	} else if d.profile == grantFilePersonal {
		req = req.Clone(ctx)
		if !validFilePersonalRequest(req, endpoint, d.did, d.spaceKey) {
			return nil, repository.ErrTarget
		}
	} else if d.profile == grantContactsPersonal {
		req = req.Clone(ctx)
		if !validContactsPersonalRequest(req, endpoint, d.did, d.spaceKey) {
			return nil, repository.ErrTarget
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.session == nil || d.session.Data == nil {
		return nil, repository.ErrTarget
	}
	if err := d.validateGrant(d.session.Data.Scopes); err != nil {
		return nil, fmt.Errorf("%w: %v", repository.ErrUnauthorized, err)
	}
	accessToken, originalNonce := d.session.GetHostAccessData()
	if accessToken == "" {
		return nil, ErrReauthorizationRequired
	}
	dpopURL := *req.URL
	dpopURL.RawQuery = ""
	dpopURL.ForceQuery = false
	dpopURL.Fragment = ""
	dpopURL.RawFragment = ""

	seenNonces := map[string]struct{}{}
	if originalNonce != "" {
		seenNonces[originalNonce] = struct{}{}
	}
	refreshed := false
	nonceRetried := false
	for attempt := range 4 {
		currentToken, currentNonce := d.session.GetHostAccessData()
		if currentToken == "" {
			return nil, ErrReauthorizationRequired
		}
		proof, err := d.session.NewHostDPoP(req.Method, dpopURL.String())
		if err != nil {
			return nil, &RequestFailure{"dpop", fmt.Errorf("oauthclient: create host DPoP proof: %w", err)}
		}
		if latestToken, _ := d.session.GetHostAccessData(); latestToken != currentToken {
			return nil, ErrReauthorizationRequired
		}
		attemptRequest := req.Clone(ctx)
		attemptRequest.Header = req.Header.Clone()
		if attempt > 0 && req.Body != nil {
			if req.GetBody == nil {
				return nil, errors.New("oauthclient: request body cannot be replayed for a DPoP nonce")
			}
			attemptRequest.Body, err = req.GetBody()
			if err != nil {
				return nil, fmt.Errorf("oauthclient: replay request body: %w", err)
			}
		}
		attemptRequest.Header.Set("Authorization", "DPoP "+currentToken)
		attemptRequest.Header.Set("DPoP", proof)
		resp, err := d.client.Do(attemptRequest)
		if err != nil {
			return nil, &RequestFailure{"network", err}
		}
		if resp == nil || resp.Request == nil || !sameOrigin(resp.Request.URL, d.origin) ||
			(resp.Request.Host != "" && !strings.EqualFold(resp.Request.Host, resp.Request.URL.Host)) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			return nil, repository.ErrTarget
		}
		if err := d.validateGrant(d.session.Data.Scopes); err != nil {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("%w: %v", repository.ErrUnauthorized, err)
		}
		newNonce, err := responseDPoPNonce(resp)
		if err != nil {
			// Gateway errors and replies sent before authentication omit the
			// nonce; keep their status and error name for diagnostics.
			var reply struct {
				Error string `json:"error"`
			}
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = json.Unmarshal(data, &reply)
			_ = resp.Body.Close()
			failure := &hostStatusError{status: resp.StatusCode, code: reply.Error, nonceAbsent: len(resp.Header.Values("DPoP-Nonce")) == 0, err: err}
			if resp.StatusCode == http.StatusUnauthorized {
				failure.challenge = AuthChallenge(resp.Header.Values("WWW-Authenticate"))
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				failure.rateLimit = rateLimitOf(resp.Header)
			}
			return nil, &RequestFailure{"dpop", failure}
		}
		authHeader := resp.Header.Get("WWW-Authenticate")
		usesNewNonce := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests && strings.Contains(authHeader, `error="use_dpop_nonce"`)
		if usesNewNonce {
			if nonceRetried || newNonce == currentNonce {
				_ = resp.Body.Close()
				return nil, &RequestFailure{"dpop", errors.New("oauthclient: invalid or repeated PDS DPoP nonce")}
			}
			if _, duplicate := seenNonces[newNonce]; duplicate {
				_ = resp.Body.Close()
				return nil, &RequestFailure{"dpop", errors.New("oauthclient: invalid or repeated PDS DPoP nonce")}
			}
		}
		if newNonce != currentNonce {
			if err := d.persistHostDPoPNonce(ctx, newNonce); err != nil {
				_ = resp.Body.Close()
				return nil, &RequestFailure{"dpop", err}
			}
			seenNonces[newNonce] = struct{}{}
		}
		expired := resp.StatusCode == http.StatusUnauthorized && strings.Contains(authHeader, `error="invalid_token"`)
		if !expired && !usesNewNonce && resp.StatusCode == http.StatusUnauthorized {
			expired = expiredTokenReply(resp)
		}
		if !expired && !usesNewNonce && (resp.StatusCode != http.StatusUnauthorized || authHeader == "") {
			return resp, nil
		}
		if expired {
			_ = resp.Body.Close()
			if refreshed || !persistentGrant(d.profile) {
				return nil, ErrReauthorizationRequired
			}
			if err := d.refreshSteadySession(ctx); err != nil {
				return nil, &RequestFailure{"token_refresh", err}
			}
			refreshed = true
			nonceRetried = false
			continue
		}
		if !usesNewNonce {
			return resp, nil
		}
		_ = resp.Body.Close()
		nonceRetried = true
	}
	return nil, errors.New("oauthclient: exhausted OAuth request retry")
}

// expiredTokenReply reports whether a 401 names ExpiredToken in its XRPC
// error. Some PDSs send it for an expired access token without the
// invalid_token challenge. The caller can still read the whole body.
func expiredTokenReply(resp *http.Response) bool {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(data), resp.Body), resp.Body}
	var reply struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(data, &reply) == nil && reply.Error == "ExpiredToken"
}

// refreshSteadySession finishes a refresh that it started even when the caller
// leaves, because the reply is the only copy of the next refresh token.
func (d *SessionDoer) refreshSteadySession(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer beginRefresh()()
	started := context.WithoutCancel(ctx)
	ctx, cancel := context.WithTimeout(started, refreshLimit)
	defer cancel()
	if d == nil || !persistentGrant(d.profile) || d.session == nil || d.session.Data == nil ||
		d.session.Config == nil || d.session.DPoPPrivateKey == nil {
		return ErrReauthorizationRequired
	}
	data := d.session.Data
	if data.RefreshToken == "" || !sameOriginString(data.AuthServerTokenEndpoint, data.AuthServerURL) {
		return ErrReauthorizationRequired
	}
	tokenEndpoint, err := url.Parse(data.AuthServerTokenEndpoint)
	if err != nil || tokenEndpoint.User != nil || tokenEndpoint.RawQuery != "" || tokenEndpoint.Fragment != "" || tokenEndpoint.Path == "" {
		return repository.ErrTarget
	}

	client := d.client
	if !sameOriginString(data.AuthServerURL, d.origin) {
		client = d.session.Client
		if client == nil {
			return ErrReauthorizationRequired
		}
	}
	nonce := data.DPoPAuthServerNonce
	for attempt := range 2 {
		values := url.Values{
			"client_id":     {d.session.Config.ClientID},
			"grant_type":    {"refresh_token"},
			"refresh_token": {data.RefreshToken},
		}
		if d.session.Config.IsConfidential() {
			assertion, assertionErr := d.session.Config.NewClientAssertion(data.AuthServerURL)
			if assertionErr != nil {
				return fmt.Errorf("oauthclient: create refresh client assertion: %w", assertionErr)
			}
			values.Set("client_assertion_type", oauth.ClientAssertionJWTBearer)
			values.Set("client_assertion", assertion)
		}
		proof, proofErr := oauth.NewAuthDPoP(http.MethodPost, tokenEndpoint.String(), nonce, d.session.DPoPPrivateKey)
		if proofErr != nil {
			return fmt.Errorf("oauthclient: create refresh DPoP proof: %w", proofErr)
		}
		request, requestErr := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint.String(), strings.NewReader(values.Encode()))
		if requestErr != nil {
			return fmt.Errorf("oauthclient: create refresh request: %w", requestErr)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("DPoP", proof)
		response, requestErr := client.Do(request)
		if requestErr != nil {
			return fmt.Errorf("oauthclient: refresh request: %w", requestErr)
		}
		if response == nil || response.Request == nil || response.Request.URL.String() != tokenEndpoint.String() ||
			!sameOrigin(response.Request.URL, data.AuthServerURL) {
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			return repository.ErrTarget
		}
		responseNonce, nonceErr := responseDPoPNonce(response)
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, maxTokenResponseBytes+1))
		_ = response.Body.Close()
		if readErr != nil {
			return fmt.Errorf("oauthclient: read refresh response: %w", readErr)
		}
		if len(payload) > maxTokenResponseBytes {
			return errors.New("oauthclient: refresh response exceeded size limit")
		}
		var oauthError struct {
			Error string `json:"error"`
		}
		decodeErr := json.Unmarshal(payload, &oauthError)
		// A dead grant needs a new sign-in whether or not the reply has a nonce.
		if response.StatusCode == http.StatusBadRequest && (oauthError.Error == "invalid_grant" || oauthError.Error == "invalid_token") {
			return ErrReauthorizationRequired
		}
		if nonceErr != nil {
			return &refreshStatusError{status: response.StatusCode, code: oauthError.Error, rateLimit: rateLimitOf(response.Header), err: nonceErr}
		}
		if response.StatusCode >= 400 && response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests && attempt == 0 && responseNonce != nonce {
			var challenge struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(payload, &challenge) == nil && challenge.Error == "use_dpop_nonce" {
				nonce = responseNonce
				continue
			}
		}
		if response.StatusCode == http.StatusBadRequest {
			if decodeErr != nil {
				return errors.New("oauthclient: invalid token endpoint error response")
			}
			return &refreshStatusError{status: response.StatusCode, code: oauthError.Error, err: errors.New("oauthclient: token refresh rejected")}
		}
		if response.StatusCode != http.StatusOK {
			return &refreshStatusError{status: response.StatusCode, rateLimit: rateLimitOf(response.Header), err: errors.New("oauthclient: token refresh failed")}
		}

		var refreshed struct {
			Subject      string `json:"sub"`
			Scope        string `json:"scope"`
			TokenType    string `json:"token_type"`
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.Unmarshal(payload, &refreshed); err != nil {
			return errors.New("oauthclient: invalid token refresh response")
		}
		effectiveProfile, effectiveKey := d.profile, d.spaceKey
		if d.inboxMailboxKey != "" {
			effectiveProfile, effectiveKey = grantInboxLogin, d.inboxMailboxKey
		}
		refreshedScopes := normalizeProfileGrant(strings.Fields(refreshed.Scope), effectiveProfile, d.did, effectiveKey, d.calendarNamespace)
		if strings.HasPrefix(data.SessionID, sharedInboxSessionPrefix) {
			refreshedScopes = bindSharedInboxScopes(refreshedScopes, refreshed.Subject)
		}
		// A sign-in with all apps must keep them all. Leaving one out is for the
		// callback only, where the member can still be asked again.
		_, had, _ := splitAppGrants(data.Scopes, d.did)
		_, kept, _ := splitAppGrants(refreshedScopes, d.did)
		if effectiveProfile == grantInboxLogin && len(had) != len(kept) {
			return fmt.Errorf("%w: refreshed OAuth grant lost an app", repository.ErrUnauthorized)
		}
		if refreshed.Subject != d.did || !strings.EqualFold(refreshed.TokenType, "DPoP") || refreshed.AccessToken == "" ||
			d.validateGrant(refreshedScopes) != nil {
			return fmt.Errorf("%w: refreshed OAuth grant failed exact validation", repository.ErrUnauthorized)
		}
		nextRefreshToken := refreshed.RefreshToken
		if nextRefreshToken == "" {
			nextRefreshToken = data.RefreshToken
		}
		updated := *data
		updated.AccessToken = refreshed.AccessToken
		updated.RefreshToken = nextRefreshToken
		updated.Scopes = refreshedScopes
		updated.DPoPAuthServerNonce = responseNonce
		saveCtx, cancelSave := context.WithTimeout(started, refreshSaveLimit)
		defer cancelSave()
		if d.persist != nil {
			if err := d.persist(saveCtx, updated); err != nil {
				d.keepUnsaved(data.RefreshToken, updated)
			}
		} else if d.session.PersistSessionCallback != nil {
			d.session.PersistSessionCallback(saveCtx, &updated)
		} else {
			return errors.New("oauthclient: rotated OAuth session has no durable store")
		}
		*data = updated
		return nil
	}
	return errors.New("oauthclient: exhausted auth-server DPoP nonce retry")
}

func (m *Manager) validateResumedGrant(scopes []string) error {
	if (m.profile == grantMailboxLogin || m.profile == grantInboxLogin) && ValidateSteadyGrant(scopes, m.did.String(), m.spaceKey) == nil {
		return nil
	}
	return m.validateGrant(scopes)
}

func (m *Manager) validateGrant(scopes []string) error {
	if m.profile == grantCommunityCalendar {
		return ValidateCommunityCalendarGrant(scopes)
	}
	if m.profile == grantDropbat {
		return ValidateDropbatGrant(scopes, m.did.String())
	}
	if m.profile == grantAtdrive {
		return ValidateAtdriveGrant(scopes, m.did.String())
	}
	if m.profile == grantAtmosphereMail {
		return ValidateAtmosphereMailGrant(scopes, m.did.String())
	}
	if m.profile == grantInboxLogin {
		return validateInboxSessionGrant(scopes, m.did.String(), m.spaceKey)
	}
	if kind := personalAccountKind(m.profile); kind != "" {
		return ValidatePersonalAccountGrant(scopes, kind, m.did.String(), m.spaceKey)
	}
	if m.profile == grantCalendarAccount {
		return ValidateCalendarAccountGrant(scopes, m.did.String(), m.spaceKey, m.calendarNamespace)
	}
	if m.profile == grantCalendarPersonal {
		return ValidateCalendarPersonalGrant(scopes, m.did.String(), m.spaceKey, m.calendarNamespace)
	} else if m.profile == grantCalendarPersonalSources {
		return ValidateCalendarPersonalSourcesGrant(scopes, m.did.String(), m.spaceKey, m.calendarNamespace)
	} else if m.profile == grantFilePersonal {
		return ValidatePrivateFileGrant(scopes, m.did.String(), m.spaceKey)
	} else if m.profile == grantContactsPersonal {
		return ValidateContactsPersonalGrant(scopes, m.did.String(), m.spaceKey)
	}
	if m.profile == grantCalendarMembership {
		return ValidateCalendarMembershipGrant(scopes, m.authorityDID, m.spaceKey, m.calendarNamespace)
	}
	if m.profile == grantCalendar {
		return ValidateCalendarGrant(scopes, m.authorityDID, m.spaceKey, m.did.String() == m.authorityDID, m.calendarNamespace)
	}
	if m.profile == grantMailboxLogin {
		return ValidateMailboxLoginGrant(scopes, m.did.String(), m.spaceKey)
	}
	if m.profile == grantProvisioning {
		return ValidateProvisioningGrant(scopes, m.did.String(), m.spaceKey)
	}
	return ValidateSteadyGrant(scopes, m.did.String(), m.spaceKey)
}

func (d *SessionDoer) validateGrant(scopes []string) error {
	if d.inboxMailboxKey != "" {
		return validateInboxSessionGrant(scopes, d.did, d.inboxMailboxKey)
	}
	if kind := personalAccountKind(d.profile); kind != "" {
		return ValidatePersonalAccountGrant(scopes, kind, d.did, d.spaceKey)
	}
	if d.profile == grantCalendarAccount {
		return ValidateCalendarAccountGrant(scopes, d.did, d.spaceKey, d.calendarNamespace)
	}
	if d.profile == grantCommunityCalendar {
		return ValidateCommunityCalendarGrant(scopes)
	}
	if d.profile == grantDropbat {
		return ValidateDropbatGrant(scopes, d.did)
	}
	if d.profile == grantAtdrive {
		return ValidateAtdriveGrant(scopes, d.did)
	}
	if d.profile == grantAtmosphereMail {
		return ValidateAtmosphereMailGrant(scopes, d.did)
	}
	if d.profile == grantCalendarPersonal {
		return ValidateCalendarPersonalGrant(scopes, d.did, d.spaceKey, d.calendarNamespace)
	} else if d.profile == grantCalendarPersonalSources {
		return ValidateCalendarPersonalSourcesGrant(scopes, d.did, d.spaceKey, d.calendarNamespace)
	} else if d.profile == grantFilePersonal {
		return ValidatePrivateFileGrant(scopes, d.did, d.spaceKey)
	} else if d.profile == grantContactsPersonal {
		return ValidateContactsPersonalGrant(scopes, d.did, d.spaceKey)
	}
	if d.profile == grantCalendarMembership {
		return ValidateCalendarMembershipGrant(scopes, d.authorityDID, d.spaceKey, d.calendarNamespace)
	}
	if d.profile == grantCalendar {
		return ValidateCalendarGrant(scopes, d.authorityDID, d.spaceKey, d.did == d.authorityDID, d.calendarNamespace)
	}
	if d.profile == grantMailboxLogin {
		return ValidateMailboxLoginGrant(scopes, d.did, d.spaceKey)
	}
	if d.profile == grantProvisioning {
		return ValidateProvisioningGrant(scopes, d.did, d.spaceKey)
	}
	return ValidateSteadyGrant(scopes, d.did, d.spaceKey)
}

func (m *Manager) cleanupSession(_ context.Context, did syntax.DID, sessionID string, session *oauth.ClientSession) error {
	if session == nil {
		return fmt.Errorf("%w: remote OAuth revocation unconfirmed because the session could not be loaded", ErrCleanupRetained)
	}
	if session.Data == nil || session.Data.AuthServerRevocationEndpoint == "" {
		return fmt.Errorf("%w: remote OAuth revocation unavailable", ErrCleanupRetained)
	}
	revokeCtx, revokeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	revokeErr := session.RevokeSession(revokeCtx)
	revokeCancel()
	if revokeErr != nil {
		return fmt.Errorf("%w: remote OAuth revocation unconfirmed: %v", ErrCleanupRetained, revokeErr)
	}
	deleteCtx, deleteCancel := context.WithTimeout(context.Background(), 10*time.Second)
	deleteErr := m.app.Store.DeleteSession(deleteCtx, did, sessionID)
	deleteCancel()
	if deleteErr != nil {
		return fmt.Errorf("%w: remote OAuth revocation confirmed but local deletion failed: %v", ErrCleanupRetained, deleteErr)
	}
	m.forgetUnsaved(sessionID)
	return nil
}

// Provisioner owns one isolated exact-skey create grant. The session never
// escapes: Finish creates/verifies the predetermined mailbox, confirms remote
// revocation, and only then deletes the encrypted local retry handle.
type Provisioner struct {
	manager *Manager
}

func NewProvisioner(cfg Config, store oauth.ClientAuthStore) (*Provisioner, error) {
	manager, err := newManager(cfg, store, grantProvisioning)
	if err != nil {
		return nil, err
	}
	return &Provisioner{manager: manager}, nil
}

func (p *Provisioner) Start(ctx context.Context) (string, error) {
	if p == nil || p.manager == nil {
		return "", errors.New("oauthclient: provisioning manager is required")
	}
	return p.manager.Start(ctx)
}

func (p *Provisioner) StartDetailed(ctx context.Context) (StartResult, error) {
	if p == nil || p.manager == nil {
		return StartResult{}, errors.New("oauthclient: provisioning manager is required")
	}
	return p.manager.StartDetailed(ctx)
}

func (p *Provisioner) ClientMetadata() oauth.ClientMetadata {
	if p == nil || p.manager == nil {
		return oauth.ClientMetadata{}
	}
	return p.manager.ClientMetadata()
}

func (p *Provisioner) Finish(ctx context.Context, values url.Values) (spaceprovision.Result, error) {
	outcome, err := p.FinishDetailed(ctx, values)
	return outcome.Result, err
}

func (p *Provisioner) FinishDetailed(ctx context.Context, values url.Values) (ProvisioningOutcome, error) {
	if p == nil || p.manager == nil {
		return ProvisioningOutcome{}, errors.New("oauthclient: provisioning manager is required")
	}
	session, err := p.manager.finishSession(ctx, values)
	if err != nil {
		var retained *retainedSessionError
		if errors.As(err, &retained) {
			return ProvisioningOutcome{RetainedSessionID: retained.sessionID}, err
		}
		return ProvisioningOutcome{}, err
	}
	return p.completeDetailed(ctx, session)
}

func (p *Provisioner) completeDetailed(ctx context.Context, session *oauth.ClientSession) (ProvisioningOutcome, error) {
	if session == nil || session.Data == nil {
		return ProvisioningOutcome{}, repository.ErrTarget
	}
	doer, doerErr := p.manager.sessionDoer(session)
	var result spaceprovision.Result
	var provisionErr error
	if doerErr == nil {
		client, err := spaceprovision.New(spaceprovision.Config{
			Origin: p.manager.origin, DID: p.manager.did.String(), SpaceKey: p.manager.spaceKey,
			AllowHTTP: p.manager.allowHTTP,
		}, doer)
		if err != nil {
			provisionErr = err
		} else {
			result, provisionErr = client.Ensure(ctx)
		}
	} else {
		provisionErr = doerErr
	}
	cleanupErr := p.manager.cleanupSession(ctx, p.manager.did, session.Data.SessionID, session)
	outcome := ProvisioningOutcome{Result: result}
	if errors.Is(cleanupErr, ErrCleanupRetained) {
		outcome.RetainedSessionID = session.Data.SessionID
	}
	return outcome, errors.Join(provisionErr, cleanupErr)
}

// RetryCleanup resumes one exact retained create-only provisioning session,
// revalidates its account/provider/grant binding, and retries revoke-then-delete.
func (p *Provisioner) RetryCleanup(ctx context.Context, sessionID string) error {
	if p == nil || p.manager == nil || p.manager.profile != grantProvisioning {
		return errors.New("oauthclient: provisioning manager is required")
	}
	if !validCleanupSessionID(sessionID) {
		return errors.New("oauthclient: invalid retained provisioning session ID")
	}
	session, err := p.manager.loadValidatedSession(ctx, sessionID)
	if err != nil {
		return err
	}
	return p.manager.cleanupSession(ctx, p.manager.did, sessionID, session)
}

func validCleanupSessionID(sessionID string) bool {
	return sessionID != "" && len(sessionID) <= 1024 && !strings.ContainsAny(sessionID, "\r\n\x00")
}

// CredentialBinding identifies the exact validated grant without exposing its tokens.
func (d *SessionDoer) CredentialBinding() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.session == nil || d.session.Data == nil {
		return ""
	}
	return d.did + "\x00" + d.origin + "\x00" + d.session.Data.SessionID + "\x00" + strings.Join(d.session.Data.Scopes, " ")
}
