package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendaradmission"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/securefile"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type calendarBuildOptions struct {
	inbox          *inboxLoginRuntime
	allowHTTP      bool
	network        oauthclient.IPResolver
	signingKeys    spacecredential.SigningKeyResolver
	repoKeys       spacecredential.RepoSigningKeyResolver
	privateFixture *oauthclient.PrivateFixture
}

type calendarAuthorizationStarter struct {
	browser     *calendaroauth.Browser
	config      calendarConfig
	memberToken func(context.Context, calendarapi.Actor) (string, string, string, error)
}

type calendarCleanupBackend struct {
	*calendarapi.CanonicalBackend
	browser *calendaroauth.Browser
}

func (b calendarCleanupBackend) RetireExpiredConsent(ctx context.Context) error {
	cleanupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	browserErr := b.browser.RetireExpiredFlows(cleanupCtx)
	cancel()
	return errors.Join(browserErr, b.CanonicalBackend.RetireExpiredConsent(ctx))
}

func (s calendarAuthorizationStarter) StartAuthorization(ctx context.Context, actor calendarapi.Actor, profile, requestID string) (calendarapi.AuthorizationResult, error) {
	if (profile == "owner-personal" || profile == "member-personal") && !s.permitsPersonal(actor, profile) {
		return calendarapi.AuthorizationResult{}, calendarapi.ErrAccess
	}
	if (profile == "owner-source" || profile == "member-source") && !s.permitsSources(actor, profile) {
		return calendarapi.AuthorizationResult{}, calendarapi.ErrAccess
	}
	invitationToken, policyID, memberMode := "", "", ""
	if profile == "member-calendar" {
		invitation, policy, mode, err := s.memberToken(ctx, actor)
		if err != nil {
			return calendarapi.AuthorizationResult{}, err
		}
		invitationToken, policyID, memberMode = invitation, policy, mode
	}
	ticket, err := s.browser.Issue(ctx, profile, requestID, invitationToken, policyID, memberMode)
	if err != nil {
		return calendarapi.AuthorizationResult{}, calendarapi.ErrUnavailable
	}
	return calendarapi.AuthorizationResult{Status: "authorization_required", Ticket: ticket}, nil
}

func calendarOwnerOAuthConfig(origin string, c calendarConfig, profile string) oauthclient.CalendarConfig {
	return calendarOwnerOAuthConfigFor(origin, c, profile, nil)
}

func calendarOwnerOAuthConfigFor(origin string, c calendarConfig, profile string, privateFixture *oauthclient.PrivateFixture) oauthclient.CalendarConfig {
	metadataOrigin := origin
	if privateFixture != nil {
		metadataOrigin = privateFixture.MetadataOrigin
	}
	return oauthclient.CalendarConfig{
		Config: oauthclient.Config{
			CalendarNamespace: officialspaces.CalendarSpaceTypeForEpoch(c.Epoch),
			DID:               c.OwnerDID,
			Origin:            c.OwnerPDSOrigin,
			SpaceKey:          c.SpaceKey,
			ClientID:          metadataOrigin + "/oauth/calendar/owner/client/" + profile + "/metadata.json",
			CallbackURL:       origin + "/oauth/calendar/owner/callback/" + profile,
			PrivateFixture:    privateFixture,
		},
		AuthorityDID: c.OwnerDID,
	}
}
func calendarOAuthMetadata(origin string, c calendarConfig) map[string][]byte {
	result := map[string][]byte{}
	for _, profile := range []string{c.OwnerProfileID, c.MembershipProfileID} {
		scopes, _ := oauthclient.CalendarScopes(c.OwnerDID, c.SpaceKey, true, officialspaces.CalendarSpaceTypeForEpoch(c.Epoch))
		if profile == c.MembershipProfileID {
			scopes, _ = oauthclient.CalendarMembershipScopes(c.OwnerDID, c.SpaceKey, officialspaces.CalendarSpaceTypeForEpoch(c.Epoch))
		}
		cfg := calendarOwnerOAuthConfig(origin, c, profile)
		public := oauth.NewPublicConfig(cfg.ClientID, cfg.CallbackURL, scopes)
		encoded, _ := json.Marshal(oauthclient.WithInboxBranding(public.ClientMetadata()))
		result[strings.TrimPrefix(cfg.ClientID, origin)] = encoded
	}
	memberScopes, _ := oauthclient.CalendarScopes(c.OwnerDID, c.SpaceKey, false, officialspaces.CalendarSpaceTypeForEpoch(c.Epoch))
	memberClientID := origin + "/oauth/calendar/client/" + c.MemberProfileID + "/metadata.json"
	memberCallback := origin + "/oauth/calendar/callback/" + c.MemberProfileID
	public := oauth.NewPublicConfig(memberClientID, memberCallback, memberScopes)
	encoded, _ := json.Marshal(oauthclient.WithInboxBranding(public.ClientMetadata()))
	result[strings.TrimPrefix(memberClientID, origin)] = encoded
	if c.Personal != nil {
		for _, owner := range []bool{true, false} {
			cfg := calendarPersonalOAuthConfig(origin, c, owner)
			scopes, _ := oauthclient.CalendarPersonalScopes(cfg.DID, cfg.SpaceKey, cfg.CalendarNamespace)
			public := oauth.NewPublicConfig(cfg.ClientID, cfg.CallbackURL, scopes)
			encoded, _ := json.Marshal(oauthclient.WithInboxBranding(public.ClientMetadata()))
			result[strings.TrimPrefix(cfg.ClientID, origin)] = encoded
		}
		if c.Personal.OwnerSourcesProfileID != "" {
			for _, owner := range []bool{true, false} {
				cfg := calendarPersonalSourcesOAuthConfig(origin, c, owner)
				scopes, _ := oauthclient.CalendarPersonalSourcesScopes(cfg.DID, cfg.SpaceKey, cfg.CalendarNamespace)
				public := oauth.NewPublicConfig(cfg.ClientID, cfg.CallbackURL, scopes)
				encoded, _ := json.Marshal(oauthclient.WithInboxBranding(public.ClientMetadata()))
				result[strings.TrimPrefix(cfg.ClientID, origin)] = encoded
			}
		}
	}
	return result
}

func readCalendarAssertionKey(path string) (ed25519.PublicKey, error) {
	data, err := securefile.Read(path, 128)
	if err != nil {
		return nil, errors.New("calendar Inbox assertion key unavailable")
	}
	encoded := strings.TrimSuffix(string(data), "\n")
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != encoded {
		return nil, errors.New("calendar Inbox assertion key invalid")
	}
	return ed25519.PublicKey(key), nil
}

// Check references without invoking Manager's rejected-grant cleanup. A swapped
// or misconfigured reference must not revoke another valid owner grant.
func validateCalendarOwnerSession(ctx context.Context, vault *authvault.Store, c calendarConfig, id string, membership bool) error {
	data, err := vault.GetSession(ctx, syntax.DID(c.OwnerDID), id)
	if err != nil || data == nil {
		return errors.New("calendar owner authorization unavailable")
	}
	defer oauthclient.ClearSessionSecrets(&oauth.ClientSession{Data: data})
	if data.AccountDID.String() != c.OwnerDID || data.SessionID != id || data.HostURL != c.OwnerPDSOrigin || data.AccessToken == "" {
		return errors.New("calendar owner authorization invalid")
	}
	if membership {
		err = oauthclient.ValidateCalendarMembershipGrant(data.Scopes, c.OwnerDID, c.SpaceKey, officialspaces.CalendarSpaceTypeForEpoch(c.Epoch))
	} else {
		err = oauthclient.ValidateCalendarGrant(data.Scopes, c.OwnerDID, c.SpaceKey, true, officialspaces.CalendarSpaceTypeForEpoch(c.Epoch))
	}
	if err != nil {
		return errors.New("calendar owner authorization invalid")
	}
	return nil
}

func buildCalendarHandler(ctx context.Context, origin string, c calendarConfig, token string, forbiddenTokens []string, options calendarBuildOptions) (http.Handler, func(), error) {
	for _, existing := range forbiddenTokens {
		if token == existing {
			return nil, nil, errors.New("calendar bearer must be distinct from mail and certification bearers")
		}
	}
	vault, err := openCalendarVault(c.VaultFile, c.VaultKeyFile)
	if err != nil {
		return nil, nil, errors.New("calendar vault unavailable")
	}
	cleanup := func() { _ = vault.Close() }
	fail := func(err error) (http.Handler, func(), error) { cleanup(); return nil, nil, err }
	ownerCfg := calendarOwnerOAuthConfig(origin, c, c.OwnerProfileID)
	ownerCfg.AllowHTTP, ownerCfg.Resolver = options.allowHTTP, options.network
	ownerManager, err := oauthclient.NewCalendar(ownerCfg, vault)
	if err != nil {
		return fail(errors.New("calendar owner runtime unavailable"))
	}
	managementCfg := calendarOwnerOAuthConfig(origin, c, c.MembershipProfileID)
	managementCfg.AllowHTTP, managementCfg.Resolver = options.allowHTTP, options.network
	managementManager, err := oauthclient.NewCalendarMembership(managementCfg, vault)
	if err != nil {
		return fail(errors.New("calendar membership runtime unavailable"))
	}
	memberManager, err := oauthclient.NewCalendar(oauthclient.CalendarConfig{Config: oauthclient.Config{CalendarNamespace: officialspaces.CalendarSpaceTypeForEpoch(c.Epoch), DID: c.MemberDID, Origin: c.MemberPDSOrigin, SpaceKey: c.SpaceKey, ClientID: origin + "/oauth/calendar/client/" + c.MemberProfileID + "/metadata.json", CallbackURL: origin + "/oauth/calendar/callback/" + c.MemberProfileID, AllowHTTP: options.allowHTTP, Resolver: options.network}, AuthorityDID: c.OwnerDID}, vault)
	if err != nil {
		return fail(errors.New("calendar member runtime unavailable"))
	}
	space := "at://" + c.OwnerDID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(c.Epoch) + "/" + c.SpaceKey
	target := officialspaces.Target{Origin: c.OwnerPDSOrigin, SpaceURI: space, RepoDID: c.OwnerDID, Epoch: c.Epoch}
	exchanger, err := spacecredential.NewCalendar(spacecredential.CalendarConfig{Config: spacecredential.Config{SpaceURI: space, SpaceHostOrigin: c.OwnerPDSOrigin, SigningKeys: options.signingKeys, Resolver: options.network, AllowHTTP: options.allowHTTP, AppAccess: spacecredential.AppAccessOpen}, RepoDID: c.OwnerDID, RepoOrigin: c.OwnerPDSOrigin, RepoSigningKeys: options.repoKeys})
	if err != nil {
		return fail(errors.New("calendar credential exchange unavailable"))
	}
	source := &calendarOwnerSource{target: target, acquire: func(ctx context.Context) (calendarOwnerSession, error) {
		ownerID, err := calendarprofile.Resolve(ctx, vault, c.OwnerProfileID, c.OwnerSessionIDFile)
		if err != nil {
			return nil, oauthclient.ErrReauthorizationRequired
		}
		if err := validateCalendarOwnerSession(ctx, vault, c, ownerID, false); err != nil {
			return nil, oauthclient.ErrReauthorizationRequired
		}
		return ownerManager.AcquireDoer(ctx, ownerID)
	}, exchange: func(ctx context.Context, member spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		return exchanger.Acquire(ctx, member)
	}}
	owner, err := officialspaces.NewCalendar(officialspaces.Config{Origin: c.OwnerPDSOrigin, SpaceAuthorityDID: c.OwnerDID, RepoDID: c.OwnerDID, SpaceKey: c.SpaceKey, Epoch: c.Epoch, AllowHTTP: options.allowHTTP, RepoSigningKeys: options.repoKeys, ApplicationRecordValidator: calendarstate.ValidateCreate}, source, source)
	if err != nil {
		return fail(errors.New("calendar owner transport unavailable"))
	}
	management := calendarMembershipDoer{acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) {
		managementID, err := calendarprofile.Resolve(ctx, vault, c.MembershipProfileID, c.MembershipSessionIDFile)
		if err != nil {
			return nil, oauthclient.ErrReauthorizationRequired
		}
		if err := validateCalendarOwnerSession(ctx, vault, c, managementID, true); err != nil {
			return nil, oauthclient.ErrReauthorizationRequired
		}
		return managementManager.AcquireDoer(ctx, managementID)
	}}
	provider, err := calendarmembership.New(calendarmembership.Config{Origin: c.OwnerPDSOrigin, SpaceURI: space, Epoch: c.Epoch, AllowHTTP: options.allowHTTP}, management)
	if err != nil {
		return fail(errors.New("calendar membership transport unavailable"))
	}
	consent, err := calendarinvite.New(calendarinvite.Config{SpaceURI: space, MemberDID: c.MemberDID, MemberOrigin: c.MemberPDSOrigin, Role: c.Role, PolicyID: c.PolicyID, ExpiresAt: c.ExpiresAt, AllowHTTP: options.allowHTTP}, vault, memberManager)
	if err != nil {
		return fail(errors.New("calendar consent runtime unavailable"))
	}
	ownerLock := new(sync.Mutex)
	var canonical *calendarapi.CanonicalBackend
	memberInstaller, err := calendaradmission.New(consent, owner, provider)
	if err != nil {
		return fail(errors.New("calendar member admission runtime unavailable"))
	}
	personal, err := buildCalendarPersonalAuthorization(origin, c, vault, options, func(ctx context.Context, actor calendarapi.Actor) error {
		if canonical == nil {
			return calendarapi.ErrUnavailable
		}
		return canonical.AuthorizePersonalConsent(ctx, actor)
	})
	if err != nil {
		return fail(errors.New("calendar personal authorization runtime unavailable"))
	}
	browserConfig := calendaroauth.Config{
		BrokerOrigin: origin, ReturnURL: c.ReturnURL, OwnerDID: c.OwnerDID, Store: vault, Secure: !options.allowHTTP, AllowHTTP: options.allowHTTP,
		OwnerData:  calendaroauth.Profile{ID: c.OwnerProfileID, DID: c.OwnerDID, Origin: c.OwnerPDSOrigin, Manager: ownerManager, FallbackSessionIDFile: c.OwnerSessionIDFile},
		Membership: calendaroauth.Profile{ID: c.MembershipProfileID, DID: c.OwnerDID, Origin: c.OwnerPDSOrigin, Manager: managementManager, FallbackSessionIDFile: c.MembershipSessionIDFile},
		Member:     calendaroauth.Profile{ID: c.MemberProfileID, DID: c.MemberDID, Origin: c.MemberPDSOrigin, Manager: memberManager},
		Consent:    consent, InstallMember: func(ctx context.Context, inviteToken string) error {
			ownerLock.Lock()
			defer ownerLock.Unlock()
			_, err := memberInstaller.Install(ctx, inviteToken)
			return err
		},
		ReauthorizeMember: func(ctx context.Context, inviteToken, sessionID string) error {
			if canonical == nil {
				return calendarapi.ErrUnavailable
			}
			if err := canonical.PromoteMemberReauthorization(ctx, inviteToken, sessionID); err != nil {
				return err
			}
			return calendarprofile.Promote(ctx, vault, c.MemberProfileID, sessionID)
		},
	}
	if personal != nil {
		browserConfig.OwnerPersonal, browserConfig.MemberPersonal = personal.owner.profile, personal.member.profile
		browserConfig.ValidatePersonal = personal.Validate
		browserConfig.CheckPersonalSession = personal.CheckSession
		if personal.sourceOwner != nil && personal.sourceMember != nil {
			browserConfig.OwnerSource, browserConfig.MemberSource = personal.sourceOwner.profile, personal.sourceMember.profile
			browserConfig.ValidateSource, browserConfig.CheckSourceSession = personal.Validate, personal.CheckSession
		}
	}
	browser, err := calendaroauth.New(browserConfig)
	if err != nil {
		return fail(errors.New("calendar OAuth browser runtime unavailable"))
	}
	memberTarget := officialspaces.Target{Origin: c.MemberPDSOrigin, SpaceURI: space, RepoDID: c.MemberDID, Epoch: c.Epoch}
	memberExchanger, err := spacecredential.NewCalendar(spacecredential.CalendarConfig{Config: spacecredential.Config{SpaceURI: space, SpaceHostOrigin: c.OwnerPDSOrigin, SigningKeys: options.signingKeys, Resolver: options.network, AllowHTTP: options.allowHTTP, AppAccess: spacecredential.AppAccessOpen}, RepoDID: c.MemberDID, RepoOrigin: c.MemberPDSOrigin, RepoSigningKeys: options.repoKeys})
	if err != nil {
		return fail(errors.New("calendar member credential exchange unavailable"))
	}
	memberSource, err := calendarapi.NewMemberSource(memberTarget, func(ctx context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		return memberExchanger.Acquire(ctx, source)
	})
	if err != nil {
		return fail(errors.New("calendar member source unavailable"))
	}
	memberClient, err := officialspaces.NewCalendar(officialspaces.Config{Origin: c.MemberPDSOrigin, SpaceAuthorityDID: c.OwnerDID, RepoDID: c.MemberDID, SpaceKey: c.SpaceKey, Epoch: c.Epoch, AllowHTTP: options.allowHTTP, RepoSigningKeys: options.repoKeys, ApplicationRecordValidator: calendarstate.ValidateCreate}, memberSource, memberSource)
	if err != nil {
		return fail(errors.New("calendar member transport unavailable"))
	}
	var privateCalendar *calendarapi.PersonalCalendar
	var sourcePreferences *calendarapi.SourcePreferencesCalendar
	if personal != nil {
		privateCalendar, err = personal.Calendar(space, options)
		if err != nil {
			return fail(errors.New("calendar personal transport unavailable"))
		}
		if personal.sourceOwner != nil {
			sourcePreferences, err = personal.Sources(space, options)
			if err != nil {
				return fail(errors.New("calendar source preferences transport unavailable"))
			}
		}
	}
	canonical, err = calendarapi.NewCanonicalBackend(calendarapi.CalendarBackendConfig{OwnerDID: c.OwnerDID, MemberDID: c.MemberDID, MemberOrigin: c.MemberPDSOrigin, SpaceURI: space, CalendarID: calendarapi.CalendarID(space), OfferRole: c.Role, Personal: privateCalendar, Sources: sourcePreferences, TimestampedWrites: c.TimestampedWrites, Owner: owner, Member: memberClient, Membership: provider, Consent: consent, CreateInvitation: consent.CreateOnceForPolicy, InstallMember: func(ctx context.Context, token string) (string, error) {
		result, err := memberInstaller.Install(ctx, token)
		return result.PolicyID, err
	}, OwnerLock: ownerLock, RetireMemberSessions: func(ctx context.Context) error {
		officialspaces.Forget(officialspaces.ForgetScope{DID: c.MemberDID, SpaceURI: space})
		acceptedErr := consent.RetireAcceptedSessions(ctx)
		profileErr := calendarprofile.Retire(ctx, vault, c.MemberProfileID, memberManager.RevokeAndDelete)
		return errors.Join(acceptedErr, profileErr)
	}})
	if err != nil {
		return fail(errors.New("canonical calendar runtime unavailable"))
	}
	assertionKey, err := readCalendarAssertionKey(c.InboxAssertionKeyFile)
	if err != nil {
		return fail(errors.New("calendar assertion verification unavailable"))
	}
	api, err := calendarapi.NewHandler(calendarapi.AssertionConfig{Issuer: c.InboxIssuer, Audience: calendarapi.CalendarAudience, CalendarID: calendarapi.CalendarID(space), SpaceURI: space, OwnerDID: c.OwnerDID, OwnerProfileID: c.OwnerProfileID, MemberDID: c.MemberDID, MemberProfileID: c.MemberProfileID, Epoch: c.Epoch}, assertionKey, calendarCleanupBackend{CanonicalBackend: canonical, browser: browser}, calendarAuthorizationStarter{browser: browser, config: c, memberToken: canonical.MemberAuthorization})
	if err != nil {
		return fail(errors.New("calendar API authorization unavailable"))
	}
	admission, err := calendaradmission.NewHandlerWithOwnerLock(calendaradmission.HandlerConfig{Browser: calendarinvite.BrowserConfig{BrokerOrigin: origin}, OwnerToken: token}, consent, owner, provider, ownerLock)
	if err != nil {
		return fail(errors.New("calendar admission runtime unavailable"))
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/calendar/api/v1/") {
			api.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/oauth/calendar/tickets/") || strings.HasPrefix(r.URL.Path, "/oauth/calendar/owner/callback/") || strings.HasPrefix(r.URL.Path, "/oauth/calendar/callback/") {
			browser.ServeHTTP(w, r)
			return
		}
		admission.ServeHTTP(w, r)
	})
	return handler, cleanup, nil
}

func openCalendarVault(vaultPath, keyPath string) (*authvault.Store, error) {
	vaultInfo, vaultErr := os.Lstat(vaultPath)
	keyInfo, keyErr := os.Lstat(keyPath)
	vaultMissing := errors.Is(vaultErr, os.ErrNotExist)
	keyMissing := errors.Is(keyErr, os.ErrNotExist)
	if vaultErr != nil && !vaultMissing || keyErr != nil && !keyMissing {
		return nil, errors.New("calendar vault unavailable")
	}
	if vaultMissing && keyMissing {
		store, err := authvault.Create(vaultPath, keyPath)
		if err == nil {
			return store, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		return authvault.Open(vaultPath, keyPath)
	}
	if vaultInfo == nil || keyInfo == nil {
		return nil, errors.New("calendar vault and key must exist together")
	}
	return authvault.Open(vaultPath, keyPath)
}
