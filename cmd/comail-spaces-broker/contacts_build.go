package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/contactstate"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/securefile"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

type contactBuildOptions struct {
	inbox          *inboxLoginRuntime
	allowHTTP      bool
	network        oauthclient.IPResolver
	signingKeys    spacecredential.SigningKeyResolver
	repoKeys       spacecredential.RepoSigningKeyResolver
	privateFixture *oauthclient.PrivateFixture
	// cleanup is set only for Files, when its cleanup report is on.
	cleanup fileauthority.CleanupLedger
}

func contactsSpaceURI(c contactsConfig) string {
	return "at://" + c.ActorDID + "/space/" + contacts.SpaceType + "/" + c.SpaceKey
}

// Recovery gets its own OAuth client and vault entry. Inbox still signs
// requests for the same actor-owned Contacts Space and address book.
func contactsOAuthProfile(c contactsConfig) string {
	if c.replacementID == "" {
		return c.ProfileID
	}
	digest := sha256.Sum256([]byte("contacts-replacement-v1\x00" + c.ProfileID + "\x00" + c.replacementID))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func contactsOAuthConfig(origin string, c contactsConfig, allowHTTP bool, resolver oauthclient.IPResolver) oauthclient.Config {
	return contactsOAuthConfigFor(origin, c, contactBuildOptions{allowHTTP: allowHTTP, network: resolver})
}

func contactsOAuthConfigFor(origin string, c contactsConfig, options contactBuildOptions) oauthclient.Config {
	profile := contactsOAuthProfile(c)
	metadataOrigin := origin
	if options.privateFixture != nil {
		metadataOrigin = options.privateFixture.MetadataOrigin
	}
	return oauthclient.Config{
		DID: c.ActorDID, Origin: c.PDSOrigin, SpaceKey: c.SpaceKey,
		ClientID:       metadataOrigin + "/oauth/contacts/client/" + profile + "/metadata.json",
		CallbackURL:    origin + "/oauth/contacts/callback/" + profile,
		PrivateFixture: options.privateFixture,
		AllowHTTP:      options.allowHTTP, Resolver: options.network,
	}
}

func contactsOAuthMetadata(origin string, c contactsConfig) map[string][]byte {
	return contactsOAuthMetadataFor(origin, c, nil)
}

func contactsOAuthMetadataFor(origin string, c contactsConfig, privateFixture *oauthclient.PrivateFixture) map[string][]byte {
	cfg := contactsOAuthConfigFor(origin, c, contactBuildOptions{privateFixture: privateFixture})
	metadataOrigin := origin
	if privateFixture != nil {
		metadataOrigin = privateFixture.MetadataOrigin
	}
	scopes, err := oauthclient.ContactsPersonalScopes(c.ActorDID, c.SpaceKey)
	if c.ReturnURL != "" {
		scopes, err = oauthclient.PersonalAccountMetadataScopes("contacts", c.ActorDID, c.SpaceKey)
	}
	if err != nil {
		return map[string][]byte{}
	}
	public := oauth.NewPublicConfig(cfg.ClientID, cfg.CallbackURL, scopes)
	encoded, err := json.Marshal(oauthclient.WithInboxBranding(public.ClientMetadata()))
	if err != nil {
		return map[string][]byte{}
	}
	return map[string][]byte{strings.TrimPrefix(cfg.ClientID, metadataOrigin): encoded}
}

func readContactsSessionID(path string) (string, error) {
	data, err := securefile.Read(path, 256)
	if err != nil {
		return "", errors.New("contacts session reference unavailable")
	}
	id := strings.TrimSuffix(string(data), "\n")
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(raw) < 16 || len(raw) > 64 || base64.RawURLEncoding.EncodeToString(raw) != id {
		return "", errors.New("contacts session reference invalid")
	}
	return id, nil
}

func validateContactsSession(ctx context.Context, vault *authvault.Store, c contactsConfig, id string) error {
	data, err := vault.GetSession(ctx, syntax.DID(c.ActorDID), id)
	if err != nil || data == nil {
		return errors.New("contacts authorization unavailable")
	}
	defer oauthclient.ClearSessionSecrets(&oauth.ClientSession{Data: data})
	grantErr := oauthclient.ValidateContactsPersonalGrant(data.Scopes, c.ActorDID, c.SpaceKey)
	if c.ReturnURL != "" {
		grantErr = oauthclient.ValidatePersonalAccountGrant(data.Scopes, "contacts", c.ActorDID, c.SpaceKey)
	}
	if data.AccountDID.String() != c.ActorDID || data.SessionID != id || data.HostURL != c.PDSOrigin || data.AccessToken == "" || grantErr != nil {
		return errors.New("contacts authorization invalid")
	}
	return nil
}

func buildContactsAuthority(ctx context.Context, origin string, c contactsConfig, options contactBuildOptions) (*contactapi.PersonalContacts, func(), error) {
	vault, err := authvault.Open(c.VaultFile, c.VaultKeyFile)
	if err != nil {
		return nil, nil, errors.New("contacts vault unavailable")
	}
	cleanup := func() { _ = vault.Close() }
	manager, err := oauthclient.NewContactsPersonal(contactsOAuthConfig(origin, c, options.allowHTTP, options.network), vault)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	resolve := func(ctx context.Context) (string, error) {
		id, err := readContactsSessionID(c.SessionIDFile)
		if err != nil || validateContactsSession(ctx, vault, c, id) != nil {
			return "", oauthclient.ErrReauthorizationRequired
		}
		return id, nil
	}
	if _, err := resolve(ctx); err != nil {
		cleanup()
		return nil, nil, err
	}
	personal, err := newContactsAuthority(origin, c, options, manager, resolve)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return personal, cleanup, nil
}

func buildContactsConsent(ctx context.Context, origin string, c contactsConfig, options contactBuildOptions) (*contactapi.PersonalContacts, *calendaroauth.Browser, func(), error) {
	vault, err := openCalendarVault(c.VaultFile, c.VaultKeyFile)
	if err != nil {
		return nil, nil, nil, err
	}
	cleanup := func() { _ = vault.Close() }
	cfg := contactsOAuthConfigFor(origin, c, options)
	options.inbox.shareClient(&cfg)
	manager, err := oauthclient.NewPersonalAccount(cfg, "contacts", vault)
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	resolve := func(ctx context.Context) (string, error) {
		id, err := calendarprofile.Resolve(ctx, vault, contactsOAuthProfile(c), "")
		if err != nil || validateContactsSession(ctx, vault, c, id) != nil {
			return "", oauthclient.ErrReauthorizationRequired
		}
		return id, nil
	}
	personal, err := newContactsAuthority(origin, c, options, manager, resolve)
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	browser, err := calendaroauth.New(calendaroauth.Config{Kind: "contacts", BrokerOrigin: origin, ReturnURL: c.ReturnURL, OwnerDID: c.ActorDID, Store: vault, Secure: !options.allowHTTP, AllowHTTP: options.allowHTTP, AllowFixtureReturn: options.privateFixture != nil,
		OwnerData: calendaroauth.Profile{ID: contactsOAuthProfile(c), DID: c.ActorDID, Origin: c.PDSOrigin, Manager: manager}, PrepareOwner: manager.EnsurePersonalSpace})
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	return personal, browser, cleanup, nil
}

func newContactsAuthority(origin string, c contactsConfig, options contactBuildOptions, manager *oauthclient.Manager, resolve func(context.Context) (string, error)) (*contactapi.PersonalContacts, error) {
	acquire := func(ctx context.Context) (*oauthclient.SessionDoer, error) {
		if options.inbox != nil && c.replacementID == "" {
			if doer, err := options.inbox.acquire(ctx, c.ActorDID, c.PDSOrigin, oauthclient.InboxContacts); err == nil {
				return doer, nil
			} else if !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
				return nil, err
			}
		}
		sessionID, err := resolve(ctx)
		if err != nil {
			return nil, oauthclient.ErrReauthorizationRequired
		}
		return manager.AcquireDoer(ctx, sessionID)
	}
	target := officialspaces.Target{Origin: c.PDSOrigin, SpaceURI: contactsSpaceURI(c), RepoDID: c.ActorDID, Epoch: c.Epoch}
	exchanger, err := spacecredential.NewContactsPersonal(spacecredential.CalendarConfig{Config: spacecredential.Config{SpaceURI: target.SpaceURI, SpaceHostOrigin: target.Origin, SigningKeys: options.signingKeys, Resolver: options.network, AllowHTTP: options.allowHTTP, AppAccess: spacecredential.AppAccessOpen, PrivateFixture: options.privateFixture}, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: options.repoKeys})
	if err != nil {
		return nil, errors.New("contacts runtime unavailable")
	}
	source := &calendarOwnerSource{target: target, acquire: func(ctx context.Context) (calendarOwnerSession, error) {
		return acquire(ctx)
	}, exchange: func(ctx context.Context, session spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		return exchanger.Acquire(ctx, session)
	}}
	client, err := officialspaces.NewContacts(officialspaces.Config{Origin: target.Origin, SpaceAuthorityDID: target.RepoDID, RepoDID: target.RepoDID, SpaceKey: c.SpaceKey, Epoch: target.Epoch, AllowHTTP: options.allowHTTP, RepoSigningKeys: options.repoKeys, ApplicationRecordValidator: contactstate.ValidateCreate}, source, source)
	if err != nil {
		return nil, errors.New("contacts runtime unavailable")
	}
	var inboxSpace *spaceprovision.Config
	if options.inbox != nil {
		inboxSpace = &spaceprovision.Config{Origin: c.PDSOrigin, DID: c.ActorDID, SpaceKey: c.SpaceKey, SpaceType: contacts.SpaceType, AllowHTTP: options.allowHTTP}
	}
	access := &contactsPersonalAccess{target: target, acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) {
		return acquire(ctx)
	}, allowHTTP: options.allowHTTP, inboxSpace: inboxSpace}
	personal, err := contactapi.NewPersonal(c.ActorDID, client, access)
	if err != nil {
		return nil, errors.New("contacts runtime unavailable")
	}
	return personal, nil
}

type contactsPersonalAccess struct {
	target     officialspaces.Target
	acquire    func(context.Context) (officialspaces.ScopedDoer, error)
	allowHTTP  bool
	inboxSpace *spaceprovision.Config
}

func (a *contactsPersonalAccess) Target() officialspaces.Target { return a.target }

func (a *contactsPersonalAccess) Verify(ctx context.Context) error {
	if a == nil || a.acquire == nil {
		return contactapi.ErrAccess
	}
	session := calendarMembershipDoer{acquire: a.acquire}
	inspector, err := calendarmembership.NewContactsPersonal(calendarmembership.Config{Origin: a.target.Origin, SpaceURI: a.target.SpaceURI, Epoch: a.target.Epoch, AllowHTTP: a.allowHTTP}, a.target.RepoDID, session)
	if err != nil {
		return contactapi.ErrAccess
	}
	if a.inboxSpace == nil {
		if err := inspector.Verify(ctx); repository.RateLimit(err) != nil {
			return repository.RateLimit(err)
		} else if errors.Is(err, oauthclient.ErrReauthorizationRequired) {
			return contactapi.ErrAuthorizationRequired
		} else if err != nil {
			return contactapi.ErrAccess
		}
		return nil
	}
	space, err := spaceprovision.New(*a.inboxSpace, session)
	if err != nil {
		return contactapi.ErrAccess
	}
	if err := verifyInboxSpace(ctx, space, inspector.Verify); repository.RateLimit(err) != nil {
		return repository.RateLimit(err)
	} else if errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		return contactapi.ErrAuthorizationRequired
	} else if err != nil {
		return contactapi.ErrAccess
	}
	return nil
}
