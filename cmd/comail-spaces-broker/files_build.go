package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

type filesServices struct {
	authority *fileauthority.Authority
	access    fileapi.Access
	browser   *calendaroauth.Browser
	cleanup   func()
}

func filesOAuthConfig(origin string, c filesConfig, options contactBuildOptions) oauthclient.Config {
	metadataOrigin := origin
	if options.privateFixture != nil {
		metadataOrigin = options.privateFixture.MetadataOrigin
	}
	return oauthclient.Config{
		DID: c.ActorDID, Origin: c.PDSOrigin, SpaceKey: c.SpaceKey,
		ClientID:       metadataOrigin + "/oauth/files/client/" + c.ProfileID + "/metadata.json",
		CallbackURL:    origin + "/oauth/files/callback/" + c.ProfileID,
		PrivateFixture: options.privateFixture,
		AllowHTTP:      options.allowHTTP, Resolver: options.network,
	}
}

func filesOAuthMetadata(origin string, c filesConfig, privateFixture *oauthclient.PrivateFixture) map[string][]byte {
	cfg := filesOAuthConfig(origin, c, contactBuildOptions{privateFixture: privateFixture})
	metadataOrigin := origin
	if privateFixture != nil {
		metadataOrigin = privateFixture.MetadataOrigin
	}
	scopes, err := oauthclient.PersonalAccountMetadataScopes("files", c.ActorDID, c.SpaceKey)
	if err != nil {
		return nil
	}
	public := oauth.NewPublicConfig(cfg.ClientID, cfg.CallbackURL, scopes)
	encoded, err := json.Marshal(oauthclient.WithInboxBranding(public.ClientMetadata()))
	if err != nil {
		return nil
	}
	return map[string][]byte{strings.TrimPrefix(cfg.ClientID, metadataOrigin): encoded}
}

func buildFilesServices(ctx context.Context, origin string, c filesConfig, options contactBuildOptions) (*filesServices, error) {
	services := &filesServices{cleanup: func() {}}
	complete := false
	defer func() {
		if !complete {
			services.cleanup()
		}
	}()
	vault, err := openCalendarVault(c.VaultFile, c.VaultKeyFile)
	if err != nil {
		return nil, err
	}
	services.cleanup = func() { _ = vault.Close() }
	cfg := filesOAuthConfig(origin, c, options)
	options.inbox.shareClient(&cfg)
	manager, err := oauthclient.NewPersonalAccount(cfg, "files", vault)
	if err != nil {
		return nil, err
	}
	resolve := func(ctx context.Context) (string, error) {
		id, err := calendarprofile.Resolve(ctx, vault, c.ProfileID, "")
		if err != nil {
			return "", oauthclient.ErrReauthorizationRequired
		}
		session, err := vault.GetSession(ctx, syntax.DID(c.ActorDID), id)
		if err != nil || session == nil {
			return "", oauthclient.ErrReauthorizationRequired
		}
		defer oauthclient.ClearSessionSecrets(&oauth.ClientSession{Data: session})
		if session.AccountDID.String() != c.ActorDID || session.SessionID != id || session.HostURL != c.PDSOrigin || session.AccessToken == "" || oauthclient.ValidatePersonalAccountGrant(session.Scopes, "files", c.ActorDID, c.SpaceKey) != nil {
			return "", oauthclient.ErrReauthorizationRequired
		}
		return id, nil
	}
	services.browser, err = calendaroauth.New(calendaroauth.Config{Kind: "files", BrokerOrigin: origin, ReturnURL: c.ReturnURL, OwnerDID: c.ActorDID, Store: vault, Secure: !options.allowHTTP, AllowHTTP: options.allowHTTP, AllowFixtureReturn: options.privateFixture != nil, OwnerData: calendaroauth.Profile{ID: c.ProfileID, DID: c.ActorDID, Origin: c.PDSOrigin, Manager: manager}, PrepareOwner: manager.EnsurePersonalSpace})
	if err != nil {
		return nil, err
	}
	acquire := func(ctx context.Context) (*oauthclient.SessionDoer, error) {
		if options.inbox != nil {
			if doer, err := options.inbox.acquire(ctx, c.ActorDID, c.PDSOrigin, oauthclient.InboxFiles); err == nil {
				return doer, nil
			} else if !errors.Is(err, oauthclient.ErrReauthorizationRequired) {
				return nil, err
			}
		}
		id, err := resolve(ctx)
		if err != nil {
			return nil, err
		}
		return manager.AcquireDoer(ctx, id)
	}
	target := officialspaces.Target{Origin: c.PDSOrigin, SpaceURI: filesSpaceURI(c), RepoDID: c.ActorDID, Epoch: c.Epoch}
	var inboxSpace *spaceprovision.Config
	if options.inbox != nil {
		inboxSpace = &spaceprovision.Config{Origin: c.PDSOrigin, DID: c.ActorDID, SpaceKey: c.SpaceKey, SpaceType: fileauthority.PersonalSpaceType, AllowHTTP: options.allowHTTP}
	}
	services.access = &filesPersonalAccess{target: target, acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) {
		return acquire(ctx)
	}, allowHTTP: options.allowHTTP, inboxSpace: inboxSpace}
	if c.PrivateByteTransportQualified {
		exchanger, err := spacecredential.NewFilePersonal(spacecredential.FilePersonalConfig{Config: spacecredential.Config{SpaceURI: target.SpaceURI, SpaceHostOrigin: target.Origin, SigningKeys: options.signingKeys, Resolver: options.network, AllowHTTP: options.allowHTTP, AppAccess: spacecredential.AppAccessOpen, PrivateFixture: options.privateFixture}, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: options.repoKeys})
		if err != nil {
			return nil, err
		}
		source := &calendarOwnerSource{target: target, acquire: func(ctx context.Context) (calendarOwnerSession, error) {
			return acquire(ctx)
		}, exchange: func(ctx context.Context, session spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
			return exchanger.Acquire(ctx, session)
		}}
		client, err := officialspaces.NewFilePersonal(officialspaces.FilePersonalConfig{Config: officialspaces.Config{Origin: target.Origin, SpaceAuthorityDID: target.RepoDID, RepoDID: target.RepoDID, SpaceKey: c.SpaceKey, Epoch: target.Epoch, AllowHTTP: options.allowHTTP, RepoSigningKeys: options.repoKeys, ApplicationRecordValidator: func(repo, collection, key string, value json.RawMessage) error {
			if repo != c.ActorDID {
				return repository.ErrTarget
			}
			if collection == fileauthority.FileCollection || collection == fileauthority.TombstoneCollection {
				return fileauthority.ValidateMetadataRecord(fileauthority.MetadataRecord{Key: key, Value: value})
			}
			return nil
		}}, PrivateByteTransportQualified: true, CleanupReport: options.cleanup != nil}, source, source)
		if err != nil {
			return nil, err
		}
		fileTarget, err := fileauthority.NewTarget(c.PDSOrigin, c.ActorDID, c.SpaceKey)
		if err != nil {
			return nil, err
		}
		store, err := client.NewStore(fileTarget)
		if err != nil {
			return nil, err
		}
		services.authority, err = fileauthority.New(fileTarget, store, fileauthority.Limits{Enabled: true, HierarchyWrites: c.HierarchyWrites})
		if err != nil {
			return nil, err
		}
		if options.cleanup != nil {
			services.authority.ReportCleanup(options.cleanup, time.Now, logFilesCleanup())
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	complete = true
	return services, nil
}

// logFilesCleanup logs a Space's report when it changes. The line names no
// member, Space or file.
func logFilesCleanup() func(fileauthority.CleanupReport, error) {
	var mu sync.Mutex
	var last fileauthority.CleanupReport
	var failed bool
	return func(report fileauthority.CleanupReport, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			if !failed {
				log.Print("files cleanup report unavailable; nothing was deleted")
			}
			failed = true
			return
		}
		failed = false
		if report == last {
			return
		}
		last = report
		log.Printf("files cleanup report only, nothing deleted: due=%d due_bytes=%d waiting=%d waiting_bytes=%d", report.Due, report.DueBytes, report.Waiting, report.WaitingBytes)
	}
}

type filesPersonalAccess struct {
	target     officialspaces.Target
	acquire    func(context.Context) (officialspaces.ScopedDoer, error)
	allowHTTP  bool
	inboxSpace *spaceprovision.Config
}

func (a *filesPersonalAccess) Target() officialspaces.Target { return a.target }
func (a *filesPersonalAccess) Verify(ctx context.Context) error {
	session, err := a.acquire(ctx)
	if limited := repository.RateLimit(err); limited != nil {
		if session != nil {
			session.Close()
		}
		return limited
	}
	if errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		return fileapi.ErrAuthorizationRequired
	}
	if err != nil || session == nil {
		if session != nil {
			session.Close()
		}
		return repository.ErrUnauthorized
	}
	defer session.Close()
	inspector, err := calendarmembership.NewFilePersonal(calendarmembership.Config{Origin: a.target.Origin, SpaceURI: a.target.SpaceURI, Epoch: a.target.Epoch, AllowHTTP: a.allowHTTP}, a.target.RepoDID, session)
	if err != nil {
		return repository.ErrUnauthorized
	}
	if a.inboxSpace == nil {
		if err := inspector.Verify(ctx); repository.RateLimit(err) != nil {
			return repository.RateLimit(err)
		} else if err != nil {
			return repository.ErrUnauthorized
		}
		return nil
	}
	space, err := spaceprovision.New(*a.inboxSpace, session)
	if err != nil {
		return repository.ErrUnauthorized
	}
	if err := verifyInboxSpace(ctx, space, inspector.Verify); repository.RateLimit(err) != nil {
		return repository.RateLimit(err)
	} else if err != nil {
		return repository.ErrUnauthorized
	}
	return nil
}
