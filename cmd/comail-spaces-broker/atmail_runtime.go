package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/atmailapi"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func newAtmailAccountsRuntime(origin string, c atmailConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) *groupwareAccountsRuntime {
	return &groupwareAccountsRuntime{origin: origin, kind: "atmail", inboxLogin: true, directory: directory, handlers: map[string]groupwareRuntime{}, build: func(account onboardingbroker.Account) groupwareRuntime {
		return &atmailRuntime{origin: origin, config: c, account: account, options: options}
	}}
}

type atmailRuntime struct {
	origin  string
	config  atmailConfig
	account onboardingbroker.Account
	options contactBuildOptions
}

func (a *atmailRuntime) Close() {}
func (a *atmailRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin, _ := url.Parse(a.origin)
	if r.Host != origin.Host {
		contactRuntimeProblem(w, 400)
		return
	}
	key, err := readContactsAssertionKey(a.config.InboxAssertionKeyFile)
	if err != nil {
		contactRuntimeProblem(w, 503)
		return
	}
	space := "at://" + a.account.DID + "/space/" + atmail.MailboxSpaceType + "/atmail"
	handler, err := atmailapi.NewHandler(fileapi.HandlerConfig{Issuer: a.config.InboxIssuer, ActorDID: a.account.DID, SpaceURI: space, ProfileID: groupwareAccountProfile("atmail", space), Epoch: officialspaces.AtmailMailboxPinnedEpoch}, key, a.backend(space))
	if err != nil {
		contactRuntimeProblem(w, 503)
		return
	}
	handler.ServeHTTP(w, r)
}
func (a *atmailRuntime) backend(space string) atmailapi.Backend {
	acquire := func(ctx context.Context) (*oauthclient.SessionDoer, error) {
		return a.options.inbox.acquire(ctx, a.account.DID, a.account.PDSOrigin, oauthclient.InboxAtmail)
	}
	writer := calendarMembershipDoer{acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) { return acquire(ctx) }}
	client := func() (*atmailapi.Client, error) {
		return atmailapi.NewClient(a.account.PDSOrigin, a.account.DID, a.options.repoKeys, a.options.network, a.options.allowHTTP, writer)
	}
	storeSpace := "at://" + a.account.DID + "/space/" + atmail.StoreSpaceType + "/atmail"
	return atmailapi.Backend{
		Verify: func(ctx context.Context) error {
			session, err := acquire(ctx)
			if session != nil {
				session.Close()
			}
			if errors.Is(err, oauthclient.ErrReauthorizationRequired) {
				return fileapi.ErrAuthorizationRequired
			}
			return err
		},
		Provision: func(ctx context.Context) error {
			p, err := spaceprovision.New(spaceprovision.Config{Origin: a.account.PDSOrigin, DID: a.account.DID, SpaceKey: "atmail", SpaceType: atmail.MailboxSpaceType, AllowHTTP: a.options.allowHTTP}, writer)
			if err != nil {
				return err
			}
			if _, err = p.Ensure(ctx); err != nil {
				return err
			}
			storeProv, err := spaceprovision.New(spaceprovision.Config{Origin: a.account.PDSOrigin, DID: a.account.DID, SpaceKey: "atmail", SpaceType: atmail.StoreSpaceType, AllowHTTP: a.options.allowHTTP}, writer)
			if err != nil {
				return err
			}
			if _, err = storeProv.Ensure(ctx); err != nil {
				return err
			}
			return p.EnsureAtmailDeclaration(ctx, nil)
		},
		Disable: func(ctx context.Context) error {
			p, err := spaceprovision.New(spaceprovision.Config{Origin: a.account.PDSOrigin, DID: a.account.DID, SpaceKey: "atmail", SpaceType: atmail.MailboxSpaceType, AllowHTTP: a.options.allowHTTP}, writer)
			if err != nil {
				return err
			}
			return p.DisableAtmailMailbox(ctx)
		},
		Discover: func(ctx context.Context, did string) (atmailapi.Destination, error) {
			c, err := client()
			if err != nil {
				return atmailapi.Destination{}, err
			}
			return c.Discover(ctx, did)
		},
		CheckDelivery: func(ctx context.Context, targetSpace, key, expectedCID string) (atmailapi.Receipt, bool, error) {
			c, err := client()
			if err != nil {
				return atmailapi.Receipt{}, false, err
			}
			return c.GetOwnDelivery(ctx, targetSpace, key, expectedCID)
		},
		Publish: func(ctx context.Context, targetSpace, key string, record json.RawMessage) (atmailapi.Receipt, error) {
			c, err := client()
			if err != nil {
				return atmailapi.Receipt{}, err
			}
			return c.Publish(ctx, targetSpace, key, record)
		},
		Read: func(ctx context.Context) (officialspaces.AtmailRead, error) {
			base := spacecredential.Config{SpaceURI: space, SpaceHostOrigin: a.account.PDSOrigin, SigningKeys: a.options.signingKeys, Resolver: a.options.network, AllowHTTP: a.options.allowHTTP, AppAccess: spacecredential.AppAccessOpen}
			delegation := &calendarOwnerSource{acquire: func(ctx context.Context) (calendarOwnerSession, error) { return acquire(ctx) }}
			authority := atmailReader(func(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
				x, err := spacecredential.NewAtmailAuthority(base)
				if err != nil {
					return nil, err
				}
				return x.Acquire(ctx, delegation)
			})
			reader := atmailReader(func(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
				x, err := spacecredential.NewAtmail(spacecredential.AtmailConfig{Config: base, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: a.options.repoKeys})
				if err != nil {
					return nil, err
				}
				return x.Acquire(ctx, delegation)
			})
			mailbox, err := officialspaces.NewAtmailMailbox(officialspaces.AtmailMailboxConfig{Origin: a.account.PDSOrigin, SpaceURI: space, Epoch: officialspaces.AtmailMailboxPinnedEpoch, AllowHTTP: a.options.allowHTTP, RepoSigningKeys: a.options.repoKeys}, authority, reader)
			if err != nil {
				return officialspaces.AtmailRead{}, err
			}
			return mailbox.ReadDeliveries(ctx)
		},
		Retain: func(ctx context.Context, pair atmail.PreparedPair) error {
			c, err := client()
			if err != nil {
				return err
			}
			return c.CommitPair(ctx, storeSpace, pair)
		},
		ReadStore: func(ctx context.Context) (officialspaces.AtmailStoreRead, error) {
			base := spacecredential.Config{SpaceURI: storeSpace, SpaceHostOrigin: a.account.PDSOrigin, SigningKeys: a.options.signingKeys, Resolver: a.options.network, AllowHTTP: a.options.allowHTTP, AppAccess: spacecredential.AppAccessOpen}
			delegation := &calendarOwnerSource{acquire: func(ctx context.Context) (calendarOwnerSession, error) { return acquire(ctx) }}
			reader := atmailReader(func(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
				x, err := spacecredential.NewAtmailStore(spacecredential.AtmailConfig{Config: base, RepoDID: a.account.DID, RepoOrigin: a.account.PDSOrigin, RepoSigningKeys: a.options.repoKeys})
				if err != nil {
					return nil, err
				}
				return x.Acquire(ctx, delegation)
			})
			store, err := officialspaces.NewAtmailStore(officialspaces.AtmailMailboxConfig{Origin: a.account.PDSOrigin, SpaceURI: storeSpace, Epoch: officialspaces.AtmailStorePinnedEpoch, AllowHTTP: a.options.allowHTTP, RepoSigningKeys: a.options.repoKeys}, reader)
			if err != nil {
				return officialspaces.AtmailStoreRead{}, err
			}
			return store.ReadStore(ctx)
		},
	}
}

type atmailReader func(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error)

func (f atmailReader) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return f(ctx, target)
}
