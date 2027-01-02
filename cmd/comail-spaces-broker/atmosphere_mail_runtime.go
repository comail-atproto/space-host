package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmospheremail"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

const atmosphereMailKind = "atmosphere-mail"

func newAtmosphereMailAccountsRuntime(origin string, c filesConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) (*groupwareAccountsRuntime, func()) {
	vault := &dropbatVault{file: c.VaultFile, key: c.VaultKeyFile}
	runtime := &groupwareAccountsRuntime{origin: origin, kind: atmosphereMailKind, apiPrefix: atmospheremail.Prefix, directory: directory,
		profile: func(account onboardingbroker.Account) string { return atmosphereMailProfile(account.DID) },
		build: func(account onboardingbroker.Account) groupwareRuntime {
			// The member's normal sign-in may upload emails.
			upload := func(ctx context.Context) (officialspaces.ScopedDoer, error) {
				if options.inbox == nil {
					return nil, oauthclient.ErrReauthorizationRequired
				}
				session, err := options.inbox.acquire(ctx, account.DID, account.PDSOrigin, oauthclient.InboxMail)
				if errors.Is(notJoined(err), atmospheremail.ErrNotJoined) {
					err = oauthclient.ErrReauthorizationRequired
				}
				return session, err
			}
			member := &atmosphereMailRuntime{upload: upload, did: account.DID, pdsOrigin: account.PDSOrigin, files: c, options: options, vault: vault,
				config: oauthclient.Config{ClientID: origin + oauthclient.SharedInboxMetadataPath, CallbackURL: origin + oauthclient.AtmosphereMailCallbackPath}}
			member.format = member.ownFormat()
			return member
		}, handlers: map[string]groupwareRuntime{}}
	return runtime, func() { runtime.Close(); vault.close() }
}

func atmosphereMailProfile(did string) string {
	return groupwareAccountProfile(atmosphereMailKind, incoming.SpaceURI(did))
}

// atmosphereMailRuntime serves one member. What they allow when they join has
// its own session here until they leave. Their Comail sign-in only uploads the
// emails that they send, so that joining asks for nothing more.
type atmosphereMailRuntime struct {
	format         openMailFormat
	did, pdsOrigin string
	files          filesConfig
	options        contactBuildOptions
	vault          *dropbatVault
	config         oauthclient.Config
	upload         spaceWriter

	mu       sync.Mutex
	services *atmosphereMailServices
	// One join or leave at a time, so that neither undoes half of the other.
	changing sync.Mutex
}

// openMailFormat is what differs between our own names and the bridge to Paul
// Frazee's format. Joining, leaving and listing are the same for both.
type openMailFormat struct {
	manager func(oauthclient.Config, *authvault.Store) (atmosphereMailManager, error)
	// profile names the saved permission of this member.
	profile string
	// open makes the Space ready and writes the public record. close stops new mail
	// and removes the record.
	open, close func(context.Context, *oauthclient.SessionDoer) error
	mailbox     func(context.Context) (*officialspaces.IncomingMailbox, error)
}

// ownFormat has the names under email.atmos.
func (a *atmosphereMailRuntime) ownFormat() openMailFormat {
	return openMailFormat{
		manager: func(config oauthclient.Config, store *authvault.Store) (atmosphereMailManager, error) {
			return oauthclient.NewAtmosphereMail(config, store)
		},
		profile: atmosphereMailProfile(a.did),
		open: func(ctx context.Context, doer *oauthclient.SessionDoer) error {
			space, err := a.space(doer, incoming.SpaceType, incoming.SpaceKey)
			if err != nil {
				return err
			}
			if _, err := space.Ensure(ctx); err != nil {
				return err
			}
			return space.DeclareIncoming(ctx, time.Now())
		},
		close: func(ctx context.Context, doer *oauthclient.SessionDoer) error {
			space, err := a.space(doer, incoming.SpaceType, incoming.SpaceKey)
			if err != nil {
				return err
			}
			return space.CloseIncoming(ctx)
		},
		mailbox: func(context.Context) (*officialspaces.IncomingMailbox, error) { return a.mailbox() },
	}
}

type atmosphereMailServices struct {
	store   *authvault.Store
	manager atmosphereMailManager
}

type atmosphereMailManager interface {
	Start(context.Context) (string, error)
	Finish(context.Context, url.Values) (*oauth.ClientSession, error)
	AcquireDoer(ctx context.Context, sessionID string) (*oauthclient.SessionDoer, error)
	RevokeAndDelete(ctx context.Context, sessionID string) error
}

func (a *atmosphereMailRuntime) Close() {}

func (a *atmosphereMailRuntime) load() (*atmosphereMailServices, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.services != nil {
		return a.services, nil
	}
	config := a.config
	config.DID, config.Origin, config.AllowHTTP, config.Resolver = a.did, a.pdsOrigin, a.options.allowHTTP, a.options.network
	if !config.AllowHTTP {
		// The consent page then names the same app as the member's sign-in.
		if a.options.inbox == nil || a.options.inbox.sharedKey == nil {
			return nil, errors.New("Atmosphere Mail requires the Inbox application key")
		}
		config.ClientAssertionKey, config.ClientAssertionKeyID = a.options.inbox.sharedKey, oauthclient.SharedInboxKeyID
	}
	store, err := a.vault.open()
	if err != nil {
		return nil, err
	}
	manager, err := a.format.manager(config, store)
	if err != nil {
		return nil, err
	}
	a.services = &atmosphereMailServices{store: store, manager: manager}
	return a.services, nil
}

// session returns ErrNotJoined when the member has to join, or join again.
func (a *atmosphereMailRuntime) session(ctx context.Context) (*oauthclient.SessionDoer, error) {
	services, err := a.load()
	if err != nil {
		return nil, err
	}
	id, err := calendarprofile.Resolve(ctx, services.store, a.format.profile, "")
	if err != nil {
		return nil, notJoined(err)
	}
	session, err := services.manager.AcquireDoer(ctx, id)
	return session, notJoined(err)
}

func notJoined(err error) error {
	if errors.Is(err, authvault.ErrNotFound) || errors.Is(err, oauthclient.ErrReauthorizationRequired) ||
		errors.Is(err, repository.ErrUnauthorized) || errors.Is(err, repository.ErrTarget) {
		return atmospheremail.ErrNotJoined
	}
	return err
}

func (a *atmosphereMailRuntime) space(doer spaceprovision.Doer, spaceType, key string) (*spaceprovision.Client, error) {
	return spaceprovision.New(spaceprovision.Config{Origin: a.pdsOrigin, DID: a.did, SpaceKey: key, SpaceType: spaceType, AllowHTTP: a.options.allowHTTP}, doer)
}

func (a *atmosphereMailRuntime) Joined(ctx context.Context) (bool, error) {
	session, err := a.session(ctx)
	if errors.Is(err, atmospheremail.ErrNotJoined) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	session.Close()
	return true, nil
}

func (a *atmosphereMailRuntime) mustHaveJoined(ctx context.Context) error {
	joined, err := a.Joined(ctx)
	if err == nil && !joined {
		err = atmospheremail.ErrNotJoined
	}
	return err
}

func (a *atmosphereMailRuntime) Start(ctx context.Context) (string, error) {
	services, err := a.load()
	if err != nil {
		return "", err
	}
	return services.manager.Start(ctx)
}

func (a *atmosphereMailRuntime) Finish(ctx context.Context, values url.Values) error {
	services, err := a.load()
	if err != nil {
		return err
	}
	a.changing.Lock()
	defer a.changing.Unlock()
	session, err := services.manager.Finish(ctx, values)
	if errors.Is(err, oauthclient.ErrOtherFlow) {
		return err
	}
	if err != nil {
		if values.Get("error") == "access_denied" {
			return atmospheremail.ErrDeclined
		}
		return err
	}
	id := session.Data.SessionID
	oauthclient.ClearSessionSecrets(session)
	before := a.mustHaveJoined(ctx) == nil
	if err := a.open(ctx, services, id); err != nil {
		undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return errors.Join(err, a.undo(undo, services, id, before))
	}
	_ = calendarprofile.RetireReplaced(ctx, services.store, a.format.profile, func(ctx context.Context, id string) error { return a.end(ctx, services, id) })
	return nil
}

func (a *atmosphereMailRuntime) open(ctx context.Context, services *atmosphereMailServices, id string) error {
	doer, err := services.manager.AcquireDoer(ctx, id)
	if err != nil {
		return err
	}
	defer doer.Close()
	if err := a.format.open(ctx, doer); err != nil {
		return err
	}
	return calendarprofile.Promote(ctx, services.store, a.format.profile, id)
}

// undo ends a join that did not finish. A member who had joined before stays
// joined with the permission from then. Otherwise nothing public may be left, and
// while it could be, Comail keeps the permission that can remove it.
func (a *atmosphereMailRuntime) undo(ctx context.Context, services *atmosphereMailServices, id string, before bool) error {
	if !before {
		if err := a.close(ctx, services, id); err != nil {
			return errors.Join(err, calendarprofile.Promote(ctx, services.store, a.format.profile, id))
		}
	}
	return a.end(ctx, services, id)
}

// close stops new mail and removes the public record.
func (a *atmosphereMailRuntime) close(ctx context.Context, services *atmosphereMailServices, id string) error {
	doer, err := services.manager.AcquireDoer(ctx, id)
	if err != nil {
		return err
	}
	defer doer.Close()
	return a.format.close(ctx, doer)
}

// Leave closes the member's incoming Space, removes their public record, and
// then gives the permission back. If the record cannot be removed, the
// permission stays, so that a retry can still do it.
func (a *atmosphereMailRuntime) Leave(ctx context.Context) error {
	services, err := a.load()
	if err != nil {
		return err
	}
	a.changing.Lock()
	defer a.changing.Unlock()
	profile := a.format.profile
	end := func(ctx context.Context, id string) error { return a.end(ctx, services, id) }
	// The permission in use goes last, so that a retry can start again from here.
	if err := calendarprofile.RetireReplaced(ctx, services.store, profile, end); err != nil {
		return err
	}
	ref, err := calendarprofile.Read(ctx, services.store, profile)
	if err != nil {
		return notJoined(err)
	}
	if err := a.close(ctx, services, ref.Current); err != nil {
		return notJoined(err)
	}
	if err := calendarprofile.Retire(ctx, services.store, profile, end); err != nil {
		return err
	}
	return calendarprofile.Forget(ctx, services.store, profile, ref)
}

func (a *atmosphereMailRuntime) end(ctx context.Context, services *atmosphereMailServices, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := services.manager.RevokeAndDelete(ctx, id)
	if errors.Is(notJoined(err), atmospheremail.ErrNotJoined) || errors.Is(err, oauthclient.ErrNoRevocation) {
		// The host already ended this permission or cannot end it, or the
		// member moved. Without the session Comail can do nothing with it.
		return services.store.DeleteSession(ctx, syntax.DID(a.did), id)
	}
	return err
}

func (a *atmosphereMailRuntime) mailbox() (*officialspaces.IncomingMailbox, error) {
	lanes := a.lanes(incoming.SpaceURI(a.did), a.session, spacecredential.NewIncomingAuthority, spacecredential.NewIncoming)
	return officialspaces.NewIncomingMailbox(lanes.config, lanes.senders, lanes.deliveries)
}

type openMailLanes struct {
	config              officialspaces.IncomingConfig
	senders, deliveries officialspaces.CredentialSource
}

// lanes reads the list of senders at the member's host, and what each of them left
// at their own.
func (a *atmosphereMailRuntime) lanes(space string, session func(context.Context) (*oauthclient.SessionDoer, error), authority func(spacecredential.Config) (*spacecredential.Exchanger, error), sender func(spacecredential.CalendarConfig) (*spacecredential.Exchanger, error)) openMailLanes {
	base := spacecredential.Config{SpaceURI: space, SpaceHostOrigin: a.pdsOrigin, SigningKeys: a.options.signingKeys, Resolver: a.options.network, AllowHTTP: a.options.allowHTTP, AppAccess: spacecredential.AppAccessOpen}
	delegation := &calendarOwnerSource{acquire: func(ctx context.Context) (calendarOwnerSession, error) { return session(ctx) }}
	return openMailLanes{
		config: officialspaces.IncomingConfig{Origin: a.pdsOrigin, SpaceURI: space, AllowHTTP: a.options.allowHTTP, RepoSigningKeys: a.options.repoKeys},
		senders: spaceReader(func(ctx context.Context, _ officialspaces.Target) (officialspaces.ScopedDoer, error) {
			exchanger, err := authority(base)
			if err != nil {
				return nil, err
			}
			return exchanger.Acquire(ctx, delegation)
		}),
		deliveries: spaceReader(func(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
			exchanger, err := sender(spacecredential.CalendarConfig{Config: base, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: a.options.repoKeys})
			if err != nil {
				return nil, err
			}
			return exchanger.Acquire(ctx, delegation)
		}),
	}
}

func (a *atmosphereMailRuntime) Senders(ctx context.Context, after string) (changes []officialspaces.IncomingSender, next string, err error) {
	err = a.read(ctx, func(mailbox *officialspaces.IncomingMailbox) error {
		changes, next, err = mailbox.Senders(ctx, after)
		return err
	})
	// This asks only the member's own host. A sender's host can refuse the calls
	// below, and that says nothing about what the member allowed.
	if errors.Is(err, oauthclient.ErrReauthorizationRequired) {
		err = atmospheremail.ErrNotJoined
	}
	return changes, next, err
}

func (a *atmosphereMailRuntime) Deliveries(ctx context.Context, sender, after string) (keys []officialspaces.IncomingKey, more bool, err error) {
	err = a.read(ctx, func(mailbox *officialspaces.IncomingMailbox) error {
		keys, more, err = mailbox.Keys(ctx, sender, after)
		return err
	})
	return keys, more, err
}

func (a *atmosphereMailRuntime) Message(ctx context.Context, sender string, key officialspaces.IncomingKey) (message []byte, err error) {
	err = a.read(ctx, func(mailbox *officialspaces.IncomingMailbox) error {
		message, err = mailbox.Message(ctx, sender, key)
		return err
	})
	return message, err
}

func (a *atmosphereMailRuntime) read(ctx context.Context, run func(*officialspaces.IncomingMailbox) error) error {
	if err := a.mustHaveJoined(ctx); err != nil {
		return err
	}
	mailbox, err := a.format.mailbox(ctx)
	if err != nil {
		return err
	}
	return run(mailbox)
}

func (a *atmosphereMailRuntime) Send(ctx context.Context, delivery atmospheremail.Delivery) error {
	finder := atmospheremail.Finder{Hosts: a.options.repoKeys, Client: func(origin string) (*http.Client, string, error) {
		return oauthclient.NewPinnedHTTPClientWithResolver(origin, a.options.allowHTTP, a.options.network)
	}}
	if err := a.mustHaveJoined(ctx); err != nil {
		return err
	}
	space, err := finder.Find(ctx, delivery.Recipient)
	if err != nil {
		return err
	}
	outgoing, err := officialspaces.NewOutgoing(officialspaces.OutgoingConfig{Origin: a.pdsOrigin, SenderDID: a.did, SpaceURI: space, AllowHTTP: a.options.allowHTTP},
		a.upload, spaceWriter(func(ctx context.Context) (officialspaces.ScopedDoer, error) { return a.session(ctx) }))
	if err != nil {
		return err
	}
	err = outgoing.Leave(ctx, delivery.Key, delivery.CreatedAt, delivery.Message)
	// Only the member's own host answers here, so a refusal is about what they allowed.
	if errors.Is(notJoined(err), atmospheremail.ErrNotJoined) {
		if errors.Is(err, officialspaces.ErrDeliveryUpload) {
			return atmospheremail.ErrSignIn
		}
		return atmospheremail.ErrNotJoined
	}
	return err
}

func (a *atmosphereMailRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contactRuntimeHeaders(w)
	key, err := readContactsAssertionKey(a.files.InboxAssertionKeyFile)
	if err != nil {
		filesRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	atmospheremail.Handler{Key: key, Mail: a, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: a.files.InboxIssuer, ActorDID: a.did,
		SpaceURI: incoming.SpaceURI(a.did), ProfileID: a.format.profile, Epoch: atmospheremail.Epoch}}.ServeHTTP(w, r)
}

type spaceReader func(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error)

func (f spaceReader) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return f(ctx, target)
}

type spaceWriter func(context.Context) (officialspaces.ScopedDoer, error)

func (f spaceWriter) AcquireWriter(ctx context.Context, _ officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return f(ctx)
}
