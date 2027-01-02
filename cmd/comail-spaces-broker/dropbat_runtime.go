package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmospheremail"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/dropbat"
	"github.com/comail-atproto/space-host/internal/dropbatapi"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/settingsapi"
)

// withFilesNeighbors sends dropb.at, settings and Atmosphere Mail requests to
// their own runtimes. Inbox decides which members can reach them.
func withFilesNeighbors(files, dropbat, settings, atmosphereMail, atmailBridge http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, atmospheremail.Prefix) {
			atmosphereMail.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, atmospheremail.BridgePrefix) {
			atmailBridge.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, settingsapi.Prefix) {
			settings.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, dropbatapi.Prefix) || strings.HasPrefix(r.URL.Path, "/oauth/dropbat/") {
			dropbat.ServeHTTP(w, r)
			return
		}
		files.ServeHTTP(w, r)
	})
}

// dropbatVault opens the encrypted Files vault once for all accounts, and only
// when a member first uses dropb.at.
type dropbatVault struct {
	file, key string
	mu        sync.Mutex
	store     *authvault.Store
	closed    bool
}

func (v *dropbatVault) open() (*authvault.Store, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, dropbat.ErrUnavailable
	}
	if v.store == nil {
		store, err := openCalendarVault(v.file, v.key)
		if err != nil {
			return nil, err
		}
		v.store = store
	}
	return v.store, nil
}

func (v *dropbatVault) close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	if v.store != nil {
		_ = v.store.Close()
	}
}

func newDropbatAccountsRuntime(origin string, c filesConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) (*groupwareAccountsRuntime, func()) {
	vault := &dropbatVault{file: c.VaultFile, key: c.VaultKeyFile}
	runtime := &groupwareAccountsRuntime{origin: origin, kind: calendaroauth.KindDropbat, apiPrefix: dropbatapi.Prefix, vaultFile: c.VaultFile, vaultKey: c.VaultKeyFile, directory: directory,
		profile: func(account onboardingbroker.Account) string { return dropbatProfile(account.DID) },
		build: func(account onboardingbroker.Account) groupwareRuntime {
			return &dropbatRuntime{origin: origin, files: c, did: account.DID, pdsOrigin: account.PDSOrigin, options: options, vault: vault}
		}, handlers: map[string]groupwareRuntime{}}
	return runtime, func() { runtime.Close(); vault.close() }
}

func dropbatProfile(did string) string {
	return groupwareAccountProfile(calendaroauth.KindDropbat, dropbat.SpaceURI(did))
}

// dropbatRuntime serves one member. It holds a separate permission, read-only or
// with changes: the member's Comail sign-in is neither used nor changed.
type dropbatRuntime struct {
	origin, did, pdsOrigin string
	files                  filesConfig
	options                contactBuildOptions
	vault                  *dropbatVault

	mu       sync.Mutex
	services *dropbatServices
}

type dropbatServices struct {
	store   *authvault.Store
	manager *oauthclient.Manager
	browser *calendaroauth.Browser
	reader  dropbat.Reader
	profile string
}

func (d *dropbatRuntime) Close() {}

func (d *dropbatRuntime) load(ctx context.Context) (*dropbatServices, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.services != nil {
		return d.services, nil
	}
	store, err := d.vault.open()
	if err != nil {
		return nil, err
	}
	// One key identifies Comail to every PDS, so members stay connected.
	key, keyID, err := loadInboxClientKey(ctx, store, d.origin+"/oauth/dropbat")
	if err != nil {
		return nil, err
	}
	profile := dropbatProfile(d.did)
	config := oauthclient.Config{DID: d.did, Origin: d.pdsOrigin, ClientID: d.origin + "/oauth/dropbat/client/" + profile + "/metadata.json",
		CallbackURL: d.origin + "/oauth/dropbat/callback/" + profile, ClientAssertionKey: key, ClientAssertionKeyID: keyID,
		AllowHTTP: d.options.allowHTTP, Resolver: d.options.network}
	d.options.inbox.shareClient(&config)
	manager, err := oauthclient.NewDropbat(config, store)
	if err != nil {
		return nil, err
	}
	public, origin, err := oauthclient.NewPinnedHTTPClientWithResolver(d.pdsOrigin, d.options.allowHTTP, d.options.network)
	if err != nil {
		return nil, err
	}
	services := &dropbatServices{store: store, manager: manager, profile: profile, reader: dropbat.Reader{DID: d.did, Origin: origin, Public: public}}
	services.browser, err = calendaroauth.New(calendaroauth.Config{Kind: calendaroauth.KindDropbat, BrokerOrigin: d.origin, ReturnURL: d.files.ReturnURL,
		OwnerDID: d.did, Store: store, Secure: !d.options.allowHTTP, AllowHTTP: d.options.allowHTTP,
		OwnerData: calendaroauth.Profile{ID: profile, DID: d.did, Origin: d.pdsOrigin, Manager: manager},
		PrepareOwner: func(ctx context.Context, sessionID string) error {
			session, err := manager.AcquireDoer(ctx, sessionID)
			if err != nil {
				return err
			}
			defer session.Close()
			return services.reader.Check(ctx, session)
		}})
	if err != nil {
		return nil, err
	}
	d.services = services
	return services, nil
}

// session returns ErrNotConnected when the member has to connect again.
func (s *dropbatServices) session(ctx context.Context) (*oauthclient.SessionDoer, error) {
	id, err := calendarprofile.Resolve(ctx, s.store, s.profile, "")
	if err == nil {
		var session *oauthclient.SessionDoer
		if session, err = s.manager.AcquireDoer(ctx, id); err == nil {
			return session, nil
		}
	}
	return nil, dropbatConnection(err)
}

func dropbatConnection(err error) error {
	if errors.Is(err, authvault.ErrNotFound) || errors.Is(err, oauthclient.ErrReauthorizationRequired) ||
		errors.Is(err, repository.ErrUnauthorized) || errors.Is(err, repository.ErrTarget) {
		return dropbat.ErrNotConnected
	}
	return err
}

func (d *dropbatRuntime) List(ctx context.Context, changes bool) (dropbat.Inventory, error) {
	services, err := d.load(ctx)
	if err != nil {
		return dropbat.Inventory{}, err
	}
	session, err := services.session(ctx)
	if err == nil {
		inventory, listErr := services.reader.List(ctx, session, changes)
		session.Close()
		if err = dropbatConnection(listErr); err == nil {
			// A member has one permission at a time, so the one before it ends. The
			// list does not wait long for that. The next one tries again.
			cleanup, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			_ = calendarprofile.RetireReplaced(cleanup, services.store, services.profile, services.end)
			return inventory, nil
		}
	}
	if !errors.Is(err, dropbat.ErrNotConnected) {
		return dropbat.Inventory{}, err
	}
	return dropbat.Inventory{ActorDID: d.did, Entries: []dropbat.Entry{}}, nil
}

func (d *dropbatRuntime) Version(ctx context.Context, changes bool) (string, error) {
	services, err := d.load(ctx)
	if err != nil {
		return "", err
	}
	session, err := services.session(ctx)
	if err != nil {
		return "", err
	}
	defer session.Close()
	version, err := services.reader.Version(ctx, session, changes)
	return version, dropbatConnection(err)
}

func (d *dropbatRuntime) Download(ctx context.Context, id string) (dropbat.Entry, []byte, error) {
	services, err := d.load(ctx)
	if err != nil {
		return dropbat.Entry{}, nil, err
	}
	if dropbat.IsPublicID(id) {
		return services.reader.Download(ctx, nil, id)
	}
	session, err := services.session(ctx)
	if err != nil {
		return dropbat.Entry{}, nil, err
	}
	defer session.Close()
	entry, data, err := services.reader.Download(ctx, session, id)
	return entry, data, dropbatConnection(err)
}

func (d *dropbatRuntime) Authorize(ctx context.Context, changes bool) (string, error) {
	services, err := d.load(ctx)
	if err != nil {
		return "", err
	}
	session, err := services.session(ctx)
	if err == nil {
		// Only the member's server knows if it still accepts the permission.
		err = dropbatConnection(services.reader.Check(ctx, session))
		session.Close()
	}
	// Clean up what is left of an ended connection or an old attempt. A host
	// that does not confirm must not stop the member from connecting again.
	if errors.Is(err, dropbat.ErrNotConnected) {
		_ = services.disconnect(ctx)
	}
	_ = services.browser.RetireExpiredFlows(ctx)
	if changes {
		return issueOwnerConsentMode(ctx, services.browser, calendaroauth.ModeChanges)
	}
	return issueOwnerConsent(ctx, services.browser)
}

// Change makes one change in the member's files, if they allowed changes.
func (d *dropbatRuntime) Change(ctx context.Context, action string, input dropbatapi.Request) (dropbat.Entry, error) {
	services, err := d.load(ctx)
	if err != nil {
		return dropbat.Entry{}, err
	}
	session, err := services.session(ctx)
	if err != nil {
		return dropbat.Entry{}, err
	}
	defer session.Close()
	var entry dropbat.Entry
	switch reader := services.reader; action {
	case "upload":
		entry, err = reader.Upload(ctx, session, input.Key, *input.Name, input.MIMEType, text(input.ParentID), input.Bytes)
	case "folder":
		entry, err = reader.CreateFolder(ctx, session, input.Key, *input.Name, text(input.ParentID))
	case "update":
		err = reader.Update(ctx, session, input.ID, input.Revision, dropbat.Change{Name: input.Name, ParentID: input.ParentID})
	case "replace":
		err = reader.Replace(ctx, session, input.ID, input.Revision, input.MIMEType, input.Bytes)
	case "delete":
		err = reader.Delete(ctx, session, input.ID, input.Revision)
	default:
		err = dropbat.ErrInvalid
	}
	return entry, dropbatConnection(err)
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func (d *dropbatRuntime) Disconnect(ctx context.Context) error {
	services, err := d.load(ctx)
	if err != nil {
		return err
	}
	return services.disconnect(ctx)
}

func (s *dropbatServices) disconnect(ctx context.Context) error {
	ref, err := calendarprofile.Read(ctx, s.store, s.profile)
	if errors.Is(err, authvault.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := calendarprofile.Retire(ctx, s.store, s.profile, s.end); err != nil {
		return err
	}
	return calendarprofile.Forget(ctx, s.store, s.profile, ref)
}

func (s *dropbatServices) end(ctx context.Context, id string) error {
	err := s.manager.RevokeAndDelete(ctx, id)
	if errors.Is(dropbatConnection(err), dropbat.ErrNotConnected) || errors.Is(err, oauthclient.ErrNoRevocation) {
		// The host already ended this permission or cannot end it, or the
		// member moved. Without the session Comail can read nothing.
		return s.store.DeleteSession(ctx, syntax.DID(s.reader.DID), id)
	}
	return err
}

func (d *dropbatRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contactRuntimeHeaders(w)
	profile := dropbatProfile(d.did)
	if r.URL.Path == "/oauth/dropbat/client/"+profile+"/metadata.json" || isResourceOAuthPath(calendaroauth.KindDropbat, profile, r.URL.Path) {
		services, err := d.load(r.Context())
		if err != nil || r.Method != http.MethodGet {
			filesRuntimeProblem(w, http.StatusServiceUnavailable)
			return
		}
		if isResourceOAuthPath(calendaroauth.KindDropbat, profile, r.URL.Path) {
			services.browser.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(services.manager.ClientMetadata())
		return
	}
	key, err := readContactsAssertionKey(d.files.InboxAssertionKeyFile)
	if err != nil {
		filesRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	dropbatapi.Handler{Key: key, Drive: d, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: d.files.InboxIssuer, ActorDID: d.did,
		SpaceURI: dropbat.SpaceURI(d.did), ProfileID: profile, Epoch: dropbatapi.Epoch}}.ServeHTTP(w, r)
}
