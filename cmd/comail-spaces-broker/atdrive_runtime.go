package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/atdrive"
	"github.com/comail-atproto/space-host/internal/atdriveapi"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
)

func newAtdriveAccountsRuntime(origin string, c filesConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) (*groupwareAccountsRuntime, func()) {
	vault := &dropbatVault{file: c.VaultFile, key: c.VaultKeyFile}
	runtime := &groupwareAccountsRuntime{origin: origin, kind: calendaroauth.KindAtdrive, apiPrefix: atdriveapi.Prefix, vaultFile: c.VaultFile, vaultKey: c.VaultKeyFile, directory: directory,
		profile: func(account onboardingbroker.Account) string { return atdriveProfile(account.DID) },
		build: func(account onboardingbroker.Account) groupwareRuntime {
			return &atdriveRuntime{origin: origin, files: c, did: account.DID, pdsOrigin: account.PDSOrigin, options: options, vault: vault}
		}, handlers: map[string]groupwareRuntime{}}
	return runtime, func() { runtime.Close(); vault.close() }
}

func atdriveProfile(did string) string {
	return groupwareAccountProfile(calendaroauth.KindAtdrive, atdrive.SpaceURI(did))
}

// atdriveRuntime serves one member, with a separate read-only permission.
type atdriveRuntime struct {
	origin, did, pdsOrigin string
	files                  filesConfig
	options                contactBuildOptions
	vault                  *dropbatVault

	mu       sync.Mutex
	services *atdriveServices
}

type atdriveServices struct {
	*appConsent
	reader atdrive.Reader
}

func (d *atdriveRuntime) Close() {}

func (d *atdriveRuntime) load(ctx context.Context) (*atdriveServices, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.services != nil {
		return d.services, nil
	}
	public, origin, err := oauthclient.NewPinnedHTTPClientWithResolver(d.pdsOrigin, d.options.allowHTTP, d.options.network)
	if err != nil {
		return nil, err
	}
	reader := atdrive.Reader{DID: d.did, Origin: origin, Public: public}
	consent, err := newAppConsent(ctx, appConsentConfig{kind: calendaroauth.KindAtdrive, profile: atdriveProfile(d.did), did: d.did, origin: d.origin, pdsOrigin: d.pdsOrigin,
		returnURL: d.files.ReturnURL, options: d.options, vault: d.vault, manager: oauthclient.NewAtdrive,
		check: func(ctx context.Context, session *oauthclient.SessionDoer) error { return reader.Check(ctx, session) }})
	if err != nil {
		return nil, err
	}
	d.services = &atdriveServices{appConsent: consent, reader: reader}
	return d.services, nil
}

// use runs one read with the member's permission. It returns ErrNotConnected when
// the member has to connect, or connect again.
func (d *atdriveRuntime) use(ctx context.Context, run func(*atdriveServices, atdrive.Doer) error) error {
	services, err := d.load(ctx)
	if err != nil {
		return err
	}
	session, err := services.session(ctx)
	if err == nil {
		defer session.Close()
		err = run(services, session)
	}
	if consentEnded(err) {
		return atdrive.ErrNotConnected
	}
	return err
}

func (d *atdriveRuntime) List(ctx context.Context) (inventory atdrive.Inventory, err error) {
	err = d.use(ctx, func(services *atdriveServices, session atdrive.Doer) error {
		inventory, err = services.reader.List(ctx, session)
		return err
	})
	if errors.Is(err, atdrive.ErrNotConnected) {
		return atdrive.Inventory{ActorDID: d.did, Entries: []atdrive.Entry{}}, nil
	}
	return inventory, err
}

func (d *atdriveRuntime) Access(ctx context.Context, kind, key string) (access string, err error) {
	err = d.use(ctx, func(services *atdriveServices, session atdrive.Doer) error {
		access, err = services.reader.Access(ctx, session, kind, key)
		return err
	})
	return access, err
}

func (d *atdriveRuntime) Authorize(ctx context.Context) (string, error) {
	services, err := d.load(ctx)
	if err != nil {
		return "", err
	}
	// Only the member's server knows if it still accepts the permission. Clean up
	// what is left of one that ended. A host that does not confirm must not stop
	// the member from connecting again.
	if err := d.use(ctx, func(services *atdriveServices, session atdrive.Doer) error {
		return services.reader.Check(ctx, session)
	}); errors.Is(err, atdrive.ErrNotConnected) {
		_ = services.disconnect(ctx)
	} else if err == nil {
		_ = calendarprofile.RetireReplaced(ctx, services.store, services.profile, services.end)
	}
	_ = services.browser.RetireExpiredFlows(ctx)
	return issueOwnerConsent(ctx, services.browser)
}

func (d *atdriveRuntime) Disconnect(ctx context.Context) error {
	services, err := d.load(ctx)
	if err != nil {
		return err
	}
	return services.disconnect(ctx)
}

func (d *atdriveRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contactRuntimeHeaders(w)
	profile := atdriveProfile(d.did)
	if isConsentPath(calendaroauth.KindAtdrive, profile, r.URL.Path) {
		services, err := d.load(r.Context())
		if err != nil || r.Method != http.MethodGet {
			filesRuntimeProblem(w, http.StatusServiceUnavailable)
			return
		}
		services.ServeHTTP(w, r)
		return
	}
	key, err := readContactsAssertionKey(d.files.InboxAssertionKeyFile)
	if err != nil {
		filesRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	atdriveapi.Handler{Key: key, Drive: d, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: d.files.InboxIssuer, ActorDID: d.did,
		SpaceURI: atdrive.SpaceURI(d.did), ProfileID: profile, Epoch: atdriveapi.Epoch}}.ServeHTTP(w, r)
}
