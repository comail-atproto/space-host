package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

// appConsent holds what one member allowed for the files of another app, such as
// dropb.at. It is separate from their Comail sign-in, which is neither used nor
// changed.
type appConsent struct {
	kind, did, profile string
	store              *authvault.Store
	manager            *oauthclient.Manager
	browser            *calendaroauth.Browser
}

type appConsentConfig struct {
	kind, profile, did, origin, pdsOrigin, returnURL string

	options contactBuildOptions
	vault   *dropbatVault
	manager func(oauthclient.Config, oauth.ClientAuthStore) (*oauthclient.Manager, error)
	// check proves that a new permission can read the files.
	check func(context.Context, *oauthclient.SessionDoer) error
}

func newAppConsent(ctx context.Context, c appConsentConfig) (*appConsent, error) {
	store, err := c.vault.open()
	if err != nil {
		return nil, err
	}
	// One key identifies Comail to every PDS, so members stay connected.
	base := c.origin + "/oauth/" + c.kind
	key, keyID, err := loadInboxClientKey(ctx, store, base)
	if err != nil {
		return nil, err
	}
	config := oauthclient.Config{DID: c.did, Origin: c.pdsOrigin, ClientID: base + "/client/" + c.profile + "/metadata.json",
		CallbackURL: base + "/callback/" + c.profile, ClientAssertionKey: key, ClientAssertionKeyID: keyID,
		AllowHTTP: c.options.allowHTTP, Resolver: c.options.network}
	c.options.inbox.shareClient(&config)
	manager, err := c.manager(config, store)
	if err != nil {
		return nil, err
	}
	browser, err := calendaroauth.New(calendaroauth.Config{Kind: c.kind, BrokerOrigin: c.origin, ReturnURL: c.returnURL,
		OwnerDID: c.did, Store: store, Secure: !c.options.allowHTTP, AllowHTTP: c.options.allowHTTP,
		OwnerData: calendaroauth.Profile{ID: c.profile, DID: c.did, Origin: c.pdsOrigin, Manager: manager},
		PrepareOwner: func(ctx context.Context, sessionID string) error {
			session, err := manager.AcquireDoer(ctx, sessionID)
			if err != nil {
				return err
			}
			defer session.Close()
			return c.check(ctx, session)
		}})
	if err != nil {
		return nil, err
	}
	return &appConsent{kind: c.kind, did: c.did, profile: c.profile, store: store, manager: manager, browser: browser}, nil
}

// session fails with an error that consentEnded knows when the member has to
// connect again.
func (s *appConsent) session(ctx context.Context) (*oauthclient.SessionDoer, error) {
	id, err := calendarprofile.Resolve(ctx, s.store, s.profile, "")
	if err != nil {
		return nil, err
	}
	return s.manager.AcquireDoer(ctx, id)
}

func consentEnded(err error) bool {
	return errors.Is(err, authvault.ErrNotFound) || errors.Is(err, oauthclient.ErrReauthorizationRequired) ||
		errors.Is(err, repository.ErrUnauthorized) || errors.Is(err, repository.ErrTarget)
}

func (s *appConsent) disconnect(ctx context.Context) error {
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

func (s *appConsent) end(ctx context.Context, id string) error {
	err := s.manager.RevokeAndDelete(ctx, id)
	if consentEnded(err) || errors.Is(err, oauthclient.ErrNoRevocation) {
		// The host already ended this permission or cannot end it, or the
		// member moved. Without the session Comail can read nothing.
		return s.store.DeleteSession(ctx, syntax.DID(s.did), id)
	}
	return err
}

// isConsentPath is true for the sign-in pages of one member.
func isConsentPath(kind, profile, path string) bool {
	return path == "/oauth/"+kind+"/client/"+profile+"/metadata.json" || isResourceOAuthPath(kind, profile, path)
}

func (s *appConsent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isResourceOAuthPath(s.kind, s.profile, r.URL.Path) {
		s.browser.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.manager.ClientMetadata())
}
