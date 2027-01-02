package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/settings"
	"github.com/comail-atproto/space-host/internal/settingsapi"
)

func newSettingsAccountsRuntime(origin string, c filesConfig, directory *onboardingbroker.AccountDirectory, options contactBuildOptions) *groupwareAccountsRuntime {
	return &groupwareAccountsRuntime{origin: origin, kind: "settings", apiPrefix: settingsapi.Prefix, inboxLogin: true, directory: directory,
		profile: func(account onboardingbroker.Account) string { return settingsProfile(account.DID) },
		build: func(account onboardingbroker.Account) groupwareRuntime {
			return &settingsRuntime{store: settings.Store{DID: account.DID, Origin: account.PDSOrigin}, files: c,
				acquire: func(ctx context.Context) (settingsSession, error) {
					if options.inbox == nil {
						return nil, oauthclient.ErrReauthorizationRequired
					}
					return options.inbox.acquire(ctx, account.DID, account.PDSOrigin, oauthclient.InboxSettings)
				}}
		}, handlers: map[string]groupwareRuntime{}}
}

func settingsProfile(did string) string {
	return groupwareAccountProfile("settings", settings.SpaceURI(did))
}

type settingsSession interface {
	settings.Doer
	Close()
}

// settingsRuntime serves the documents of one member with the optional settings
// permission of their Inbox sign-in.
type settingsRuntime struct {
	store   settings.Store
	files   filesConfig
	acquire func(context.Context) (settingsSession, error)
	// Only one save compares and writes at a time. Spaces cannot do that check.
	saving sync.Mutex
}

func (s *settingsRuntime) Close() {}

func (s *settingsRuntime) with(ctx context.Context, run func(settings.Doer) error) error {
	session, err := s.acquire(ctx)
	if err == nil {
		defer session.Close()
		err = run(session)
	}
	if errors.Is(err, authvault.ErrNotFound) || errors.Is(err, oauthclient.ErrReauthorizationRequired) || errors.Is(err, repository.ErrUnauthorized) || errors.Is(err, repository.ErrTarget) {
		return settings.ErrNotConnected
	}
	return err
}

func (s *settingsRuntime) document(key string) settings.Store {
	store := s.store
	store.Key = key
	return store
}

func (s *settingsRuntime) Read(ctx context.Context, key string) (document settings.Document, err error) {
	err = s.with(ctx, func(doer settings.Doer) error {
		document, err = s.document(key).Read(ctx, doer)
		return err
	})
	return document, err
}

func (s *settingsRuntime) Save(ctx context.Context, key, value, revision string) (saved string, err error) {
	s.saving.Lock()
	defer s.saving.Unlock()
	err = s.with(ctx, func(doer settings.Doer) error {
		saved, err = s.document(key).Save(ctx, doer, value, revision)
		return err
	})
	return saved, err
}

func (s *settingsRuntime) Delete(ctx context.Context, key string) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	return s.with(ctx, func(doer settings.Doer) error { return s.document(key).Delete(ctx, doer) })
}

func (s *settingsRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, err := readContactsAssertionKey(s.files.InboxAssertionKeyFile)
	if err != nil {
		filesRuntimeProblem(w, http.StatusServiceUnavailable)
		return
	}
	settingsapi.Handler{Key: key, Settings: s, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: s.files.InboxIssuer, ActorDID: s.store.DID,
		SpaceURI: settings.SpaceURI(s.store.DID), ProfileID: settingsProfile(s.store.DID), Epoch: settingsapi.Epoch}}.ServeHTTP(w, r)
}
