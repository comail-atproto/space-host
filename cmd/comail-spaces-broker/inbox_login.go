package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/securefile"
)

type inboxLoginGrant struct {
	account  onboardingbroker.Account
	clientID string
	manager  *oauthclient.Manager
}

type inboxLoginRuntime struct {
	vault           *authvault.Store
	directory       *onboardingbroker.AccountDirectory
	driver          *onboardingbroker.ExactOAuthDriver
	mu              sync.Mutex
	grants          map[string]inboxLoginGrant
	bootstrapKeys   map[string][]byte
	sharedKey       atcrypto.PrivateKey
	sharedMetadata  oauth.ClientMetadata
	sharedProviders []string
	sharedForAll    bool
	// blobOrigins are the providers where Files may write blobs.
	blobOrigins []string
}

func newInboxLoginRuntime(c config, vault *authvault.Store, sharedForAll bool) (*inboxLoginRuntime, error) {
	if err := validateInboxLogin(c); err != nil {
		return nil, err
	}
	if sharedForAll && c.InboxSharedOAuthKeyFile == "" {
		return nil, errors.New("shared Inbox sign-in requires the application signing key")
	}
	if !c.InboxLoginEnabled {
		return nil, nil
	}
	if vault == nil {
		return nil, errors.New("Inbox login requires the encrypted mail vault")
	}
	runtime := &inboxLoginRuntime{vault: vault, grants: map[string]inboxLoginGrant{}, sharedForAll: sharedForAll, blobOrigins: fileBlobOrigins(c.Files)}
	if c.InboxSharedOAuthKeyFile != "" {
		data, err := securefile.Read(c.InboxSharedOAuthKeyFile, 4096)
		if err != nil {
			return nil, errors.New("Inbox application signing key is unavailable")
		}
		key, err := atcrypto.ParsePrivateMultibase(strings.TrimSpace(string(data)))
		clear(data)
		if err != nil {
			return nil, errors.New("Inbox application signing key is invalid")
		}
		if _, ok := key.(*atcrypto.PrivateKeyP256); !ok {
			return nil, errors.New("Inbox application signing key must use P-256")
		}
		metadata, err := oauthclient.SharedInboxMetadata(c.BrokerOrigin, key, len(runtime.blobOrigins) > 0)
		if err != nil {
			return nil, err
		}
		runtime.sharedKey, runtime.sharedMetadata, runtime.sharedProviders = key, metadata, c.InboxSharedOAuthProviders
	}
	return runtime, nil
}

func validateInboxLogin(c config) error {
	if len(c.InboxSharedOAuthProviders) > 0 && c.InboxSharedOAuthKeyFile == "" {
		return errors.New("shared Inbox sign-in requires the application signing key")
	}
	if c.InboxSharedOAuthKeyFile != "" && (!c.InboxLoginEnabled || !safeAbsolutePath(c.InboxSharedOAuthKeyFile)) {
		return errors.New("shared Inbox signing requires Inbox login and an absolute key path")
	}
	for _, origin := range c.InboxSharedOAuthProviders {
		if !cleanPublicHTTPSOrigin(origin) {
			return errors.New("shared Inbox sign-in requires exact HTTPS provider origins")
		}
	}
	if !c.InboxLoginEnabled {
		return nil
	}
	if !c.AuthorityEnabled || c.Calendar == nil || !c.Calendar.Enabled || !c.Calendar.PerAccount ||
		c.Contacts == nil || !c.Contacts.Enabled || !c.Contacts.PerAccount || c.Files == nil || !c.Files.Enabled || !c.Files.PerAccount {
		return errors.New("Inbox login requires account calendars, contacts and files")
	}
	return nil
}

func (i *inboxLoginRuntime) serveSharedOAuthMetadata(next http.Handler) http.Handler {
	if i == nil || i.sharedKey == nil {
		return next
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+oauthclient.SharedInboxMetadataPath, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(i.sharedMetadata)
	})
	mux.Handle("/", next)
	return mux
}

// shareClient starts the sign-in of an app with the client that Mail uses, so
// that the PDS shows one Comail address. The app's own client stays for older
// sessions, and for a PDS that refuses the shared one.
func (i *inboxLoginRuntime) shareClient(cfg *oauthclient.Config) {
	if i != nil && i.sharedKey != nil {
		cfg.SharedInboxKey, cfg.StartWithSharedInbox = i.sharedKey, true
	}
}

func (i *inboxLoginRuntime) prefetchClientKeys(ctx context.Context, names []string) error {
	records, err := i.vault.GetRecords(ctx, names)
	if err != nil {
		return err
	}
	i.mu.Lock()
	for _, value := range i.bootstrapKeys {
		clear(value)
	}
	i.bootstrapKeys = records
	i.mu.Unlock()
	return nil
}

func (i *inboxLoginRuntime) clearBootstrapClientKeys() {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, value := range i.bootstrapKeys {
		clear(value)
	}
	i.bootstrapKeys = nil
}

func (i *inboxLoginRuntime) manager(ctx context.Context, account onboardingbroker.Account, cfg oauthclient.Config) (*oauthclient.Manager, error) {
	if i == nil || cfg.DID != account.DID || cfg.Origin != account.PDSOrigin || cfg.SpaceKey != account.SpaceKey {
		return nil, repository.ErrTarget
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	// A move can stage a second manager for this DID. The OAuth driver owns
	// its lifetime and selects it by the exact move after confirmation.
	if grant, ok := i.grants[account.DID]; ok && !account.PersonalMove {
		if grant.account.PDSOrigin != account.PDSOrigin || grant.account.SpaceKey != account.SpaceKey || grant.clientID != cfg.ClientID {
			return nil, repository.ErrTarget
		}
		return grant.manager, nil
	}
	legacyID := cfg.ClientID
	clientID, err := inboxClientID(legacyID)
	if err != nil {
		return nil, err
	}
	var key atcrypto.PrivateKey
	var keyID string
	var keyErr error
	name := inboxClientKeyRecordName(clientID)
	if encoded, ok := i.bootstrapKeys[name]; ok {
		delete(i.bootstrapKeys, name)
		key, keyID, keyErr = parseInboxClientKey(encoded, clientID)
	} else {
		key, keyID, keyErr = loadInboxClientKey(ctx, i.vault, clientID)
	}
	if keyErr != nil {
		return nil, keyErr
	}
	cfg.ClientID, cfg.LegacyClientID = clientID, legacyID
	cfg.ClientAssertionKey, cfg.ClientAssertionKeyID = key, keyID
	if account.SpaceKey == "primary" {
		cfg.SharedInboxKey = i.sharedKey
		cfg.StartWithSharedInbox = i.sharedForAll || slices.Contains(i.sharedProviders, account.PDSOrigin)
		cfg.OptionalFileUploads = slices.Contains(i.blobOrigins, account.PDSOrigin)
	}
	manager, err := oauthclient.NewInboxLogin(cfg, i.vault)
	if err != nil {
		return nil, err
	}
	if !account.PersonalMove {
		i.grants[account.DID] = inboxLoginGrant{account: account, clientID: legacyID, manager: manager}
	}
	return manager, nil
}

// release forgets the grant and key made for a sign-in that never finished, so
// the same member can start again.
func (i *inboxLoginRuntime) release(account onboardingbroker.Account, legacyID string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if grant, ok := i.grants[account.DID]; !ok || grant.clientID != legacyID {
		return nil
	}
	delete(i.grants, account.DID)
	clientID, err := inboxClientID(legacyID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return i.vault.DeleteRecord(ctx, inboxClientKeyRecordName(clientID))
}

func (i *inboxLoginRuntime) acquire(ctx context.Context, actor, origin string, resource oauthclient.InboxResource) (*oauthclient.SessionDoer, error) {
	if i == nil || i.directory == nil || i.vault == nil {
		return nil, oauthclient.ErrReauthorizationRequired
	}
	account, ok := i.directory.Resolve(actor, "")
	account = account.GroupwareAccount()
	if !ok || account.PDSOrigin != origin {
		return nil, repository.ErrTarget
	}
	id, err := onboardingbroker.ReadySessionID(ctx, i.vault, account)
	if err != nil {
		return nil, err
	}
	if account.PersonalMove {
		return i.driver.AcquireInboxDoer(ctx, account, id, resource)
	}
	i.mu.Lock()
	grant, ok := i.grants[actor]
	i.mu.Unlock()
	if !ok || grant.account.PDSOrigin != account.PDSOrigin || grant.account.SpaceKey != account.SpaceKey {
		return nil, oauthclient.ErrReauthorizationRequired
	}
	return grant.manager.AcquireInboxDoer(ctx, id, resource)
}
