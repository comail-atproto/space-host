package oauthclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
)

const SharedInboxMetadataPath = "/oauth-client-metadata.json"
const sharedInboxCallbackPath = "/oauth/steady/callback"
const sharedInboxSessionPrefix = "shared-inbox:"

// SharedInboxKeyID names the application key in the shared Inbox metadata.
const SharedInboxKeyID = "comail-1"

// optionalScopeWait leaves enough of the 15 seconds that Inbox waits for a
// second request.
const optionalScopeWait = 6 * time.Second

// optionalScopesWait is the same limit for all requests with optional
// permissions together.
const optionalScopesWait = 9 * time.Second

var errSharedInboxRejected = errors.New("oauthclient: provider rejected the shared Inbox client")

func (m *Manager) sendAuthRequest(ctx context.Context, client *http.Client, metadata *oauth.AuthServerMetadata, options LoginOptions, dropbatChanges bool) (*oauth.ClientApp, *oauth.AuthRequestData, error) {
	if m.startWithShared {
		shared := *m.sharedApp
		sharedClient := *client
		sharedClient.Transport = sharedInboxAuthorizationTransport{client.Transport}
		shared.Client = &sharedClient
		options.FileUploads = options.FileUploads && m.fileUploads
		// A provider can refuse permission sets as a whole, so the exact mail
		// permission comes last.
		sets := append(options.scopeSets(SharedInboxPreferredLoginScopes()), shared.Config.Scopes)
		optional, stop := context.WithTimeout(ctx, optionalScopesWait)
		defer stop()
		for last, index := len(sets)-1, 0; index <= last; index++ {
			attempt, cancel := ctx, context.CancelFunc(func() {})
			if index < last {
				attempt, cancel = context.WithTimeout(optional, optionalScopeWait)
			}
			info, err := shared.SendAuthRequest(attempt, metadata, sets[index], m.loginIdentifier)
			cancel()
			if errors.Is(err, errSharedInboxRejected) {
				continue
			}
			if err == nil || index == last || ctx.Err() != nil {
				return &shared, info, err
			}
			// The provider looks up a permission set before it answers. When that
			// breaks or takes long, sign in without the optional permissions.
			index = last - 1
		}
	}
	account := *m.app
	account.Client = client
	scopes := account.Config.Scopes
	if m.profile == grantDropbat {
		var err error
		if scopes, err = dropbatStartScopes(m.did.String(), dropbatChanges); err != nil {
			return nil, nil, err
		}
	} else if preferred := preferredIncludeScopes(m.profile, m.did.String(), m.spaceKey, m.calendarNamespace); len(preferred) > 0 {
		checkedClient := *client
		checkedClient.Transport = sharedInboxAuthorizationTransport{client.Transport}
		account.Client = &checkedClient
		info, err := account.SendAuthRequest(ctx, metadata, preferred, m.loginIdentifier)
		if !errors.Is(err, errSharedInboxRejected) {
			return &account, info, err
		}
		account.Client = client
	}
	info, err := account.SendAuthRequest(ctx, metadata, scopes, m.loginIdentifier)
	return &account, info, err
}

// Detect explicit client or scope rejections before Indigo flattens the OAuth
// error into text. Retry only the original account client on the pinned issuer.
type sharedInboxAuthorizationTransport struct{ http.RoundTripper }

func (t sharedInboxAuthorizationTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.RoundTripper.RoundTrip(request)
	if err != nil || response == nil || response.Body == nil ||
		(response.StatusCode != http.StatusBadRequest && response.StatusCode != http.StatusUnauthorized) {
		return response, err
	}
	const limit = 16384
	original := response.Body
	body, err := io.ReadAll(io.LimitReader(original, limit+1))
	if err != nil {
		_ = original.Close()
		return nil, err
	}
	var failure struct {
		Error string `json:"error"`
	}
	if len(body) <= limit && json.Unmarshal(body, &failure) == nil {
		switch failure.Error {
		case "invalid_client", "invalid_client_metadata", "unauthorized_client", "invalid_scope", "invalid_request":
			_ = original.Close()
			return nil, errSharedInboxRejected
		}
	}
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), original), original}
	return response, nil
}

// SharedInboxPreferredLoginScopes uses the permission-set include scope for
// clean PDS consent without broad Spaces warnings.
func SharedInboxPreferredLoginScopes() []string {
	const templateDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	scopes, err := InboxLoginScopes(templateDID, "primary")
	if err != nil || len(scopes) != 3 {
		return nil
	}
	return []string{scopes[0], scopes[1], PermissionMailboxScope}
}

// SharedInboxLoginScopes declares the fallback explicit mailbox profile using
// the granting account as authority.
func SharedInboxLoginScopes() []string {
	const templateDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	scopes, err := InboxLoginScopes(templateDID, "primary")
	if err != nil {
		return nil
	}
	return selfAuthority(scopes, templateDID)
}

func sharedInboxConfig(origin string, key atcrypto.PrivateKey) (*oauth.ClientConfig, error) {
	callback, id := origin+sharedInboxCallbackPath, origin+SharedInboxMetadataPath
	if valid, err := validateClientLocation(callback, id); !valid || err != nil || key == nil {
		return nil, errors.New("oauthclient: shared Inbox client requires an HTTPS origin and application key")
	}
	scopes := SharedInboxLoginScopes()
	if len(scopes) != 3 {
		return nil, errors.New("oauthclient: invalid shared Inbox permissions")
	}
	cfg := oauth.NewPublicConfig(id, callback, scopes)
	// This ID also serves the existing Inbox identity client.
	if err := cfg.SetClientSecret(key, SharedInboxKeyID); err != nil {
		return nil, errors.New("oauthclient: invalid Inbox application key")
	}
	return &cfg, nil
}

// SharedInboxMetadata publishes the union of the permissions and redirects
// used by Inbox. Each flow requests only the permissions it needs.
// fileUploads adds the optional file permission that a sign-in may request.
func SharedInboxMetadata(origin string, key atcrypto.PrivateKey, fileUploads bool) (oauth.ClientMetadata, error) {
	cfg, err := sharedInboxConfig(origin, key)
	if err != nil {
		return oauth.ClientMetadata{}, err
	}
	metadata := cfg.ClientMetadata()
	preferred := append(SharedInboxPreferredLoginScopes(), appPermissionSets...)
	metadata.Scope = strings.Join(metadataScopesWithFallback(preferred, SharedInboxAllAppsScopes()), " ") + " " + SettingsScope + " " + AtmosphereMailScope
	if fileUploads {
		metadata.Scope += " " + FileUploadScope
	}
	metadata.RedirectURIs = append(metadata.RedirectURIs,
		origin+"/webmail/oauth/callback", origin+"/inbox/signup/oauth/callback", origin+"/inbox/waitlist/oauth/callback", origin+AtmosphereMailCallbackPath)
	keys := cfg.PublicJWKS()
	for index := range keys.Keys {
		keys.Keys[index].Use = "sig"
	}
	metadata.JWKS = &keys
	return WithInboxBranding(metadata), nil
}

// Keep the client choice in stored IDs without changing the state sent to the
// provider. The account binding and each session's DPoP key stay independent.
type sharedInboxAuthStore struct{ oauth.ClientAuthStore }

func (s sharedInboxAuthStore) SaveAuthRequestInfo(ctx context.Context, info oauth.AuthRequestData) error {
	info.State = sharedInboxSessionPrefix + info.State
	return s.ClientAuthStore.SaveAuthRequestInfo(ctx, info)
}

func (s sharedInboxAuthStore) GetAuthRequestInfo(ctx context.Context, state string) (*oauth.AuthRequestData, error) {
	info, err := s.ClientAuthStore.GetAuthRequestInfo(ctx, sharedInboxSessionPrefix+state)
	if err != nil {
		return nil, err
	}
	info.State = state
	return info, nil
}

func (s sharedInboxAuthStore) DeleteAuthRequestInfo(ctx context.Context, state string) error {
	return s.ClientAuthStore.DeleteAuthRequestInfo(ctx, sharedInboxSessionPrefix+state)
}

// rsky echoes the requested self scopes. Bind only the complete shared
// profile to the token subject. All other grants still require exact DIDs.
func bindSharedInboxScopes(scopes []string, did string) []string {
	base, options := withoutOptions(bindAppGrants(normalizeGranted(scopes, did), did), did)
	base, apps, _ := splitAppGrants(base, did)
	if sameStringSet(base, SharedInboxPreferredLoginScopes()) {
		// A host that repeats the names of the permission sets granted them all.
		options.Settings = options.Settings || slices.Contains(scopes, SettingsScope)
	}
	if sameStringSet(base, SharedInboxPreferredLoginScopes()) || ValidateMailboxLoginGrant(base, did, "primary") == nil {
		if exact, err := InboxLoginScopes(did, "primary"); err == nil {
			exact = append(exact, apps...)
			if options.FileUploads {
				exact = append(exact, FileUploadScope)
			}
			if options.Settings {
				exact = append(exact, formatSpaceGrant(settingsGrant(did)))
			}
			return exact
		}
	}
	return scopes
}

func bindSharedInboxSession(data *oauth.ClientSessionData) {
	if !strings.HasPrefix(data.SessionID, sharedInboxSessionPrefix) {
		data.SessionID = sharedInboxSessionPrefix + data.SessionID
	}
	data.Scopes = bindSharedInboxScopes(data.Scopes, data.AccountDID.String())
}

func (s sharedInboxAuthStore) SaveSession(ctx context.Context, data oauth.ClientSessionData) error {
	bindSharedInboxSession(&data)
	return s.ClientAuthStore.SaveSession(ctx, data)
}

func (m *Manager) callbackApp(ctx context.Context, state string) (*oauth.ClientApp, *oauth.AuthRequestData, error) {
	if state == "" {
		return nil, nil, ErrInvalidCallback
	}
	app := m.app
	if m.sharedApp != nil {
		app = m.sharedApp
	}
	pending, err := app.Store.GetAuthRequestInfo(ctx, state)
	if app == m.sharedApp && errors.Is(err, authvault.ErrNotFound) {
		app = m.app
		pending, err = app.Store.GetAuthRequestInfo(ctx, state)
	}
	if err != nil || pending == nil || pending.State != state || pending.AccountDID == nil || *pending.AccountDID != m.did {
		return nil, nil, ErrInvalidCallback
	}
	return app, pending, nil
}

func (m *Manager) sessionApp(id string) *oauth.ClientApp {
	if strings.HasPrefix(id, sharedInboxSessionPrefix) {
		return m.sharedApp
	}
	return m.app
}
