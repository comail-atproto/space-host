package onboardingbroker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

// errCallbackUnavailable marks a callback that failed after consent for a
// reason other than the grant itself.
var errCallbackUnavailable = errors.New("onboardingbroker: mailbox setup unavailable")

var mailboxSetupRetryDelay = 500 * time.Millisecond

type ProvisioningOAuth interface {
	StartDetailed(context.Context) (oauthclient.StartResult, error)
	FinishDetailed(context.Context, url.Values) (oauthclient.ProvisioningOutcome, error)
	RetryCleanup(context.Context, string) error
	ClientMetadata() oauth.ClientMetadata
}

type SteadyOAuth interface {
	CheckSpacesSupport(context.Context) error
	StartDetailed(context.Context) (oauthclient.StartResult, error)
	Finish(context.Context, url.Values) (*oauth.ClientSession, error)
	RevokeAndDelete(context.Context, string) error
	ClientMetadata() oauth.ClientMetadata
}

type OAuthRuntime struct {
	Account                  Account
	ProvisioningMetadataPath string
	SteadyMetadataPath       string
	Provisioning             ProvisioningOAuth
	Steady                   SteadyOAuth
	LegacySteadyMetadata     *oauth.ClientMetadata
	PreviousSteadyMetadata   []oauth.ClientMetadata
	// ValidateConsentTarget checks the current DID document before a mailbox
	// replacement can begin or complete an OAuth grant.
	ValidateConsentTarget func(context.Context) error
	// ProveSteady performs a bounded authenticated operation against the exact
	// configured PDS/space using a newly acquired per-operation session. A
	// locally decoded callback alone proves only
	// that encrypted local state can be decoded, not that the grant is live.
	ProveSteady func(context.Context, string) error
	// ProveReady optionally retains the fresh proof reader for initialization.
	// Only CheckSteady calls it; callbacks always use ProveSteady.
	ProveReady func(context.Context, string) error
	// InitializeReady can be retried. It uses the steady session saved
	// in the encrypted ready record. Save the record before calling it.
	InitializeReady func(context.Context) error
	// WarmMailbox, when set, starts on the mail list that webmail asks for next.
	// It only reads, and a failure only means that webmail reads it itself.
	WarmMailbox func(context.Context) error
	// EnsureMailbox creates/verifies the exact private mailbox with the combined
	// grant. Only fresh interactive callbacks may invoke it.
	EnsureMailbox func(context.Context, string) error
}

// ExactOAuthDriver binds every allowlisted account to isolated provisioning
// and steady managers. Its metadata paths are opaque configured values rather
// than account-derived identifiers.
type ExactOAuthDriver struct {
	mu             sync.RWMutex
	brokerOrigin   string
	metadataOrigin string
	limit          int
	runtimes       map[string]OAuthRuntime
	pending        int
	metadata       map[string]oauth.ClientMetadata
}

func NewExactOAuthDriver(brokerOrigin string, runtimes []OAuthRuntime, limits ...int) (*ExactOAuthDriver, error) {
	return newExactOAuthDriver(brokerOrigin, "", runtimes, limits...)
}

func NewPrivateFixtureOAuthDriver(brokerOrigin, metadataOrigin string, limits ...int) (*ExactOAuthDriver, error) {
	return newExactOAuthDriver(brokerOrigin, metadataOrigin, nil, limits...)
}

func newExactOAuthDriver(brokerOrigin, metadataOrigin string, runtimes []OAuthRuntime, limits ...int) (*ExactOAuthDriver, error) {
	limit, err := AccountLimit(limits...)
	if err != nil {
		return nil, err
	}
	if len(runtimes) > limit {
		return nil, errors.New("onboardingbroker: OAuth runtime directory exceeds safety bound")
	}
	origin, err := cleanBrokerOrigin(brokerOrigin, false)
	if err != nil {
		return nil, err
	}
	if metadataOrigin == "" {
		metadataOrigin = origin
	} else {
		metadataOrigin, err = cleanBrokerOrigin(metadataOrigin, false)
		if err != nil {
			return nil, err
		}
	}
	driver := &ExactOAuthDriver{limit: limit,
		brokerOrigin:   origin,
		metadataOrigin: metadataOrigin,
		runtimes:       make(map[string]OAuthRuntime, len(runtimes)),
		metadata:       make(map[string]oauth.ClientMetadata, len(runtimes)*2),
	}
	for _, runtime := range runtimes {
		added, err := driver.AddRuntime(runtime)
		if err != nil {
			return nil, err
		}
		if !added {
			return nil, errors.New("onboardingbroker: duplicate exact OAuth runtime")
		}
	}
	return driver, nil
}

type oauthMetadataProfile struct {
	path     string
	callback string
	metadata oauth.ClientMetadata
}

// AddRuntime installs one complete exact OAuth target. Retrying the same
// account and opaque metadata paths is an idempotent no-op. Runtime and
// metadata visibility change together while the write lock is held.
func (d *ExactOAuthDriver) AddRuntime(runtime OAuthRuntime) (bool, error) {
	return d.addRuntime(runtime, false)
}

// A member may have one pending mail grant alongside the active one.
func (d *ExactOAuthDriver) addRuntime(runtime OAuthRuntime, pending bool) (bool, error) {
	if d == nil || validateAccount(runtime.Account) != nil || runtime.Provisioning == nil || runtime.Steady == nil ||
		runtime.ProveSteady == nil || runtime.InitializeReady == nil {
		return false, errors.New("onboardingbroker: invalid exact OAuth runtime")
	}
	profiles := []oauthMetadataProfile{
		{runtime.ProvisioningMetadataPath, "/oauth/provision/callback", runtime.Provisioning.ClientMetadata()},
		{runtime.SteadyMetadataPath, "/oauth/steady/callback", runtime.Steady.ClientMetadata()},
	}
	if runtime.LegacySteadyMetadata != nil {
		metadata := *runtime.LegacySteadyMetadata
		profiles = append(profiles, oauthMetadataProfile{strings.TrimPrefix(metadata.ClientID, d.metadataOrigin), "/oauth/steady/callback", metadata})
	}
	for _, metadata := range runtime.PreviousSteadyMetadata {
		profiles = append(profiles, oauthMetadataProfile{strings.TrimPrefix(metadata.ClientID, d.metadataOrigin), "/oauth/steady/callback", metadata})
	}
	paths := make(map[string]bool, len(profiles))
	for _, profile := range profiles {
		identityDerived := strings.Contains(profile.path, runtime.Account.DID) ||
			(runtime.Account.Handle != "" && strings.Contains(profile.path, runtime.Account.Handle))
		if !validMetadataPath(profile.path) || identityDerived ||
			profile.metadata.ClientID != d.metadataOrigin+profile.path || len(profile.metadata.RedirectURIs) != 1 ||
			profile.metadata.RedirectURIs[0] != d.brokerOrigin+profile.callback {
			return false, errors.New("onboardingbroker: OAuth metadata is not exactly broker-bound")
		}
		if paths[profile.path] {
			return false, errors.New("onboardingbroker: duplicate OAuth metadata path")
		}
		paths[profile.path] = true
	}

	key := runtimeKey(runtime.Account)
	d.mu.Lock()
	defer d.mu.Unlock()
	if existing, duplicate := d.runtimes[key]; duplicate {
		sameLegacy := existing.LegacySteadyMetadata == nil && runtime.LegacySteadyMetadata == nil ||
			existing.LegacySteadyMetadata != nil && runtime.LegacySteadyMetadata != nil && existing.LegacySteadyMetadata.ClientID == runtime.LegacySteadyMetadata.ClientID
		samePrevious := slices.EqualFunc(existing.PreviousSteadyMetadata, runtime.PreviousSteadyMetadata, func(a, b oauth.ClientMetadata) bool {
			return a.ClientID == b.ClientID
		})
		if existing.ProvisioningMetadataPath == runtime.ProvisioningMetadataPath && existing.SteadyMetadataPath == runtime.SteadyMetadataPath && sameLegacy && samePrevious {
			return false, nil
		}
		return false, errors.New("onboardingbroker: exact OAuth runtime is immutable")
	}
	if (!pending && len(d.runtimes)-d.pending >= d.limit) || (pending && d.pending >= d.limit) {
		return false, errors.New("onboardingbroker: OAuth runtime directory exceeds safety bound")
	}
	for _, profile := range profiles {
		if _, duplicate := d.metadata[profile.path]; duplicate {
			return false, errors.New("onboardingbroker: duplicate OAuth metadata path")
		}
	}
	for _, profile := range profiles {
		d.metadata[profile.path] = profile.metadata
	}
	if pending {
		d.pending++
	}
	d.runtimes[key] = runtime
	return true, nil
}

// settleRuntime counts one pending runtime as a stored account's own.
func (d *ExactOAuthDriver) settleRuntime() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending--
}

func (d *ExactOAuthDriver) StartProvisioning(ctx context.Context, account Account) (oauthclient.StartResult, error) {
	runtime, err := d.consentRuntime(ctx, account)
	if err != nil {
		return oauthclient.StartResult{}, err
	}
	return runtime.Provisioning.StartDetailed(ctx)
}

func (d *ExactOAuthDriver) FinishProvisioning(ctx context.Context, account Account, values url.Values) (string, error) {
	runtime, err := d.consentRuntime(ctx, account)
	if err != nil {
		return "", err
	}
	outcome, err := runtime.Provisioning.FinishDetailed(ctx, values)
	if err != nil {
		return outcome.RetainedSessionID, err
	}
	want := "at://" + account.DID + "/space/email.atmos.mailbox/" + account.SpaceKey
	if outcome.Result.SpaceURI != want {
		return "", errors.New("onboardingbroker: provisioned space target mismatch")
	}
	return "", nil
}

func (d *ExactOAuthDriver) RetireProvisioning(ctx context.Context, account Account, sessionID string) error {
	runtime, err := d.runtime(account)
	if err != nil {
		return err
	}
	err = runtime.Provisioning.RetryCleanup(ctx, sessionID)
	if errors.Is(err, authvault.ErrNotFound) {
		return nil
	}
	return err
}

func (d *ExactOAuthDriver) StartSteady(ctx context.Context, account Account) (oauthclient.StartResult, error) {
	runtime, err := d.consentRuntime(ctx, account)
	if err != nil {
		return oauthclient.StartResult{}, err
	}
	return runtime.Steady.StartDetailed(ctx)
}

// optionsOAuth is implemented by Inbox sign-in managers only.
type optionsOAuth interface {
	StartWithOptions(context.Context, oauthclient.LoginOptions) (oauthclient.StartResult, error)
	FileUploadsGranted(context.Context, string) bool
	AppsGranted(context.Context, string) bool
}

func (d *ExactOAuthDriver) AppsGranted(ctx context.Context, account Account, sessionID string) bool {
	runtime, err := d.runtime(account)
	if err != nil {
		return false
	}
	manager, ok := runtime.Steady.(optionsOAuth)
	return ok && manager.AppsGranted(ctx, sessionID)
}

func (d *ExactOAuthDriver) FileUploadsGranted(ctx context.Context, account Account, sessionID string) bool {
	runtime, err := d.runtime(account)
	if err != nil {
		return false
	}
	manager, ok := runtime.Steady.(optionsOAuth)
	return ok && manager.FileUploadsGranted(ctx, sessionID)
}

func (d *ExactOAuthDriver) StartLoginWithOptions(ctx context.Context, account Account, options oauthclient.LoginOptions) (oauthclient.StartResult, error) {
	return d.startLogin(ctx, account, options)
}

func (d *ExactOAuthDriver) StartLogin(ctx context.Context, account Account) (oauthclient.StartResult, error) {
	return d.startLogin(ctx, account, oauthclient.LoginOptions{})
}

func (d *ExactOAuthDriver) startLogin(ctx context.Context, account Account, options oauthclient.LoginOptions) (oauthclient.StartResult, error) {
	runtime, err := d.consentRuntime(ctx, account)
	if err != nil {
		return oauthclient.StartResult{}, err
	}
	if runtime.EnsureMailbox == nil {
		return oauthclient.StartResult{}, errors.New("onboardingbroker: combined mailbox login unavailable")
	}
	if err := runtime.Steady.CheckSpacesSupport(ctx); err != nil {
		return oauthclient.StartResult{}, err
	}
	if manager, ok := runtime.Steady.(optionsOAuth); ok && options != (oauthclient.LoginOptions{}) {
		return manager.StartWithOptions(ctx, options)
	}
	return runtime.Steady.StartDetailed(ctx)
}

func (d *ExactOAuthDriver) FinishLogin(ctx context.Context, account Account, values url.Values) (string, error) {
	return d.finishSteady(ctx, account, values, true)
}

func (d *ExactOAuthDriver) FinishSteady(ctx context.Context, account Account, values url.Values) (string, error) {
	return d.finishSteady(ctx, account, values, false)
}

func (d *ExactOAuthDriver) finishSteady(ctx context.Context, account Account, values url.Values, ensure bool) (string, error) {
	runtime, err := d.consentRuntime(ctx, account)
	if err != nil {
		logCallbackFailureCause("runtime", err, "")
		return "", err
	}
	if ensure && runtime.EnsureMailbox == nil {
		logCallbackFailure("mailbox_setup_unavailable", "configuration")
		return "", errors.New("onboardingbroker: combined mailbox login unavailable")
	}
	session, err := runtime.Steady.Finish(ctx, values)
	if err != nil {
		logOAuthFinishFailure(values, err, false)
		return oauthclient.RetainedSessionID(err), err
	}
	if session == nil || session.Data == nil || session.Data.SessionID == "" {
		logCallbackFailure("missing_session", "invalid_response")
		oauthclient.ClearSessionSecrets(session)
		return "", errors.New("onboardingbroker: steady OAuth returned no session")
	}
	sessionID := session.Data.SessionID
	oauthclient.ClearSessionSecrets(session)
	if ensure {
		err := runtime.EnsureMailbox(ctx, sessionID)
		if transientProviderFailure(err) {
			// Setup only reads, or creates the one exact Space and accepts an
			// existing one, so a second attempt is safe.
			select {
			case <-time.After(mailboxSetupRetryDelay):
				err = runtime.EnsureMailbox(ctx, sessionID)
			case <-ctx.Done():
			}
		}
		if err != nil {
			logCallbackFailureCause("mailbox_setup", err, "")
			return sessionID, markCallbackUnavailable(err)
		}
	}
	if err := classifySteadyProofError(runtime.ProveSteady(ctx, sessionID)); err != nil {
		logCallbackFailureCause("mailbox_proof", err, "")
		// Return the opaque session ID with the rejection. The handler owns the
		// durable cleanup queue, so a failed remote revocation can never orphan
		// the only handle for a newly persisted OAuth session.
		return sessionID, markCallbackUnavailable(err)
	}
	return sessionID, nil
}

// transientProviderFailure matches rate limits, server errors and timeouts.
// A rate-limited token refresh is not retried.
func transientProviderFailure(err error) bool {
	var withStatus interface{ HTTPStatus() int }
	if errors.As(err, &withStatus) {
		status := withStatus.HTTPStatus()
		var failure interface{ FailureReason() string }
		if errors.As(err, &failure) && failure.FailureReason() == "token_refresh" {
			return status >= http.StatusInternalServerError
		}
		return status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
	}
	var network net.Error
	return errors.As(err, &network) && network.Timeout()
}

// markCallbackUnavailable tells the handler that the member granted access but
// a later step failed. A grant that needs new consent keeps the access reason.
func markCallbackUnavailable(err error) error {
	if errors.Is(err, ErrSteadyReauthorizationRequired) || errors.Is(err, oauthclient.ErrReauthorizationRequired) ||
		errors.Is(err, repository.ErrUnauthorized) {
		return err
	}
	return errors.Join(err, errCallbackUnavailable)
}

func (d *ExactOAuthDriver) CheckSteady(ctx context.Context, account Account, sessionID string) error {
	runtime, err := d.runtime(account)
	if err != nil {
		return err
	}
	prove := runtime.ProveReady
	if prove == nil {
		prove = runtime.ProveSteady
	}
	if err := classifySteadyProofError(prove(ctx, sessionID)); err != nil {
		return err
	}
	return classifySteadyProofError(runtime.InitializeReady(ctx))
}

func (d *ExactOAuthDriver) WarmMailbox(ctx context.Context, account Account) error {
	runtime, err := d.runtime(account)
	if err != nil || runtime.WarmMailbox == nil {
		return err
	}
	return runtime.WarmMailbox(ctx)
}

func (d *ExactOAuthDriver) InitializeReady(ctx context.Context, account Account) error {
	runtime, err := d.runtime(account)
	if err != nil {
		return err
	}
	return classifySteadyProofError(runtime.InitializeReady(ctx))
}

func (d *ExactOAuthDriver) RetireSteady(ctx context.Context, account Account, sessionID string) error {
	runtime, err := d.runtime(account)
	if err != nil {
		return err
	}
	err = runtime.Steady.RevokeAndDelete(ctx, sessionID)
	if errors.Is(err, authvault.ErrNotFound) {
		// A prior cleanup may have deleted the local handle before a concurrent
		// CAS removed it from the encrypted retry queue. Absence is idempotent
		// success: there is no remaining local token material to revoke.
		return nil
	}
	return err
}

func (d *ExactOAuthDriver) RetireRejected(ctx context.Context, account Account, sessionID string) error {
	runtime, err := d.runtime(account)
	if err != nil {
		return err
	}
	cleanup, ok := runtime.Steady.(interface {
		RetryRejectedCleanup(context.Context, string) error
	})
	if !ok {
		return d.RetireSteady(ctx, account, sessionID)
	}
	err = cleanup.RetryRejectedCleanup(ctx, sessionID)
	if errors.Is(err, authvault.ErrNotFound) {
		return nil
	}
	return err
}

func (d *ExactOAuthDriver) ClientMetadata(path string) (oauth.ClientMetadata, bool) {
	if d == nil {
		return oauth.ClientMetadata{}, false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	metadata, ok := d.metadata[path]
	return metadata, ok
}

func (d *ExactOAuthDriver) consentRuntime(ctx context.Context, account Account) (OAuthRuntime, error) {
	runtime, err := d.runtime(account)
	if err == nil && runtime.ValidateConsentTarget != nil {
		err = runtime.ValidateConsentTarget(ctx)
	}
	return runtime, err
}

func (d *ExactOAuthDriver) runtime(account Account) (OAuthRuntime, error) {
	if d == nil {
		return OAuthRuntime{}, errors.New("onboardingbroker: OAuth driver is required")
	}
	d.mu.RLock()
	runtime, ok := d.runtimes[runtimeKey(account)]
	d.mu.RUnlock()
	if !ok || accountFingerprint(runtime.Account) != accountFingerprint(account) {
		return OAuthRuntime{}, errors.New("onboardingbroker: account has no exact OAuth runtime")
	}
	return runtime, nil
}

func runtimeKey(account Account) string {
	return accountFingerprint(account)
}

func classifySteadyProofError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, oauthclient.ErrReauthorizationRequired) || errors.Is(err, repository.ErrUnauthorized) ||
		errors.Is(err, authvault.ErrNotFound) {
		return errors.Join(ErrSteadyReauthorizationRequired, err)
	}
	return err
}

func validMetadataPath(path string) bool {
	if len(path) < len("/oauth/client/a/x.json") || len(path) > 256 || path[0] != '/' {
		return false
	}
	parsed, err := url.Parse(path)
	return err == nil && parsed.IsAbs() == false && parsed.Host == "" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.Path == path &&
		len(parsed.Path) == len(path) && path != "/oauth/client/" && len(path) > len("/oauth/client/") && path[:len("/oauth/client/")] == "/oauth/client/"
}

var _ OAuthDriver = (*ExactOAuthDriver)(nil)

// AcquireInboxDoer shares the exact mail refresh manager with the other
// personal Spaces. A pending move cannot replace the current manager.
func (d *ExactOAuthDriver) AcquireInboxDoer(ctx context.Context, account Account, id string, resource oauthclient.InboxResource) (*oauthclient.SessionDoer, error) {
	runtime, err := d.runtime(account)
	if err != nil {
		return nil, err
	}
	manager, ok := runtime.Steady.(*oauthclient.Manager)
	if !ok {
		return nil, oauthclient.ErrReauthorizationRequired
	}
	return manager.AcquireInboxDoer(ctx, id, resource)
}

func (d *ExactOAuthDriver) removeMailboxRuntime(account Account) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending--
	key := runtimeKey(account)
	runtime, ok := d.runtimes[key]
	if !ok {
		return
	}
	delete(d.runtimes, key)
	delete(d.metadata, runtime.ProvisioningMetadataPath)
	delete(d.metadata, runtime.SteadyMetadataPath)
	if runtime.LegacySteadyMetadata != nil {
		delete(d.metadata, strings.TrimPrefix(runtime.LegacySteadyMetadata.ClientID, d.metadataOrigin))
	}
}
