package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceproof"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

type evidenceLoader func(context.Context, string, string, string, string) (string, error)

func loadAuthorityEvidence(ctx context.Context, path, providerID, epoch, origin string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return authorityv3.LoadEvidence(path, providerID, epoch, origin)
}

// buildAdmissionSeeds converts configured accounts into durable seeds. An
// account that still pins a certificate and evidence file keeps that exact
// certification, validated at startup exactly as before; any other account
// becomes a live-check seed whose authority is proven during its next
// authenticated login.
func buildAdmissionSeeds(
	ctx context.Context,
	configured config,
	loadEvidence evidenceLoader,
) ([]onboardingbroker.Admission, error) {
	loadCertificate := func(path, providerID, epoch, origin string) (string, error) {
		if loadEvidence == nil {
			return "", errors.New("certified provider evidence loader is required")
		}
		return loadEvidence(ctx, path, providerID, epoch, origin)
	}
	certificates := make(map[string]string, len(configured.CertifiedProviders))
	providerID := "official-spaces-transport@" + officialspaces.PinnedEpoch
	for _, provider := range configured.CertifiedProviders {
		digest, err := loadCertificate(provider.AuthorityEvidenceFile, providerID, officialspaces.PinnedEpoch, provider.Origin)
		if err != nil {
			return nil, fmt.Errorf("validate certified provider evidence: %w", err)
		}
		if digest != provider.AuthorityCertificateSHA256 {
			return nil, errors.New("certified provider evidence digest does not match configured certificate")
		}
		certificates[provider.Origin] = digest
	}
	seeds := make([]onboardingbroker.Admission, 0, len(configured.Accounts))
	for _, item := range configured.Accounts {
		if item.GroupMail && (!configured.AuthorityEnabled || item.AuthorityCertificateSHA256 != "" || item.AuthorityEvidenceFile != "" || certificates[item.PDSOrigin] != "") {
			return nil, errors.New("group mailbox requires a separate live-checked authority")
		}
		certificate := item.AuthorityCertificateSHA256
		evidence := item.AuthorityEvidenceFile
		certifiedByOrigin := false
		if digest, certified := certificates[item.PDSOrigin]; certified {
			certifiedByOrigin = true
			if certificate != "" && certificate != digest {
				return nil, errors.New("account certificate does not match its configured certified provider")
			}
			if evidence != "" {
				accountDigest, err := loadCertificate(evidence, providerID, officialspaces.PinnedEpoch, item.PDSOrigin)
				if err != nil {
					return nil, fmt.Errorf("validate certified account evidence: %w", err)
				}
				if accountDigest != digest {
					return nil, errors.New("account evidence does not match its configured certified provider")
				}
			}
			certificate = digest
			evidence = ""
		}
		if !certifiedByOrigin && certificate != "" && evidence != "" {
			digest, err := loadCertificate(evidence, providerID, officialspaces.PinnedEpoch, item.PDSOrigin)
			if err != nil {
				return nil, fmt.Errorf("validate certified provider evidence: %w", err)
			}
			if digest != certificate {
				return nil, errors.New("certified provider evidence digest does not match configured certificate")
			}
		} else if !certifiedByOrigin && (certificate != "" || evidence != "") {
			return nil, errors.New("certified account requires both certificate digest and evidence file")
		}
		seed := onboardingbroker.Admission{
			Account: onboardingbroker.Account{
				DID: item.DID, Handle: item.Handle, PDSOrigin: item.PDSOrigin, SpaceKey: item.SpaceKey, GroupMail: item.GroupMail,
			},
			ProvisioningMetadataPath: item.ProvisioningMetadataPath,
			SteadyMetadataPath:       item.SteadyMetadataPath,
		}
		if certificate != "" {
			seed.Provider = onboardingbroker.ProviderCertification{
				ProviderID: providerID, Origin: item.PDSOrigin, Epoch: officialspaces.PinnedEpoch,
				AuthorityCertificateSHA256: certificate,
				AuthorityGeneration:        authorityv3.AuthorityGeneration,
			}
		}
		seeds = append(seeds, seed)
	}
	return seeds, nil
}

type brokerAdmissionPreparer struct {
	privateFixture *oauthclient.PrivateFixture

	inbox                  *inboxLoginRuntime
	mobile                 *mobileLoginRuntime
	brokerOrigin           string
	vault                  *authvault.Store
	resolver               *spacecredential.DIDSigningKeyResolver
	network                oauthclient.IPResolver
	proofTimeout           time.Duration
	previousSteadyMetadata map[string][]oauth.ClientMetadata
	allowHTTP              bool
}

func (preparer *brokerAdmissionPreparer) PrepareAdmission(
	ctx context.Context,
	admission onboardingbroker.Admission,
) (onboardingbroker.OAuthRuntime, authorityv3.Binding, error) {
	if preparer == nil || preparer.vault == nil || preparer.resolver == nil || preparer.proofTimeout <= 0 {
		return onboardingbroker.OAuthRuntime{}, authorityv3.Binding{}, errors.New("broker admission runtime dependencies are incomplete")
	}
	account := admission.Account
	runtime, steady, exchanger, err := preparer.prepareOAuth(ctx, admission)
	if err != nil {
		return onboardingbroker.OAuthRuntime{}, authorityv3.Binding{}, err
	}
	source, err := onboardingbroker.NewOfficialCredentialSource(account, preparer.vault, steady, exchanger)
	if err != nil {
		return onboardingbroker.OAuthRuntime{}, authorityv3.Binding{}, fmt.Errorf("configure official credential source: %w", err)
	}
	client, err := officialspaces.New(officialspaces.Config{
		Origin: account.PDSOrigin, SpaceAuthorityDID: account.DID,
		RepoDID: account.DID, SpaceKey: account.SpaceKey,
		Epoch: account.MailboxEpoch(), RepoSigningKeys: preparer.resolver,
		AllowHTTP:                  preparer.allowHTTP,
		ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate,
	}, source, source)
	if err != nil {
		return onboardingbroker.OAuthRuntime{}, authorityv3.Binding{}, fmt.Errorf("configure official Spaces client: %w", err)
	}
	wireTarget := client.Target()
	target := authorityv3.Target{
		ProviderID: client.TransportID(), Origin: wireTarget.Origin,
		SpaceURI: wireTarget.SpaceURI, RepoDID: wireTarget.RepoDID, Epoch: wireTarget.Epoch,
		AuthorityCertificateSHA256:     admission.Provider.AuthorityCertificateSHA256,
		AuthorityCertificateGeneration: authorityv3.AuthorityGeneration,
	}
	engine, err := authorityv3.NewOfficialEngine(client, target)
	if err != nil {
		return onboardingbroker.OAuthRuntime{}, authorityv3.Binding{}, fmt.Errorf("configure official-v3 authority engine: %w", err)
	}
	runtime.ProveReady = preparer.steadyProof(account, steady, exchanger, source)
	runtime.InitializeReady = engine.InitializeMailbox
	return runtime, authorityv3.Binding{Target: target, Engine: engine}, nil
}

func (preparer *brokerAdmissionPreparer) prepareOAuth(
	ctx context.Context,
	admission onboardingbroker.Admission,
) (onboardingbroker.OAuthRuntime, *oauthclient.Manager, *spacecredential.Exchanger, error) {
	account := admission.Account
	combinedInbox := preparer.inbox != nil && account.MailboxReplacementID == "" && !account.GroupMail
	metadataOrigin := preparer.brokerOrigin
	if preparer.privateFixture != nil {
		metadataOrigin = preparer.privateFixture.MetadataOrigin
	}
	provisioning, err := oauthclient.NewProvisioner(oauthclient.Config{
		DID: account.DID, Handle: account.Handle, Origin: account.PDSOrigin,
		CallbackURL:    preparer.brokerOrigin + "/oauth/provision/callback",
		ClientID:       metadataOrigin + admission.ProvisioningMetadataPath,
		PrivateFixture: preparer.privateFixture,

		SpaceKey:  account.SpaceKey,
		AllowHTTP: preparer.allowHTTP,
		Resolver:  preparer.network,
	}, preparer.vault)
	if err != nil {
		return onboardingbroker.OAuthRuntime{}, nil, nil, fmt.Errorf("configure provisioning OAuth runtime: %w", err)
	}
	steadyConfig := oauthclient.Config{
		GroupMail: account.GroupMail,
		DID:       account.DID, Handle: account.Handle, Origin: account.PDSOrigin,
		CallbackURL:    preparer.brokerOrigin + "/oauth/steady/callback",
		ClientID:       metadataOrigin + admission.SteadyMetadataPath,
		PrivateFixture: preparer.privateFixture,

		SpaceKey:  account.SpaceKey,
		AllowHTTP: preparer.allowHTTP,
		Resolver:  preparer.network,
	}
	var steady *oauthclient.Manager
	combined := false
	if account.GroupMail {
		steady, err = oauthclient.New(steadyConfig, preparer.vault)
	} else if combinedInbox {
		steady, err = preparer.inbox.manager(ctx, account, steadyConfig)
	} else {
		steady, err = preparer.mobile.manager(ctx, account, steadyConfig)
		combined = steady != nil
		if err == nil && steady == nil {
			steady, err = oauthclient.NewMailboxLogin(steadyConfig, preparer.vault)
		}
	}
	if err != nil {
		return onboardingbroker.OAuthRuntime{}, nil, nil, fmt.Errorf("configure steady OAuth runtime: %w", err)
	}
	spaceURI := "at://" + account.DID + "/space/email.atmos.mailbox/" + account.SpaceKey
	exchanger, err := spacecredential.New(spacecredential.Config{
		SpaceURI: spaceURI, SpaceHostOrigin: account.PDSOrigin, SigningKeys: preparer.resolver,
		AppAccess: spacecredential.AppAccessOpen, AllowHTTP: preparer.allowHTTP, Resolver: preparer.network, PrivateFixture: preparer.privateFixture,
	})
	if err != nil {
		return onboardingbroker.OAuthRuntime{}, nil, nil, fmt.Errorf("configure steady credential exchange: %w", err)
	}
	ensure := steady.EnsureMailbox
	if combinedInbox {
		ensure = steady.EnsureInboxMailbox
	} else if combined {
		ensure = func(ctx context.Context, id string) error {
			if err := steady.EnsureMailbox(ctx, id); err != nil {
				return err
			}
			return steady.EnsureMobileCalendar(ctx, id)
		}
	}
	runtime := onboardingbroker.OAuthRuntime{
		Account: account, ProvisioningMetadataPath: admission.ProvisioningMetadataPath,
		SteadyMetadataPath: admission.SteadyMetadataPath, Provisioning: provisioning,
		Steady: steady, ProveSteady: preparer.steadyProof(account, steady, exchanger, nil), EnsureMailbox: ensure, InitializeReady: func(context.Context) error { return nil },
	}
	if account.MailboxReplacementID != "" {
		runtime.PreviousSteadyMetadata = preparer.previousSteadyMetadata[account.DID]
		runtime.ValidateConsentTarget = func(ctx context.Context) error {
			return verifyMailboxReplacementPDS(ctx, account, preparer.resolver)
		}
	}
	if combinedInbox {
		runtime.SteadyMetadataPath = strings.TrimPrefix(steady.ClientMetadata().ClientID, preparer.brokerOrigin)
		scopes, err := oauthclient.MailboxLoginScopes(account.DID, account.SpaceKey)
		if err != nil {
			return onboardingbroker.OAuthRuntime{}, nil, nil, err
		}
		legacy := oauth.NewPublicConfig(steadyConfig.ClientID, steadyConfig.CallbackURL, scopes)
		metadata := oauthclient.WithInboxBranding(legacy.ClientMetadata())
		runtime.LegacySteadyMetadata = &metadata
	}
	return runtime, steady, exchanger, nil
}

func (preparer *brokerAdmissionPreparer) steadyProof(
	account onboardingbroker.Account,
	steady *oauthclient.Manager,
	exchanger *spacecredential.Exchanger,
	source *onboardingbroker.OfficialCredentialSource,
) func(context.Context, string) error {
	return func(parent context.Context, sessionID string) error {
		proofCtx, cancel := context.WithTimeout(parent, preparer.proofTimeout)
		defer cancel()
		issued := time.Now()
		delegations, err := steady.AcquireDoer(proofCtx, sessionID)
		if err != nil {
			return err
		}
		defer delegations.Close()
		if account.GroupMail {
			verifier, err := spaceprovision.New(spaceprovision.Config{Origin: account.PDSOrigin, DID: account.DID, SpaceKey: account.SpaceKey, AllowHTTP: preparer.allowHTTP}, delegations)
			if err != nil {
				return err
			}
			if err = verifier.VerifyGroupMailbox(proofCtx); err != nil {
				return err
			}
		}
		credential, err := exchanger.Acquire(proofCtx, delegations)
		if err != nil {
			return err
		}
		defer func() {
			if credential != nil {
				credential.Close()
			}
		}()
		reader, err := spaceproof.New(spaceproof.Config{
			Origin: account.PDSOrigin, DID: account.DID, SpaceKey: account.SpaceKey,
		}, credential)
		if err != nil {
			return err
		}
		result, err := reader.ProveRead(proofCtx)
		if err != nil {
			return err
		}
		if result.RepoState != spaceproof.RepoReady {
			return errors.New("steady proof returned an unready repository")
		}
		if source.CacheReadyReader(proofCtx, account, sessionID, credential, issued) {
			credential = nil
		}
		return nil
	}
}

func prepareOAuthOnlyRuntime(
	brokerOrigin string,
	proofTimeout time.Duration,
	vault *authvault.Store,
	resolver *spacecredential.DIDSigningKeyResolver,
	admission onboardingbroker.Admission,
) (onboardingbroker.OAuthRuntime, error) {
	preparer := &brokerAdmissionPreparer{
		brokerOrigin: brokerOrigin, vault: vault, resolver: resolver, proofTimeout: proofTimeout,
	}
	runtime, _, _, err := preparer.prepareOAuth(context.Background(), admission)
	return runtime, err
}

type durableAuthorityOptions struct {
	inbox                *inboxLoginRuntime
	mobile               *mobileLoginRuntime
	loadEvidence         evidenceLoader
	network              oauthclient.IPResolver
	allowHTTP            bool
	submissionInboxToken string
	submissionRelayToken string
}

func configureDurableAuthorityWithOptions(
	ctx context.Context,
	configured config,
	relayToken, authorityToken string,
	vault *authvault.Store,
	resolver *spacecredential.DIDSigningKeyResolver,
	options durableAuthorityOptions,
) (*onboardingbroker.Handler, *authorityv3.Multiplexer, int, error) {
	broker, authority, count, err := configureDurableAuthorityForPlan(ctx, configured, relayToken, authorityToken, vault, resolver, options)
	if err == nil || len(configured.MailboxReplacements) == 0 || ctx.Err() != nil {
		return broker, authority, count, err
	}

	// Startup has not opened the listener. The registry still holds the saved
	// routes and the Inbox runtime only caches managers for those original grants.
	fmt.Fprintln(os.Stderr, "comail-spaces-broker: mailbox replacement startup failed, retrying with saved routes")
	configured.MailboxReplacements = nil
	return configureDurableAuthorityForPlan(ctx, configured, relayToken, authorityToken, vault, resolver, options)
}

func configureDurableAuthorityForPlan(
	ctx context.Context,
	configured config,
	relayToken, authorityToken string,
	vault *authvault.Store,
	resolver *spacecredential.DIDSigningKeyResolver,
	options durableAuthorityOptions,
) (*onboardingbroker.Handler, *authorityv3.Multiplexer, int, error) {
	network := newStartupDNS(options.network)
	defer network.finish()
	options.network = network
	seeds, err := buildAdmissionSeeds(ctx, configured, options.loadEvidence)
	if err != nil {
		return nil, nil, 0, err
	}
	if configured.PrivateFixture != nil {
		registry, err := onboardingbroker.OpenAdmissionRegistry(ctx, vault, nil, configured.accountLimit())
		if err != nil {
			return nil, nil, 0, err
		}
		admissions, err := registry.Snapshot(ctx)
		if err != nil {
			return nil, nil, 0, err
		}
		for _, admission := range admissions {
			if !slices.Contains(seeds, admission) {
				return nil, nil, 0, errors.New("private fixture vault must contain only the configured synthetic mailboxes")
			}
		}
	}
	registry, err := onboardingbroker.OpenAdmissionRegistry(ctx, vault, seeds, configured.accountLimit())
	if err != nil {
		return nil, nil, 0, fmt.Errorf("open encrypted admission registry: %w", err)
	}
	var admissions []onboardingbroker.Admission
	if options.inbox != nil || options.mobile != nil || len(configured.MailboxReplacements) > 0 {
		admissions, err = registry.Snapshot(ctx)
		if err != nil {
			return nil, nil, 0, err
		}
	}
	replacements, err := mailboxReplacementAdmissions(configured, admissions)
	if err != nil {
		return nil, nil, 0, err
	}
	if len(replacements) > 0 && options.inbox == nil {
		return nil, nil, 0, errors.New("mailbox replacement requires Inbox login")
	}
	var moves map[string]onboardingbroker.Admission
	var verifyMove func(context.Context, onboardingbroker.Account) error
	if options.inbox != nil && configured.PrivateFixture == nil {
		moves, err = registry.MailboxMoves(ctx, admissions)
		if err != nil {
			return nil, nil, 0, err
		}
		verifyMove = func(ctx context.Context, a onboardingbroker.Account) error {
			return verifyMailboxReplacementPDS(ctx, a, resolver)
		}
	}
	if options.inbox != nil {
		names := make([]string, 0, len(admissions))
		for _, admission := range admissions {
			legacyID := configured.BrokerOrigin + admission.SteadyMetadataPath
			clientID, err := inboxClientID(legacyID)
			if err != nil {
				return nil, nil, 0, err
			}
			names = append(names, inboxClientKeyRecordName(clientID))
		}
		if err := options.inbox.prefetchClientKeys(ctx, names); err != nil {
			return nil, nil, 0, fmt.Errorf("read Inbox client keys: %w", err)
		}
		defer options.inbox.clearBootstrapClientKeys()
	}
	accounts, err := onboardingbroker.NewAccountDirectory(nil, configured.accountLimit())
	if err != nil {
		return nil, nil, 0, err
	}
	if options.inbox != nil {
		options.inbox.directory = accounts
	}
	var driver *onboardingbroker.ExactOAuthDriver
	var metadataOrigin string
	if configured.PrivateFixture != nil {
		metadataOrigin = configured.PrivateFixture.MetadataOrigin
		driver, err = onboardingbroker.NewPrivateFixtureOAuthDriver(configured.BrokerOrigin, metadataOrigin, configured.accountLimit())
	} else {
		driver, err = onboardingbroker.NewExactOAuthDriver(configured.BrokerOrigin, nil, configured.accountLimit())
	}
	if err != nil {
		return nil, nil, 0, err
	}
	authority, err := authorityv3.NewMultiplexerWithSubmissionTokens(authorityToken, options.submissionInboxToken, options.submissionRelayToken, nil, configured.accountLimit())
	if err != nil {
		return nil, nil, 0, fmt.Errorf("configure official-v3 authority routes: %w", err)
	}
	if options.mobile != nil {
		baseline := make([]onboardingbroker.Account, 0, len(admissions))
		for _, admission := range admissions {
			baseline = append(baseline, admission.Account)
		}
		options.mobile.attachCalendar(accounts, baseline, func(ctx context.Context, c calendarConfig, calendarVault *authvault.Store) (http.Handler, error) {
			return buildCalendarAccountHandler(ctx, configured.BrokerOrigin, c, calendarVault, calendarBuildOptions{signingKeys: resolver, repoKeys: resolver, mobile: options.mobile})
		})
	}
	preparer := &brokerAdmissionPreparer{
		inbox:        options.inbox,
		mobile:       options.mobile,
		brokerOrigin: configured.BrokerOrigin, vault: vault, resolver: resolver,
		network: options.network, proofTimeout: time.Duration(configured.ProofTimeoutSeconds) * time.Second,
		allowHTTP: options.allowHTTP, privateFixture: configured.PrivateFixture,
		previousSteadyMetadata: make(map[string][]oauth.ClientMetadata, len(replacements)),
	}
	// The old login still supplies groupware and its client metadata. Only the
	// replacement is in the mailbox directory and mail authority multiplexer.
	for _, admission := range admissions {
		_, moved := moves[admission.Account.DID]
		if _, replacing := replacements[admission.Account.DID]; !replacing && !moved {
			continue
		}
		original, _, _, err := preparer.prepareOAuth(ctx, admission)
		if err != nil && moved && ctx.Err() == nil {
			// A retired PDS must not prevent mail startup for everyone.
			log.Print("Spaces broker deferred groupware for a moved mailbox because its original login is unavailable")
			continue
		}
		if err != nil {
			return nil, nil, 0, fmt.Errorf("prepare groupware login for replaced mailbox: %w", err)
		}
		preparer.previousSteadyMetadata[admission.Account.DID] = []oauth.ClientMetadata{
			original.Steady.ClientMetadata(), *original.LegacySteadyMetadata,
		}
	}
	controller, err := onboardingbroker.NewAdmissionController(onboardingbroker.AdmissionControllerConfig{
		Registry: registry, Accounts: accounts, Preparer: preparer, Runtimes: driver, Authority: authority,
		MailboxReplacements: replacements, MailboxMoves: moves, VerifyMove: verifyMove,
	})
	if err != nil {
		return nil, nil, 0, err
	}
	if err := controller.ActivateAll(ctx); err != nil {
		return nil, nil, 0, fmt.Errorf("activate durable admissions: %w", err)
	}
	var admitter onboardingbroker.AccountAdmitter
	if configured.PrivateFixture == nil {
		admitter = controller
	}
	broker, err := onboardingbroker.New(onboardingbroker.Config{
		BrokerOrigin: configured.BrokerOrigin, RelayToken: relayToken, MetadataOrigin: metadataOrigin,
		ReturnURL: configured.ReturnURL, Directory: accounts, Admitter: admitter,
		TargetResolver: controller,
	}, vault, driver)
	if err != nil {
		return nil, nil, 0, err
	}
	return broker, authority, accounts.Count(), nil
}

var _ onboardingbroker.AdmissionPreparer = (*brokerAdmissionPreparer)(nil)
