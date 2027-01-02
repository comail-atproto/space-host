package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/filecleanup"
	"github.com/comail-atproto/space-host/internal/oauthcallbackrelay"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/securefile"
	"github.com/prometheus/client_golang/prometheus"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// parseBrokerFlags reads every mode flag. The parser prints nothing, so an
// unknown flag never echoes its text, and any leftover argument is refused
// before a mode can start.
func parseBrokerFlags(args []string) (map[string]string, bool) {
	flags := flag.NewFlagSet("comail-spaces-broker", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	for _, name := range []string{"config", "certificate-transition", "certificate-transition-check", "moved-pds-check", "moved-pds-dry-run"} {
		flags.String(name, "", "")
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return nil, false
	}
	set := map[string]string{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = f.Value.String() })
	return set, true
}

func main() {
	set, ok := parseBrokerFlags(os.Args[1:])
	if !ok {
		fmt.Fprintln(os.Stderr, "comail-spaces-broker: usage: --config PATH | --certificate-transition PLAN | --certificate-transition-check PLAN | --moved-pds-check PLAN | --moved-pds-dry-run PLAN")
		os.Exit(2)
	}
	_, moved := set["moved-pds-check"]
	if _, dryRun := set["moved-pds-dry-run"]; moved || dryRun {
		os.Exit(movedPDSMain(set))
	}
	configPath, transitionPath, transitionCheckPath := set["config"], set["certificate-transition"], set["certificate-transition-check"]
	if transitionPath != "" || transitionCheckPath != "" {
		planPath := transitionPath
		if planPath == "" {
			planPath = transitionCheckPath
		}
		if configPath != "" || (transitionPath != "" && transitionCheckPath != "") || !safeAbsolutePath(planPath) {
			fmt.Fprintln(os.Stderr, "comail-spaces-broker: certificate transition requires only an absolute plan path")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		var result certificateTransitionResult
		var err error
		if transitionCheckPath != "" {
			_, result, err = validateCertificateTransition(ctx, planPath)
		} else {
			result, err = runCertificateTransition(ctx, planPath)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "comail-spaces-broker:", err)
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			fmt.Fprintln(os.Stderr, "comail-spaces-broker: write transition receipt:", err)
			os.Exit(1)
		}
		return
	}
	if !safeAbsolutePath(configPath) {
		fmt.Fprintln(os.Stderr, "comail-spaces-broker: --config must be an absolute file path")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, configPath); err != nil {
		fmt.Fprintln(os.Stderr, "comail-spaces-broker:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, configPath string) error {
	configured, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	configureMemoryLimit()
	defer startWarmCache()()
	relayToken, err := readOwnerSecret(configured.RelayTokenFile)
	if err != nil {
		return fmt.Errorf("read relay bearer: %w", err)
	}
	var authorityToken string
	var submissionInboxToken, submissionRelayToken string
	if configured.AuthorityEnabled {
		authorityToken, err = readOwnerSecret(configured.AuthorityTokenFile)
		if err != nil {
			return fmt.Errorf("read authority bearer: %w", err)
		}
		if authorityToken == relayToken {
			return errors.New("authority and onboarding relay bearers must be distinct")
		}
		if configured.SubmissionInboxTokenFile != "" {
			submissionInboxToken, err = readOwnerSecret(configured.SubmissionInboxTokenFile)
			if err != nil {
				return fmt.Errorf("read Inbox submission bearer: %w", err)
			}
			submissionRelayToken, err = readOwnerSecret(configured.SubmissionRelayTokenFile)
			if err != nil {
				return fmt.Errorf("read Relay submission bearer: %w", err)
			}
			if !distinctSecrets(relayToken, authorityToken, submissionInboxToken, submissionRelayToken) {
				return errors.New("submission role bearers must be distinct from each other and runtime bearers")
			}
		}
	}
	var certificationRelay http.Handler
	var certificationToken string
	if configured.CertificationRelayEnabled {
		var readErr error
		certificationToken, readErr = readOwnerSecret(configured.CertificationRelayTokenFile)
		if readErr != nil {
			return fmt.Errorf("read certification relay bearer: %w", readErr)
		}
		if !distinctSecrets(relayToken, authorityToken, submissionInboxToken, submissionRelayToken, certificationToken) {
			return errors.New("certification relay bearer must be distinct from runtime bearers")
		}
		certificationRelay, err = oauthcallbackrelay.New(oauthcallbackrelay.Config{
			Origin: configured.BrokerOrigin, OperatorToken: certificationToken,
			TTL:        time.Duration(configured.CertificationRelayTTLSeconds) * time.Second,
			MaxPending: configured.CertificationRelayMaxPending,
		})
		if err != nil {
			return fmt.Errorf("configure certification callback relay: %w", err)
		}
	}
	vault, err := openOrCreateVault(configured.VaultFile, configured.VaultKeyFile)
	if err != nil {
		return fmt.Errorf("open encrypted OAuth vault: %w", err)
	}
	// Account locks keep an operator command and this broker from using one
	// session at once. Without them it is not safe to serve.
	releaseLocks, err := vault.PrepareAccountLocks()
	if err != nil {
		return fmt.Errorf("prepare the account lock directory next to the vault: %w", err)
	}
	defer releaseLocks()
	resolver, err := newBrokerResolver(configured)
	if err != nil {
		return err
	}
	inboxLogin, err := newInboxLoginRuntime(configured, vault, os.Getenv("COMAIL_INBOX_SHARED_OAUTH") == "1")
	if err != nil {
		return err
	}
	proofTimeout := time.Duration(configured.ProofTimeoutSeconds) * time.Second
	var broker http.Handler
	var authority http.Handler
	enabledAccounts := 0
	if configured.AuthorityEnabled {
		durableBroker, durableAuthority, count, configureErr := configureDurableAuthorityWithOptions(
			ctx, configured, relayToken, authorityToken, vault, resolver,
			durableAuthorityOptions{loadEvidence: loadAuthorityEvidence, inbox: inboxLogin,
				submissionInboxToken: submissionInboxToken, submissionRelayToken: submissionRelayToken},
		)
		if configureErr != nil {
			return configureErr
		}
		broker = durableBroker
		authority = durableAuthority
		enabledAccounts = count
	} else {
		accounts := make([]onboardingbroker.Account, 0, len(configured.Accounts))
		runtimes := make([]onboardingbroker.OAuthRuntime, 0, len(configured.Accounts))
		for _, item := range configured.Accounts {
			account := onboardingbroker.Account{
				DID: item.DID, Handle: item.Handle, PDSOrigin: item.PDSOrigin, SpaceKey: item.SpaceKey, GroupMail: item.GroupMail,
			}
			admission := onboardingbroker.Admission{
				Account: account, ProvisioningMetadataPath: item.ProvisioningMetadataPath,
				SteadyMetadataPath: item.SteadyMetadataPath,
			}
			runtime, err := prepareOAuthOnlyRuntime(configured.BrokerOrigin, proofTimeout, vault, resolver, admission)
			if err != nil {
				return err
			}
			accounts = append(accounts, account)
			runtimes = append(runtimes, runtime)
		}
		driver, err := onboardingbroker.NewExactOAuthDriver(configured.BrokerOrigin, runtimes, configured.accountLimit())
		if err != nil {
			return err
		}
		brokerConfig := onboardingbroker.Config{AccountLimit: configured.accountLimit(),
			BrokerOrigin: configured.BrokerOrigin, RelayToken: relayToken,
			ReturnURL: configured.ReturnURL, Accounts: accounts,
		}
		if configured.AllowEmptyAccounts {
			brokerConfig.Directory, err = onboardingbroker.NewAccountDirectory(nil, configured.accountLimit())
			if err != nil {
				return err
			}
		}
		configuredBroker, err := onboardingbroker.New(brokerConfig, vault, driver)
		if err != nil {
			return err
		}
		broker = configuredBroker
		enabledAccounts = len(accounts)
	}

	listener, err := net.Listen("tcp4", configured.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	onboarding, _ := broker.(*onboardingbroker.Handler)
	if onboarding != nil {
		go retryDeferredAccounts(ctx, onboarding)
	}
	var calendarHandler http.Handler
	if configured.Calendar != nil {
		offer := *configured.Calendar
		if offer.PerAccount {
			if onboarding == nil {
				return errors.New("account calendar Spaces directory is unavailable")
			}
			runtime := newCalendarAccountsRuntime(configured.BrokerOrigin, offer, onboarding.AccountDirectory(), nil,
				func(ctx context.Context, account calendarConfig, calendarVault *authvault.Store) (http.Handler, error) {
					return buildCalendarAccountHandler(ctx, configured.BrokerOrigin, account, calendarVault, calendarBuildOptions{signingKeys: resolver, repoKeys: resolver, inbox: inboxLogin, privateFixture: configured.PrivateFixture})
				})
			defer runtime.Close()
			runtime.inboxLogin = inboxLogin != nil
			if err := runtime.Initialize(ctx); err != nil {
				// Calendar bootstrap failure must not stop mailbox login.
				fmt.Fprintln(os.Stderr, "calendar target checkpoint unavailable; calendar requests will retry")
			}
			calendarHandler = runtime
		} else {
			runtime := newCalendarRuntime(configured.BrokerOrigin, &offer,
				func() (string, error) { return readOwnerSecret(offer.OwnerTokenFile) },
				func(ctx context.Context, token string) (http.Handler, func(), error) {
					return buildCalendarHandler(ctx, configured.BrokerOrigin, offer, token, []string{relayToken, authorityToken, certificationToken}, calendarBuildOptions{signingKeys: resolver, repoKeys: resolver})
				})
			defer runtime.Close()
			calendarHandler = runtime
		}
	}
	var contactsHandler http.Handler
	if configured.Contacts != nil {
		if configured.Contacts.PerAccount {
			if onboarding == nil {
				return errors.New("account contacts Spaces directory is unavailable")
			}
			runtime := newContactsAccountsRuntime(configured.BrokerOrigin, *configured.Contacts, onboarding.AccountDirectory(), contactBuildOptions{signingKeys: resolver, repoKeys: resolver, inbox: inboxLogin, privateFixture: configured.PrivateFixture})
			defer runtime.Close()
			contactsHandler = runtime
		} else {
			contactsConfig := *configured.Contacts
			runtime := newContactsRuntime(configured.BrokerOrigin, &contactsConfig, func(ctx context.Context) (*contactapi.PersonalContacts, func(), error) {
				return buildContactsAuthority(ctx, configured.BrokerOrigin, contactsConfig, contactBuildOptions{signingKeys: resolver, repoKeys: resolver})
			})
			if contactsConfig.ReturnURL != "" {
				runtime = newContactsConsentRuntime(configured.BrokerOrigin, &contactsConfig, contactBuildOptions{signingKeys: resolver, repoKeys: resolver})
			}
			defer runtime.Close()
			contactsHandler = runtime
		}
	}
	var filesHandler http.Handler
	if configured.Files != nil {
		if configured.Files.PerAccount {
			if onboarding == nil {
				return errors.New("account files Spaces directory is unavailable")
			}
			options := contactBuildOptions{signingKeys: resolver, repoKeys: resolver, inbox: inboxLogin, privateFixture: configured.PrivateFixture}
			if path := configured.Files.CleanupLedgerFile; path != "" {
				// The report must never stop members from using Files.
				if ledger, err := filecleanup.Open(ctx, path); err != nil {
					log.Print("files cleanup report is off: its ledger did not open")
				} else {
					defer func() { _ = ledger.Close() }()
					options.cleanup = ledger
				}
			}
			runtime := newFilesAccountsRuntime(configured.BrokerOrigin, *configured.Files, onboarding.AccountDirectory(), options)
			defer runtime.Close()
			dropbat, closeDropbat := newDropbatAccountsRuntime(configured.BrokerOrigin, *configured.Files, onboarding.AccountDirectory(), options)
			defer closeDropbat()
			atdrive, closeAtdrive := newAtdriveAccountsRuntime(configured.BrokerOrigin, *configured.Files, onboarding.AccountDirectory(), options)
			defer closeAtdrive()
			settings := newSettingsAccountsRuntime(configured.BrokerOrigin, *configured.Files, onboarding.AccountDirectory(), options)
			defer settings.Close()
			atmosphereMail, closeAtmosphereMail := newAtmosphereMailAccountsRuntime(configured.BrokerOrigin, *configured.Files, onboarding.AccountDirectory(), options)
			defer closeAtmosphereMail()
			filesHandler = withFilesNeighbors(runtime, dropbat, atdrive, settings, atmosphereMail)
		} else {
			runtime := newFilesRuntime(configured.BrokerOrigin, configured.Files, contactBuildOptions{signingKeys: resolver, repoKeys: resolver})
			defer runtime.Close()
			filesHandler = runtime
		}
	}
	writeTimeout := 45 * time.Second
	if proofTimeout+15*time.Second > writeTimeout {
		writeTimeout = proofTimeout + 15*time.Second
	}
	var atmailHandler http.Handler
	if configured.Atmail != nil {
		if onboarding == nil || inboxLogin == nil {
			return errors.New("account Atmail Spaces directory is unavailable")
		}
		runtime := newAtmailAccountsRuntime(configured.BrokerOrigin, *configured.Atmail, onboarding.AccountDirectory(), contactBuildOptions{signingKeys: resolver, repoKeys: resolver, inbox: inboxLogin})
		defer runtime.Close()
		atmailHandler = runtime
	}
	metrics := prometheus.NewRegistry()
	root := newObservedRootHandler(metrics, broker, authority, certificationRelay, calendarHandler, contactsHandler, filesHandler, atmailHandler)
	root, err = startSpaceSync(ctx, root, authority, authorityToken, metrics)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler: inboxLogin.serveSharedOAuthMetadata(root), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 45 * time.Second, WriteTimeout: writeTimeout,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 * 1024,
	}
	// A refresh that is cut off here would sign its member out. Runs after the
	// server has stopped and before the runtimes above close their vaults.
	defer func() {
		waitCtx, cancel := context.WithTimeout(context.Background(), oauthclient.RefreshStopLimit)
		defer cancel()
		if oauthclient.WaitForRefreshes(waitCtx) != nil {
			log.Print("Spaces broker stopped while a token refresh was still running")
		}
	}()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	fmt.Printf("Comail Spaces onboarding broker ready: enabled_accounts=%d authority_endpoint_enabled=%t certification_relay_enabled=%t authority_activation=false\n", enabledAccounts, configured.AuthorityEnabled, configured.CertificationRelayEnabled)
	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Duration(configured.ShutdownSeconds)*time.Second)
		defer cancel()
		err := server.Shutdown(shutdownCtx)
		if err != nil {
			// End the requests that are left, so that they start no new refresh.
			_ = server.Close()
		}
		return err
	}
}

// retryDeferredAccounts tries the accounts that startup left out every few
// minutes, which is about how soon a mail sender tries again.
func retryDeferredAccounts(ctx context.Context, onboarding *onboardingbroker.Handler) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			onboarding.RetryDeferredAccounts(ctx)
		}
	}
}

func openOrCreateVault(vaultPath, keyPath string) (*authvault.Store, error) {
	_, vaultErr := os.Lstat(vaultPath)
	_, keyErr := os.Lstat(keyPath)
	vaultMissing := errors.Is(vaultErr, os.ErrNotExist)
	keyMissing := errors.Is(keyErr, os.ErrNotExist)
	switch {
	case vaultMissing && keyMissing:
		return authvault.Create(vaultPath, keyPath)
	case vaultErr == nil && keyErr == nil:
		return authvault.Open(vaultPath, keyPath)
	case vaultErr != nil && !vaultMissing:
		return nil, fmt.Errorf("inspect OAuth vault: %w", vaultErr)
	case keyErr != nil && !keyMissing:
		return nil, fmt.Errorf("inspect OAuth vault key: %w", keyErr)
	default:
		return nil, errors.New("OAuth vault and key must either both exist or both be absent")
	}
}

func newRootHandler(broker, authority, certificationRelay, calendar, contacts, files http.Handler, atmail ...http.Handler) http.Handler {
	root := http.NewServeMux()
	releaseIdentity := os.Getenv("COMAIL_RELEASE_IDENTITY")
	root.HandleFunc("GET /healthz", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		response.Header().Set("Content-Type", "application/json")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		if releaseIdentity != "" {
			response.Header().Set("X-Comail-App-Release", releaseIdentity)
		}
		_, _ = io.WriteString(response, `{"ok":true}`)
	})
	if authority != nil {
		root.Handle("/authority/", http.StripPrefix("/authority", authority))
	}
	if certificationRelay != nil {
		root.Handle("/certification/", certificationRelay)
	}
	if calendar != nil {
		root.Handle("/calendar/", calendar)
		root.Handle("/oauth/calendar/", calendar)
	}
	if contacts != nil {
		root.Handle("/contacts/", contacts)
		root.Handle("/oauth/contacts/", contacts)
	}
	if files != nil {
		root.Handle("/files/", files)
		root.Handle("/oauth/files/", files)
		root.Handle("/oauth/dropbat/", files)
		root.Handle("/oauth/atdrive/", files)
	}
	if len(atmail) > 0 && atmail[0] != nil {
		root.Handle("/atmail/", atmail[0])
	}
	root.Handle("/", broker)
	return root
}

func distinctSecrets(values ...string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func readOwnerSecret(path string) (string, error) {
	data, err := securefile.Read(path, 4096)
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(string(data), "\n")
	if len(value) < 24 || len(value) > 1024 || strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n\x00") {
		return "", errors.New("secret must be one bounded non-whitespace value")
	}
	return value, nil
}
