package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3cert"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/memory"
	"github.com/comail-atproto/space-host/internal/migrate"
	"github.com/comail-atproto/space-host/internal/oauthcallbackrelay"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/projection"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/securefile"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceproof"
	"github.com/comail-atproto/space-host/internal/sqliteimport"
	"github.com/comail-atproto/space-host/internal/synthetic"
	"github.com/comail-atproto/space-host/internal/vandelayimport"
)

const syntheticDID = "did:plc:comailpdslabsynthetic"
const officialPLCOrigin = "https://plc.directory"

type proofEvidence struct {
	Version    int               `json:"version"`
	Synthetic  bool              `json:"synthetic"`
	Generated  string            `json:"generatedAt"`
	Migration  migrate.Report    `json:"migration"`
	Projection projection.Report `json:"projection"`
	Passed     bool              `json:"passed"`
}

type oauthCallbackGate struct {
	state atomic.Uint32
}

func (g *oauthCallbackGate) begin() bool {
	return g.state.CompareAndSwap(0, 1)
}

func (g *oauthCallbackGate) finish(err error) {
	if errors.Is(err, oauthclient.ErrInvalidCallback) {
		g.state.CompareAndSwap(1, 0)
		return
	}
	g.state.Store(2)
}

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "comail-pds-lab:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	switch args[0] {
	case "inspect":
		return runInspect(ctx, args[1:])
	case "dry-run":
		return runDryRun(ctx, args[1:])
	case "inspect-vandelay":
		return runInspectVandelay(ctx, args[1:])
	case "dry-run-vandelay":
		return runDryRunVandelay(ctx, args[1:])
	case "prove-vandelay":
		return runProveVandelay(ctx, args[1:])
	case "certify-official-v3-hosted":
		return runCertifyOfficialV3Hosted(ctx, args[1:])
	case "synthetic-proof":
		return runSyntheticProof(ctx, args[1:])
	case "vault-init":
		return runVaultInit(args[1:])
	case "oauth-login":
		return runOAuthLogin(ctx, args[1:])
	case "oauth-provision":
		return runOAuthProvision(ctx, args[1:])
	case "oauth-credential-proof":
		return runOAuthCredentialProof(ctx, args[1:])
	case "oauth-revoke":
		return runOAuthRevoke(ctx, args[1:])
	case "help", "-h", "--help":
		fmt.Print(usage())
		return nil
	default:
		return usageError()
	}
}

type officialV3CertificationOptions struct {
	Commit        bool
	Disposable    bool
	DID           string
	Handle        string
	Origin        string
	RunID         string
	WorkDir       string
	VaultPath     string
	KeyPath       string
	SessionIDPath string
	ClientID      string
	CallbackURL   string
	Timeout       time.Duration
}

func runCertifyOfficialV3Hosted(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("certify-official-v3-hosted", flag.ContinueOnError)
	var options officialV3CertificationOptions
	flags.BoolVar(&options.Commit, "commit", false, "perform the destructive synthetic hosted challenge")
	flags.BoolVar(&options.Disposable, "disposable", false, "confirm this is a fresh disposable certification space")
	flags.StringVar(&options.DID, "did", "", "exact member DID that owns the disposable certification space")
	flags.StringVar(&options.Handle, "handle", "", "optional exact handle for the member that owns the disposable space")
	flags.StringVar(&options.Origin, "origin", "", "exact HTTPS origin of the Spaces-capable PDS being certified")
	flags.StringVar(&options.RunID, "run-id", "", "unique lowercase certification run ID")
	flags.StringVar(&options.WorkDir, "work-dir", "", "new absolute evidence/projection directory")
	flags.StringVar(&options.VaultPath, "vault", "", "absolute encrypted steady OAuth vault")
	flags.StringVar(&options.KeyPath, "key", "", "absolute owner-only OAuth vault key")
	flags.StringVar(&options.SessionIDPath, "session-id-file", "", "absolute owner-only opaque steady-session handle")
	flags.StringVar(&options.ClientID, "client-id", "", "exact public HTTPS OAuth client metadata URL")
	flags.StringVar(&options.CallbackURL, "callback-url", "http://127.0.0.1:49153/oauth/callback", "exact loopback callback used to mint the session")
	flags.DurationVar(&options.Timeout, "timeout", 30*time.Minute, "maximum hosted certification duration")
	if err := flags.Parse(args); err != nil {
		return err
	}
	config, err := officialV3CertificationConfig(options)
	if err != nil {
		return err
	}
	factory, err := authorityv3cert.NewOfficialFactory(config, authorityv3cert.OfficialFactoryOptions{
		Handle: options.Handle, ClientID: options.ClientID, CallbackURL: options.CallbackURL,
		VaultPath: options.VaultPath, KeyPath: options.KeyPath, SessionIDPath: options.SessionIDPath,
	})
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	result, err := authorityv3cert.Run(runCtx, config, factory)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{
		"version": 1, "passed": true, "synthetic": true,
		"hostedBehaviorEpoch": config.Epoch, "evidencePath": result.EvidencePath,
		"evidenceSha256": result.EvidenceSHA256, "remoteTokensRevoked": true,
		"encryptedLocalSessionDeleted": true, "activationAttempted": false,
	})
}

func officialV3CertificationConfig(options officialV3CertificationOptions) (authorityv3cert.Config, error) {
	if !options.Commit || !options.Disposable {
		return authorityv3cert.Config{}, errors.New("certify-official-v3-hosted requires both --commit and --disposable")
	}
	if options.Timeout <= 0 || options.Timeout > time.Hour {
		return authorityv3cert.Config{}, errors.New("certify-official-v3-hosted timeout must be positive and no more than one hour")
	}
	spaceKey := "comail-cert-v3-" + options.RunID
	config := authorityv3cert.Config{
		ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch,
		Epoch:      officialspaces.PinnedEpoch, Origin: options.Origin,
		SchemaSetSHA256:             officialspaces.PinnedSchemaSetSHA256,
		ApplicationValidationSHA256: mailboxstate.OfficialApplicationValidationSHA256,
		RunID:                       options.RunID, SpaceKey: spaceKey, RepoDID: options.DID,
		SpaceURI: "at://" + options.DID + "/space/email.atmos.mailbox/" + spaceKey,
		Audience: options.Origin, WorkDir: options.WorkDir,
		Disposable: true,
	}
	// NewOfficialFactory performs the complete target/path/handle validation;
	// return the config here so tests can assert the non-selectable pins.
	if _, err := authorityv3cert.NewOfficialFactory(config, authorityv3cert.OfficialFactoryOptions{
		Handle: options.Handle, ClientID: options.ClientID, CallbackURL: options.CallbackURL,
		VaultPath: options.VaultPath, KeyPath: options.KeyPath, SessionIDPath: options.SessionIDPath,
	}); err != nil {
		return authorityv3cert.Config{}, err
	}
	return config, nil
}

func runProveVandelay(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("prove-vandelay", flag.ContinueOnError)
	archivePath := flags.String("archive", "", "absolute path to a closed Vandelay archive")
	did := flags.String("did", "", "exact mailbox DID")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	workDir := flags.String("work-dir", "", "new absolute directory for proof artifacts")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !filepath.IsAbs(*workDir) || *workDir == string(filepath.Separator) {
		return errors.New("prove-vandelay requires a new absolute --work-dir")
	}
	if err := os.Mkdir(*workDir, 0o700); err != nil {
		return fmt.Errorf("create proof directory: %w", err)
	}
	snapshot, err := vandelayimport.Open(*archivePath)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	repo := memory.NewBackend().OwnerSession(*did)
	migration, err := migrate.Run(ctx, snapshot, repo, migrate.Options{RecipientDID: *did, SpaceKey: *spaceKey, Commit: true})
	if err != nil {
		return err
	}
	projectionReport, err := projection.Rebuild(ctx, repo, migration.Target, filepath.Join(*workDir, "rebuilt-projection.sqlite"))
	if err != nil {
		return err
	}
	evidence := proofEvidence{Version: 1, Synthetic: false, Generated: time.Now().UTC().Format(time.RFC3339), Migration: migration, Projection: projectionReport, Passed: migration.Verification.Passed() && projectionReport.Passed()}
	if err := writeExclusiveJSON(filepath.Join(*workDir, "evidence.json"), evidence); err != nil {
		return err
	}
	if !evidence.Passed {
		return errors.New("Vandelay proof did not pass")
	}
	return printJSON(evidence)
}

func runInspectVandelay(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("inspect-vandelay", flag.ContinueOnError)
	archivePath := flags.String("archive", "", "absolute path to a closed Vandelay archive")
	did := flags.String("did", "", "exact mailbox DID")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	snapshot, err := vandelayimport.Open(*archivePath)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	inventory, err := snapshot.Inspect(ctx, *did, *spaceKey)
	if err != nil {
		return err
	}
	return printJSON(inventory)
}

func runDryRunVandelay(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("dry-run-vandelay", flag.ContinueOnError)
	archivePath := flags.String("archive", "", "absolute path to a closed Vandelay archive")
	did := flags.String("did", "", "exact mailbox DID")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	evidence := flags.String("evidence", "", "create-only path for redacted JSON evidence")
	if err := flags.Parse(args); err != nil {
		return err
	}
	snapshot, err := vandelayimport.Open(*archivePath)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	repo := memory.NewBackend().OwnerSession(*did)
	report, err := migrate.Run(ctx, snapshot, repo, migrate.Options{RecipientDID: *did, SpaceKey: *spaceKey})
	if err != nil {
		return err
	}
	if *evidence != "" {
		if err := migrate.WriteReport(*evidence, report); err != nil {
			return err
		}
	}
	return printJSON(report)
}

func runInspect(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("inspect", flag.ContinueOnError)
	snapshotPath := flags.String("snapshot", "", "absolute path to a consistent SQLite snapshot")
	did := flags.String("did", "", "exact mailbox DID")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	if err := flags.Parse(args); err != nil {
		return err
	}
	snapshot, err := sqliteimport.Open(*snapshotPath)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	inventory, err := snapshot.Inspect(ctx, *did, *spaceKey)
	if err != nil {
		return err
	}
	return printJSON(inventory)
}

func runDryRun(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("dry-run", flag.ContinueOnError)
	snapshotPath := flags.String("snapshot", "", "absolute path to a consistent SQLite snapshot")
	did := flags.String("did", "", "exact mailbox DID")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	evidence := flags.String("evidence", "", "create-only path for redacted JSON evidence")
	if err := flags.Parse(args); err != nil {
		return err
	}
	snapshot, err := sqliteimport.Open(*snapshotPath)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	repo := memory.NewBackend().OwnerSession(*did)
	report, err := migrate.Run(ctx, snapshot, repo, migrate.Options{RecipientDID: *did, SpaceKey: *spaceKey})
	if err != nil {
		return err
	}
	if *evidence != "" {
		if err := migrate.WriteReport(*evidence, report); err != nil {
			return err
		}
	}
	return printJSON(report)
}

func runSyntheticProof(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("synthetic-proof", flag.ContinueOnError)
	workDir := flags.String("work-dir", "", "new absolute directory for disposable proof artifacts")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !filepath.IsAbs(*workDir) || *workDir == string(filepath.Separator) {
		return errors.New("synthetic-proof requires a new absolute --work-dir")
	}
	if err := os.Mkdir(*workDir, 0o700); err != nil {
		return fmt.Errorf("create proof directory: %w", err)
	}
	snapshotPath := filepath.Join(*workDir, "synthetic-source.sqlite")
	if err := synthetic.CreateSnapshot(snapshotPath, syntheticDID, "primary"); err != nil {
		return err
	}
	snapshot, err := sqliteimport.Open(snapshotPath)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	repo := memory.NewBackend().OwnerSession(syntheticDID)
	migration, err := migrate.Run(ctx, snapshot, repo, migrate.Options{RecipientDID: syntheticDID, SpaceKey: "primary", Commit: true})
	if err != nil {
		return err
	}
	projectionReport, err := projection.Rebuild(ctx, repo, migration.Target, filepath.Join(*workDir, "rebuilt-projection.sqlite"))
	if err != nil {
		return err
	}
	evidence := proofEvidence{
		Version: 1, Synthetic: true, Generated: time.Now().UTC().Format(time.RFC3339),
		Migration: migration, Projection: projectionReport,
		Passed: migration.Verification.Passed() && projectionReport.Passed(),
	}
	if err := writeExclusiveJSON(filepath.Join(*workDir, "evidence.json"), evidence); err != nil {
		return err
	}
	if !evidence.Passed {
		return errors.New("synthetic proof did not pass")
	}
	return printJSON(evidence)
}

func runVaultInit(args []string) error {
	flags := flag.NewFlagSet("vault-init", flag.ContinueOnError)
	vaultPath := flags.String("vault", "", "absolute encrypted vault path")
	keyPath := flags.String("key", "", "absolute vault key path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	_, err := authvault.Create(*vaultPath, *keyPath)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"version": 1, "initialized": true})
}

func runOAuthLogin(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("oauth-login", flag.ContinueOnError)
	vaultPath := flags.String("vault", "", "absolute encrypted vault path")
	keyPath := flags.String("key", "", "absolute vault key path")
	did := flags.String("did", "", "exact account DID")
	handle := flags.String("handle", "", "optional exact account handle")
	origin := flags.String("origin", "", "exact Spaces PDS HTTPS origin")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	clientID := flags.String("client-id", "", "exact public HTTPS OAuth client metadata URL")
	callbackURL := flags.String("callback-url", "http://127.0.0.1:49153/oauth/callback", "exact loopback OAuth callback")
	relayTokenFile := flags.String("callback-relay-token-file", "", "absolute owner-only callback relay bearer file")
	sessionIDPath := flags.String("session-id-file", "", "new absolute owner-only session-handle file")
	timeout := flags.Duration("timeout", 5*time.Minute, "maximum time to wait for browser callback")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *sessionIDPath != "" {
		if err := validateNewPrivateOutput(*sessionIDPath); err != nil {
			return err
		}
	}
	vault, err := authvault.Open(*vaultPath, *keyPath)
	if err != nil {
		return err
	}
	manager, err := oauthclient.New(oauthclient.Config{
		DID: *did, Handle: *handle, Origin: *origin, CallbackURL: *callbackURL, ClientID: *clientID, SpaceKey: *spaceKey,
	}, vault)
	if err != nil {
		return err
	}
	relay, err := newOperatorCallbackRelay(oauthcallbackrelay.SteadyProfile, *clientID, *callbackURL, *relayTokenFile)
	if err != nil {
		return err
	}
	if relay != nil {
		waitCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		started, err := manager.StartDetailed(waitCtx)
		if err != nil {
			return err
		}
		if err := relay.Register(waitCtx, oauthcallbackrelay.SteadyProfile, started.State); err != nil {
			return err
		}
		if err := printJSON(map[string]any{
			"version": 1, "authorizationUrl": started.AuthorizationURL,
			"next": "Open this URL in a browser and approve the exact mailbox-space grant.",
		}); err != nil {
			return err
		}
		values, err := relay.Wait(waitCtx, oauthcallbackrelay.SteadyProfile, started.State)
		if err != nil {
			return err
		}
		session, err := manager.Finish(waitCtx, values)
		if err != nil {
			return err
		}
		return finishOAuthLogin(manager, *did, *sessionIDPath, session.Data.SessionID)
	}
	callback, err := url.Parse(*callbackURL)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", callback.Host)
	if err != nil {
		return fmt.Errorf("listen for OAuth callback: %w", err)
	}
	defer listener.Close()
	type loginResult struct {
		sessionID string
		err       error
	}
	result := make(chan loginResult, 1)
	var callbackGate oauthCallbackGate
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodGet || request.URL.Path != callback.Path {
				http.NotFound(w, request)
				return
			}
			if !callbackGate.begin() {
				http.Error(w, "OAuth callback already completed", http.StatusConflict)
				return
			}
			session, finishErr := manager.Finish(request.Context(), request.URL.Query())
			callbackGate.finish(finishErr)
			if finishErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				if errors.Is(finishErr, oauthclient.ErrInvalidCallback) {
					_, _ = w.Write([]byte("Comail PDS lab rejected an invalid OAuth callback. The listener is still waiting.\n"))
					return
				}
				_, _ = w.Write([]byte("Comail PDS lab rejected this OAuth session. You may close this tab.\n"))
				result <- loginResult{err: finishErr}
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("Comail PDS lab OAuth complete. You may close this tab.\n"))
			result <- loginResult{sessionID: session.Data.SessionID}
		}),
	}
	serveErr := make(chan error, 1)
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()
	authorizeURL, err := manager.Start(ctx)
	if err != nil {
		_ = server.Close()
		return err
	}
	if err := printJSON(map[string]any{
		"version": 1, "authorizationUrl": authorizeURL,
		"next": "Open this URL in a browser and approve the exact mailbox-space grant.",
	}); err != nil {
		_ = server.Close()
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	select {
	case got := <-result:
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
		if got.err != nil {
			return got.err
		}
		return finishOAuthLogin(manager, *did, *sessionIDPath, got.sessionID)
	case err := <-serveErr:
		return err
	case <-waitCtx.Done():
		_ = server.Close()
		return fmt.Errorf("OAuth callback wait ended: %w", waitCtx.Err())
	}
}

func runOAuthProvision(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("oauth-provision", flag.ContinueOnError)
	vaultPath := flags.String("vault", "", "absolute encrypted vault path")
	keyPath := flags.String("key", "", "absolute vault key path")
	did := flags.String("did", "", "exact account DID")
	handle := flags.String("handle", "", "optional exact account handle")
	origin := flags.String("origin", "", "exact Spaces PDS HTTPS origin")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	clientID := flags.String("client-id", "", "exact public HTTPS OAuth client metadata URL")
	callbackURL := flags.String("callback-url", "http://127.0.0.1:49153/oauth/callback", "exact loopback OAuth callback")
	relayTokenFile := flags.String("callback-relay-token-file", "", "absolute owner-only callback relay bearer file")
	timeout := flags.Duration("timeout", 5*time.Minute, "maximum time to wait for browser callback")
	if err := flags.Parse(args); err != nil {
		return err
	}
	vault, err := authvault.Open(*vaultPath, *keyPath)
	if err != nil {
		return err
	}
	provisioner, err := oauthclient.NewProvisioner(oauthclient.Config{
		DID: *did, Handle: *handle, Origin: *origin, CallbackURL: *callbackURL, ClientID: *clientID, SpaceKey: *spaceKey,
	}, vault)
	if err != nil {
		return err
	}
	relay, err := newOperatorCallbackRelay(oauthcallbackrelay.ProvisioningProfile, *clientID, *callbackURL, *relayTokenFile)
	if err != nil {
		return err
	}
	if relay != nil {
		waitCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		started, err := provisioner.StartDetailed(waitCtx)
		if err != nil {
			return err
		}
		if err := relay.Register(waitCtx, oauthcallbackrelay.ProvisioningProfile, started.State); err != nil {
			return err
		}
		if err := printJSON(map[string]any{
			"version": 1, "authorizationUrl": started.AuthorizationURL,
			"next": "Open this URL in a browser and approve the exact one-time mailbox-space creation grant.",
		}); err != nil {
			return err
		}
		values, err := relay.Wait(waitCtx, oauthcallbackrelay.ProvisioningProfile, started.State)
		if err != nil {
			return err
		}
		provisioned, err := provisioner.Finish(waitCtx, values)
		if err != nil {
			return err
		}
		return printOAuthProvisionResult(*did, provisioned.SpaceURI, provisioned.Created)
	}
	callback, err := url.Parse(*callbackURL)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", callback.Host)
	if err != nil {
		return fmt.Errorf("listen for OAuth callback: %w", err)
	}
	defer listener.Close()
	type provisionResult struct {
		spaceURI string
		created  bool
		err      error
	}
	result := make(chan provisionResult, 1)
	var callbackGate oauthCallbackGate
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodGet || request.URL.Path != callback.Path {
				http.NotFound(w, request)
				return
			}
			if !callbackGate.begin() {
				http.Error(w, "OAuth callback already completed", http.StatusConflict)
				return
			}
			provisioned, finishErr := provisioner.Finish(request.Context(), request.URL.Query())
			callbackGate.finish(finishErr)
			if finishErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				if errors.Is(finishErr, oauthclient.ErrInvalidCallback) {
					_, _ = w.Write([]byte("Comail rejected an invalid OAuth callback. The listener is still waiting.\n"))
					return
				}
				_, _ = w.Write([]byte("Comail rejected provisioning and attempted one-time OAuth cleanup. You may close this tab.\n"))
				result <- provisionResult{err: finishErr}
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("Comail mailbox space provisioned and one-time OAuth cleaned up. You may close this tab.\n"))
			result <- provisionResult{spaceURI: provisioned.SpaceURI, created: provisioned.Created}
		}),
	}
	serveErr := make(chan error, 1)
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()
	authorizeURL, err := provisioner.Start(ctx)
	if err != nil {
		_ = server.Close()
		return err
	}
	if err := printJSON(map[string]any{
		"version": 1, "authorizationUrl": authorizeURL,
		"next": "Open this URL in a browser and approve the exact one-time mailbox-space creation grant.",
	}); err != nil {
		_ = server.Close()
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	select {
	case got := <-result:
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
		if got.err != nil {
			return got.err
		}
		return printOAuthProvisionResult(*did, got.spaceURI, got.created)
	case err := <-serveErr:
		return err
	case <-waitCtx.Done():
		_ = server.Close()
		return fmt.Errorf("OAuth callback wait ended: %w", waitCtx.Err())
	}
}

func newOperatorCallbackRelay(profile oauthcallbackrelay.Profile, clientID, callbackURL, tokenFile string) (*oauthcallbackrelay.OperatorClient, error) {
	if clientID == "" && tokenFile == "" {
		return nil, nil
	}
	if clientID == "" || tokenFile == "" || !filepath.IsAbs(tokenFile) || filepath.Clean(tokenFile) != tokenFile {
		return nil, errors.New("public OAuth callback relay requires --client-id and an absolute --callback-relay-token-file")
	}
	var metadataPath, callbackPath string
	switch profile {
	case oauthcallbackrelay.ProvisioningProfile:
		metadataPath, callbackPath = oauthcallbackrelay.ProvisioningMetadataPath, oauthcallbackrelay.ProvisioningCallbackPath
	case oauthcallbackrelay.SteadyProfile:
		metadataPath, callbackPath = oauthcallbackrelay.SteadyMetadataPath, oauthcallbackrelay.SteadyCallbackPath
	default:
		return nil, errors.New("unsupported public OAuth callback relay profile")
	}
	parsed, err := url.Parse(clientID)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.Port() != "" || parsed.User != nil ||
		parsed.Opaque != "" || parsed.RawPath != "" || parsed.Fragment != "" || parsed.ForceQuery || strings.ToLower(parsed.Hostname()) != parsed.Hostname() {
		return nil, errors.New("public OAuth client ID must be an exact clean HTTPS relay URL")
	}
	origin := parsed.Scheme + "://" + parsed.Host
	if parsed.RawQuery != "" {
		if _, _, err := oauthclient.ParseMetadataTarget(parsed.RawQuery); err != nil {
			return nil, err
		}
	}
	if parsed.Path != metadataPath || callbackURL != origin+callbackPath {
		return nil, errors.New("public OAuth client ID and callback must be the exact profile relay pair")
	}
	tokenBytes, err := securefile.Read(tokenFile, 4097)
	if err != nil {
		return nil, errors.New("read owner-only callback relay bearer")
	}
	defer clear(tokenBytes)
	if len(tokenBytes) > 0 && tokenBytes[len(tokenBytes)-1] == '\n' {
		tokenBytes = tokenBytes[:len(tokenBytes)-1]
	}
	token := string(tokenBytes)
	if strings.ContainsAny(token, " \t\r\n\x00") {
		return nil, errors.New("callback relay bearer is invalid")
	}
	return oauthcallbackrelay.NewOperatorClient(oauthcallbackrelay.OperatorClientConfig{
		Origin: origin, Token: token, PollInterval: 500 * time.Millisecond,
	})
}

func finishOAuthLogin(manager *oauthclient.Manager, did, sessionIDPath, sessionID string) error {
	if sessionIDPath != "" {
		if err := writeExclusiveBytes(sessionIDPath, []byte(sessionID+"\n")); err != nil {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			cleanupErr := manager.RevokeAndDelete(cleanupCtx, sessionID)
			cleanupCancel()
			return errors.Join(errors.New("persist owner-only OAuth session handle"), err, cleanupErr)
		}
		return printJSON(map[string]any{
			"version": 1, "authenticated": true, "did": did,
			"sessionIdStored": true, "sessionIdPath": sessionIDPath,
		})
	}
	return printJSON(map[string]any{"version": 1, "authenticated": true, "did": did, "sessionId": sessionID})
}

func printOAuthProvisionResult(did, spaceURI string, created bool) error {
	return printJSON(map[string]any{
		"version": 1, "provisioned": true, "did": did, "spaceUri": spaceURI,
		"created": created, "oneTimeSessionRevokedAndDeleted": true,
	})
}

func runOAuthCredentialProof(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("oauth-credential-proof", flag.ContinueOnError)
	vaultPath := flags.String("vault", "", "absolute encrypted vault path")
	keyPath := flags.String("key", "", "absolute vault key path")
	did := flags.String("did", "", "exact account DID")
	handle := flags.String("handle", "", "optional exact account handle")
	origin := flags.String("origin", "", "exact Spaces PDS HTTPS origin")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	sessionID := flags.String("session-id", "", "encrypted steady OAuth session ID")
	clientID := flags.String("client-id", "", "exact public HTTPS OAuth client metadata URL used for the session")
	callbackURL := flags.String("callback-url", "http://127.0.0.1:49153/oauth/callback", "exact loopback OAuth callback used for the session")
	timeout := flags.Duration("timeout", time.Minute, "maximum credential proof duration")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := validateCredentialProofInputs(*sessionID, *timeout); err != nil {
		return err
	}
	vault, err := authvault.Open(*vaultPath, *keyPath)
	if err != nil {
		return err
	}
	manager, err := oauthclient.New(oauthclient.Config{
		DID: *did, Handle: *handle, Origin: *origin, CallbackURL: *callbackURL, ClientID: *clientID, SpaceKey: *spaceKey,
	}, vault)
	if err != nil {
		return err
	}
	proofCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	delegations, err := manager.AcquireDoer(proofCtx, *sessionID)
	if err != nil {
		return err
	}
	defer delegations.Close()
	resolver, err := spacecredential.NewPLCSigningKeyResolver(officialPLCOrigin, false)
	if err != nil {
		return err
	}
	spaceURI := "at://" + *did + "/space/email.atmos.mailbox/" + *spaceKey
	exchanger, err := spacecredential.New(spacecredential.Config{
		SpaceURI: spaceURI, SpaceHostOrigin: *origin, SigningKeys: resolver,
		AppAccess: spacecredential.AppAccessOpen,
	})
	if err != nil {
		return err
	}
	credential, err := exchanger.Acquire(proofCtx, delegations)
	if err != nil {
		return err
	}
	defer credential.Close()
	reader, err := spaceproof.New(spaceproof.Config{Origin: *origin, DID: *did, SpaceKey: *spaceKey}, credential)
	if err != nil {
		return err
	}
	readProof, err := reader.ProveRead(proofCtx)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{
		"version": 1, "profile": "official-alpha-sole-host-open-app", "readOnly": true,
		"activationAttempted": false, "did": *did, "origin": *origin, "spaceUri": spaceURI,
		"steadyGrantValidated": true, "delegationExchanged": true,
		"credentialSignatureAndBindingVerified": true, "dpopReadVerified": true,
		"repoState": readProof.RepoState, "recordMetadataPresent": readProof.RecordMetadataPresent,
		"expiresAt":    credential.ExpiresAt().Format(time.RFC3339),
		"needsRenewal": credential.NeedsRenewal(time.Now()),
	})
}

func validateCredentialProofInputs(sessionID string, timeout time.Duration) error {
	if sessionID == "" || len(sessionID) > 1024 || strings.ContainsAny(sessionID, " \t\r\n\x00") {
		return errors.New("oauth-credential-proof requires one bounded opaque session ID")
	}
	if timeout <= 0 || timeout > 5*time.Minute {
		return errors.New("oauth-credential-proof timeout must be positive and no more than five minutes")
	}
	return nil
}

func runOAuthRevoke(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("oauth-revoke", flag.ContinueOnError)
	vaultPath := flags.String("vault", "", "absolute encrypted vault path")
	keyPath := flags.String("key", "", "absolute vault key path")
	did := flags.String("did", "", "exact account DID")
	handle := flags.String("handle", "", "optional exact account handle")
	origin := flags.String("origin", "", "exact Spaces PDS HTTPS origin")
	spaceKey := flags.String("space-key", "primary", "exact mailbox space key")
	sessionID := flags.String("session-id", "", "encrypted steady OAuth session ID")
	clientID := flags.String("client-id", "", "exact public HTTPS OAuth client metadata URL used for the session")
	callbackURL := flags.String("callback-url", "http://127.0.0.1:49153/oauth/callback", "exact loopback OAuth callback used for the session")
	timeout := flags.Duration("timeout", time.Minute, "maximum revocation duration")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := validateOAuthRevokeInputs(*sessionID, *timeout); err != nil {
		return err
	}
	vault, err := authvault.Open(*vaultPath, *keyPath)
	if err != nil {
		return err
	}
	manager, err := oauthclient.New(oauthclient.Config{
		DID: *did, Handle: *handle, Origin: *origin, CallbackURL: *callbackURL, ClientID: *clientID, SpaceKey: *spaceKey,
	}, vault)
	if err != nil {
		return err
	}
	revokeCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if err := manager.RevokeAndDelete(revokeCtx, *sessionID); err != nil {
		return err
	}
	return printJSON(map[string]any{
		"version": 1, "remoteTokensRevoked": true, "encryptedLocalSessionDeleted": true,
		"activationAttempted": false,
	})
}

func validateOAuthRevokeInputs(sessionID string, timeout time.Duration) error {
	if sessionID == "" || len(sessionID) > 1024 || strings.ContainsAny(sessionID, " \t\r\n\x00") {
		return errors.New("oauth-revoke requires one bounded opaque session ID")
	}
	if timeout <= 0 || timeout > 5*time.Minute {
		return errors.New("oauth-revoke timeout must be positive and no more than five minutes")
	}
	return nil
}

func writeExclusiveJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func validateNewPrivateOutput(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("session-id-file must be a new absolute path")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("session-id-file must not already exist")
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0o077 != 0 {
		return errors.New("session-id-file parent must be an existing owner-only directory")
	}
	return nil
}

func writeExclusiveBytes(path string, data []byte) error {
	if err := validateNewPrivateOutput(path); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	remove := func() {
		_ = file.Close()
		_ = os.Remove(path)
	}
	if _, err := file.Write(data); err != nil {
		remove()
		return err
	}
	if err := file.Sync(); err != nil {
		remove()
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return errors.Join(syncErr, closeErr)
	}
	return nil
}

func printJSON(value any) error {
	return printJSONTo(os.Stdout, value)
}

func printJSONTo(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func usageError() error {
	return errors.New("expected one of: inspect, dry-run, inspect-vandelay, dry-run-vandelay, prove-vandelay, certify-official-v3-hosted, synthetic-proof, vault-init, oauth-login, oauth-provision, oauth-credential-proof, oauth-revoke, help")
}

func usage() string {
	return `Comail permissioned-PDS mailbox lab

Commands:
  inspect          Inventory one exact mailbox in a read-only SQLite snapshot
  dry-run          Produce hashes/counts without any destination writes
  inspect-vandelay Inventory one closed Stalwart/Vandelay account archive
  dry-run-vandelay Validate and hash a Vandelay archive without provider writes
  prove-vandelay   Migrate an archive into memory and rebuild a fresh projection
  certify-official-v3-hosted
                    Destructively certify one fresh synthetic hosted-alpha space
  synthetic-proof  Migrate synthetic mail and rebuild a fresh SQLite projection
  vault-init       Create an encrypted OAuth session vault and key
  oauth-login      Obtain and encrypt an exact mailbox-space OAuth grant
  oauth-provision  Create/verify one exact space with a one-time OAuth grant
  oauth-credential-proof
                    Verify delegation and a fresh DPoP-bound space credential
  oauth-revoke     Confirm remote steady-token revocation, then delete local state

All source SQLite inputs must be explicit, closed, consistent snapshots. The
rsky certificate applies only to the isolated pinned build plus lab patch.
`
}
