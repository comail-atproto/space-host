package onboardingbroker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"slices"
	"sync"

	"github.com/comail-atproto/space-host/internal/authorityv3"
)

type AdmissionPreparer interface {
	PrepareAdmission(context.Context, Admission) (OAuthRuntime, authorityv3.Binding, error)
}

// admissionReleaser forgets what PrepareAdmission kept for an admission that was
// never stored.
type admissionReleaser interface {
	ReleaseAdmission(Admission)
}

type runtimeInstaller interface {
	AddRuntime(OAuthRuntime) (bool, error)
}

type authorityInstaller interface {
	AddBinding(authorityv3.Binding) (bool, error)
}

type AdmissionControllerConfig struct {
	Registry            *AdmissionRegistry
	Accounts            *AccountDirectory
	Preparer            AdmissionPreparer
	Runtimes            runtimeInstaller
	Authority           authorityInstaller
	Random              io.Reader
	MailboxReplacements map[string]Admission
	MailboxMoves        map[string]Admission
	VerifyMove          func(context.Context, Account) error
}

// AdmissionController converts one OAuth-verified DID/PDS tuple into durable
// intent and then installs its complete isolated runtime. The account
// directory is updated last, so requests cannot address a partially prepared
// OAuth or authority target. A crash after persistence is recovered by
// ActivateAll on restart.
//
// Admission is live-checked, not pre-approved: any compatible PDS may be
// admitted, while the authenticated login flow proves the exact Spaces target
// before reporting readiness. Admission preparation only installs the OAuth
// and authority runtimes. An admission that pinned a provider certification
// keeps serving that exact pin.
type AdmissionController struct {
	mu                  sync.Mutex
	registry            *AdmissionRegistry
	accounts            *AccountDirectory
	preparer            AdmissionPreparer
	runtimes            runtimeInstaller
	authority           authorityInstaller
	random              io.Reader
	mailboxReplacements map[string]Admission
	moves               mailboxMoves
	signups             pendingAdmissions
	deferredMu          sync.Mutex
	// deferred holds the DIDs of saved accounts that startup left out.
	deferred map[string]struct{}
}

func NewAdmissionController(config AdmissionControllerConfig) (*AdmissionController, error) {
	if config.Registry == nil || config.Accounts == nil || config.Preparer == nil ||
		config.Runtimes == nil || config.Authority == nil {
		return nil, errors.New("onboardingbroker: complete admission controller dependencies are required")
	}
	random := config.Random
	if random == nil {
		random = rand.Reader
	}
	if config.MailboxMoves == nil {
		config.MailboxMoves = make(map[string]Admission)
	}
	return &AdmissionController{
		moves:    mailboxMoves{active: config.MailboxMoves, pending: make(map[string]pendingMove), verify: config.VerifyMove},
		registry: config.Registry, accounts: config.Accounts,
		preparer: config.Preparer, runtimes: config.Runtimes, authority: config.Authority, random: random, mailboxReplacements: config.MailboxReplacements,
	}, nil
}

func (controller *AdmissionController) EnsureAdmission(
	ctx context.Context,
	did, handle, pdsOrigin string,
) (Account, error) {
	return controller.ensureAdmission(ctx, did, handle, pdsOrigin, false)
}

func (controller *AdmissionController) EnsureGroupAdmission(ctx context.Context, did, handle, pdsOrigin string) (Account, error) {
	return controller.ensureAdmission(ctx, did, handle, pdsOrigin, true)
}

func (controller *AdmissionController) ensureAdmission(ctx context.Context, did, handle, pdsOrigin string, group bool) (Account, error) {
	if controller == nil {
		return Account{}, errors.New("onboardingbroker: admission controller is required")
	}
	if existing, ok := controller.accounts.Resolve(did, ""); ok {
		if existing.GroupMail == group && existing.PDSOrigin == pdsOrigin && (handle == "" || existing.Handle == handle) {
			return existing, nil
		}
		return Account{}, errors.New("onboardingbroker: admitted DID request does not match its exact target")
	}
	candidate := Account{DID: did, Handle: handle, PDSOrigin: pdsOrigin, SpaceKey: "primary", GroupMail: group}
	if validateAccount(candidate) != nil {
		return Account{}, errors.New("onboardingbroker: verified admission identity is invalid")
	}

	controller.mu.Lock()
	defer controller.mu.Unlock()
	if existing, ok := controller.accounts.Resolve(did, ""); ok {
		if existing.GroupMail == group && existing.PDSOrigin == pdsOrigin && (handle == "" || existing.Handle == handle) {
			return existing, nil
		}
		return Account{}, errors.New("onboardingbroker: admitted DID request does not match its exact target")
	}
	controller.unstage(did)
	admission, found, err := controller.findAdmission(ctx, did)
	if err != nil {
		return Account{}, err
	}
	if found {
		if admission.Account.GroupMail != group || admission.Account.PDSOrigin != pdsOrigin ||
			(handle != "" && admission.Account.Handle != "" && admission.Account.Handle != handle) {
			return Account{}, errors.New("onboardingbroker: durable admission does not match verified identity")
		}
		if handle != "" && admission.Account.Handle == "" && admission.Account.MailboxReplacementID == "" {
			admission.Account.Handle = handle
			if _, err := controller.registry.Admit(ctx, admission); err != nil {
				return Account{}, err
			}
		}
	} else {
		admission, err = controller.newAdmission(candidate)
		if err != nil {
			return Account{}, err
		}
		if _, err := controller.registry.Admit(ctx, admission); err != nil {
			return Account{}, err
		}
	}
	if err := controller.activate(ctx, admission); err != nil {
		return Account{}, err
	}
	return admission.Account, nil
}

func (controller *AdmissionController) newAdmission(account Account) (Admission, error) {
	provisioningPath, err := controller.metadataPath("provision.json")
	if err != nil {
		return Admission{}, err
	}
	steadyPath, err := controller.metadataPath("steady.json")
	if err != nil {
		return Admission{}, err
	}
	return Admission{Account: account, ProvisioningMetadataPath: provisioningPath, SteadyMetadataPath: steadyPath}, nil
}

// ActivateAll installs every saved account. An account that cannot be prepared,
// for example because its provider is unusable, stays unreachable until
// RetryDeferred or its member's next sign-in prepares it. Startup stops only for
// a fault that is not about one account.
func (controller *AdmissionController) ActivateAll(ctx context.Context) error {
	if controller == nil {
		return errors.New("onboardingbroker: admission controller is required")
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	admissions, err := controller.registry.Snapshot(ctx)
	if err != nil {
		return err
	}
	refused := 0
	var lastErr error
	for _, admission := range admissions {
		replacement, replacing := controller.mailboxReplacements[admission.Account.DID]
		if replacing {
			admission = replacement
		} else if moved, ok := controller.moveTarget(admission.Account.DID); ok {
			admission = moved
		}
		runtime, binding, err := controller.prepare(ctx, admission)
		if err == nil {
			if err := controller.install(admission, runtime, binding); err != nil {
				return err
			}
			continue
		}
		if ctx.Err() != nil {
			return err
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && (dnsErr.IsNotFound || dnsErr.IsTimeout || dnsErr.IsTemporary) {
			log.Print("Spaces broker deferred a saved admission because its provider did not resolve")
		} else if replacing {
			// The caller goes back to the saved route when a replacement fails.
			return err
		} else {
			refused++
			lastErr = err
			log.Print("Spaces broker deferred a saved admission because it could not be prepared")
		}
		controller.deferredMu.Lock()
		if controller.deferred == nil {
			controller.deferred = make(map[string]struct{})
		}
		controller.deferred[admission.Account.DID] = struct{}{}
		controller.deferredMu.Unlock()
	}
	if refused > 0 && refused == len(admissions) {
		return lastErr
	}
	return nil
}

// RetryDeferred tries once more to install each account that startup left out.
// It prepares without the controller's lock, so a slow provider holds up nobody.
func (controller *AdmissionController) RetryDeferred(ctx context.Context) {
	controller.deferredMu.Lock()
	dids := slices.Collect(maps.Keys(controller.deferred))
	controller.deferredMu.Unlock()
	for _, did := range dids {
		if ctx.Err() != nil {
			return
		}
		if err := controller.retryDeferred(ctx, did); err != nil {
			continue
		}
		controller.deferredMu.Lock()
		delete(controller.deferred, did)
		controller.deferredMu.Unlock()
	}
}

func (controller *AdmissionController) retryDeferred(ctx context.Context, did string) error {
	if _, active := controller.accounts.Resolve(did, ""); active {
		return nil
	}
	admission, found, err := controller.findAdmission(ctx, did)
	if err != nil || !found {
		return errors.Join(err, errors.New("onboardingbroker: deferred admission is unavailable"))
	}
	runtime, binding, err := controller.prepare(ctx, admission)
	if err != nil {
		return err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if _, active := controller.accounts.Resolve(did, ""); active {
		return nil
	}
	// A move or a new handle may have replaced this target in the meantime.
	if current, found, err := controller.findAdmission(ctx, did); err != nil || !found || current != admission {
		return errors.Join(err, errors.New("onboardingbroker: deferred admission changed"))
	}
	if err := controller.install(admission, runtime, binding); err != nil {
		return err
	}
	log.Print("Spaces broker restored a deferred admission")
	return nil
}

// deferredCount counts the accounts that startup left out and nobody restored.
func (controller *AdmissionController) deferredCount() int {
	controller.deferredMu.Lock()
	defer controller.deferredMu.Unlock()
	count := 0
	for did := range controller.deferred {
		if _, active := controller.accounts.Resolve(did, ""); !active {
			count++
		}
	}
	return count
}

// ResolveAuthorityTarget returns the exact non-secret target already bound to
// a durable, active admission. It never constructs a target from request data:
// the DID and PDS origin must match both the account directory and encrypted
// registry. A live-check admission resolves with no certificate. A certified
// admission resolves with its pinned certificate and nothing else.
func (controller *AdmissionController) ResolveAuthorityTarget(
	ctx context.Context,
	did, pdsOrigin string,
) (authorityv3.Target, error) {
	if controller == nil || did == "" || pdsOrigin == "" {
		return authorityv3.Target{}, errors.New("onboardingbroker: active admission target is required")
	}
	account, ok := controller.accounts.Resolve(did, "")
	if !ok || account.PDSOrigin != pdsOrigin {
		return authorityv3.Target{}, errors.New("onboardingbroker: active admission target was not found")
	}
	admission, found, err := controller.findAdmission(ctx, did)
	if err != nil {
		return authorityv3.Target{}, err
	}
	if !found || admission.Account != account || admission.Account.PDSOrigin != pdsOrigin {
		return authorityv3.Target{}, errors.New("onboardingbroker: durable admission target mismatch")
	}
	return authorityTarget(admission), nil
}

func (controller *AdmissionController) activate(ctx context.Context, admission Admission) error {
	runtime, binding, err := controller.prepare(ctx, admission)
	if err != nil {
		return err
	}
	return controller.install(admission, runtime, binding)
}

func (controller *AdmissionController) prepare(ctx context.Context, admission Admission) (OAuthRuntime, authorityv3.Binding, error) {
	runtime, binding, err := controller.preparer.PrepareAdmission(ctx, admission)
	if err != nil {
		return OAuthRuntime{}, authorityv3.Binding{}, fmt.Errorf("onboardingbroker: prepare admitted runtime: %w", err)
	}
	return runtime, binding, nil
}

func (controller *AdmissionController) install(admission Admission, runtime OAuthRuntime, binding authorityv3.Binding) error {
	if runtime.Account != admission.Account {
		return errors.New("onboardingbroker: prepared OAuth runtime target mismatch")
	}
	if binding.Target != authorityTarget(admission) {
		return errors.New("onboardingbroker: prepared authority binding target mismatch")
	}
	if _, err := controller.runtimes.AddRuntime(runtime); err != nil {
		return fmt.Errorf("onboardingbroker: install admitted OAuth runtime: %w", err)
	}
	if _, err := controller.authority.AddBinding(binding); err != nil {
		return fmt.Errorf("onboardingbroker: install admitted authority binding: %w", err)
	}
	if _, err := controller.accounts.Add(admission.Account); err != nil {
		return fmt.Errorf("onboardingbroker: expose admitted account: %w", err)
	}
	return nil
}

// authorityTarget derives the exact authority target from one admission. The
// provider ID, epoch, and certificate generation are the compiled official
// Spaces wire identity; the certificate digest is whatever the durable
// admission pins, which is empty for a live-check admission and must stay
// empty for it.
func authorityTarget(admission Admission) authorityv3.Target {
	return authorityv3.Target{
		ProviderID: "official-spaces-transport@" + admission.Account.MailboxEpoch(), Origin: admission.Account.PDSOrigin,
		SpaceURI: "at://" + admission.Account.DID + "/space/email.atmos.mailbox/" + admission.Account.SpaceKey,
		RepoDID:  admission.Account.DID, Epoch: admission.Account.MailboxEpoch(),
		AuthorityCertificateSHA256:     admission.Provider.AuthorityCertificateSHA256,
		AuthorityCertificateGeneration: authorityv3.AuthorityGeneration,
	}
}

func (controller *AdmissionController) findAdmission(ctx context.Context, did string) (Admission, bool, error) {
	admission, found, err := controller.registry.Lookup(ctx, did)
	if err == nil && found {
		if replacement, ok := controller.mailboxReplacements[did]; ok {
			return replacement, true, nil
		}
		if moved, ok := controller.moveTarget(did); ok {
			return moved, true, nil
		}
	}
	return admission, found, err
}

func (controller *AdmissionController) metadataPath(suffix string) (string, error) {
	var opaque [18]byte
	if _, err := io.ReadFull(controller.random, opaque[:]); err != nil {
		return "", fmt.Errorf("onboardingbroker: generate opaque OAuth metadata path: %w", err)
	}
	return "/oauth/client/" + base64.RawURLEncoding.EncodeToString(opaque[:]) + "/" + suffix, nil
}

var _ AccountAdmitter = (*AdmissionController)(nil)
var _ AccountStager = (*AdmissionController)(nil)
