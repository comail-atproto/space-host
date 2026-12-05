package onboardingbroker

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const (
	admissionRegistryRecord = "spaces-admission-registry:v1"
	// A full directory may be populated concurrently by multiple broker
	// replicas. Keep retries bounded above the complete 1024-admission safety
	// limit so valid writers do not fail merely because each preceding CAS won.
	maxAdmissionCASAttempts = 2048
)

// ProviderCertification binds an admission to one exact Spaces wire epoch and
// destructive conformance certificate at the verified PDS origin. Origin is
// deliberately data, not a compiled origin allowlist: any PDS may qualify
// after its pinned transport behavior has produced valid certification.
//
// The zero value marks an admission whose login readiness requires a live
// authenticated check; it makes no destructive-conformance claim. A non-zero
// value keeps the exact-pin rules below.
type ProviderCertification struct {
	ProviderID                 string `json:"providerId"`
	Origin                     string `json:"origin"`
	Epoch                      string `json:"epoch"`
	AuthorityCertificateSHA256 string `json:"authorityCertificateSha256"`
	AuthorityGeneration        string `json:"authorityGeneration"`
}

// Admission contains no OAuth token, browser cookie, or mailbox content. It
// is the complete non-secret material needed to reconstruct one exact runtime
// after a restart.
type Admission struct {
	Account                  Account               `json:"account"`
	ProvisioningMetadataPath string                `json:"provisioningMetadataPath"`
	SteadyMetadataPath       string                `json:"steadyMetadataPath"`
	Provider                 ProviderCertification `json:"provider"`
}

type admissionRecordStore interface {
	GetRecord(context.Context, string) ([]byte, error)
	CompareAndSwapRecord(context.Context, string, []byte, []byte, time.Time) (bool, error)
}

// AdmissionRegistry stores the bounded admission set as one encrypted,
// compare-and-swap record. CAS makes concurrent replicas serialize rather
// than overwrite each other's account additions.
type AdmissionRegistry struct {
	mu    sync.Mutex
	store admissionRecordStore
	// count is the registry size this process last read or wrote in admit.
	count atomic.Int64
}

type admissionRegistryRecordValue struct {
	Version    int         `json:"version"`
	Admissions []Admission `json:"admissions"`
}

func OpenAdmissionRegistry(ctx context.Context, store admissionRecordStore, seeds []Admission) (*AdmissionRegistry, error) {
	if store == nil {
		return nil, errors.New("onboardingbroker: encrypted admission store is required")
	}
	registry := &AdmissionRegistry{store: store}
	// Write all seeds in one compare-and-swap so rejected startup settings
	// leave no partial seed set in the vault.
	if _, err := registry.admit(ctx, seeds); err != nil {
		return nil, err
	}
	return registry, nil
}

// ErrAdmissionFull means a new DID was refused because the registry already
// holds MaxExplicitAccounts admissions. Admitted DIDs never receive it.
var ErrAdmissionFull = errors.New("onboardingbroker: admission registry exceeds safety bound")

// Admit saves a DID and its provider settings. It accepts a repeat or a handle
// refresh. Changing the PDS, Space, metadata paths, epoch or certificate
// requires a separate migration.
func (registry *AdmissionRegistry) Admit(ctx context.Context, admission Admission) (bool, error) {
	return registry.admit(ctx, []Admission{admission})
}

func (registry *AdmissionRegistry) admit(ctx context.Context, seeds []Admission) (bool, error) {
	if registry == nil || registry.store == nil {
		return false, errors.New("onboardingbroker: encrypted admission registry is required")
	}
	if _, err := validateAdmissions(seeds); err != nil {
		return false, err
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	for attempt := 0; attempt < maxAdmissionCASAttempts; attempt++ {
		currentEncoded, current, err := registry.load(ctx)
		if err != nil {
			return false, err
		}
		registry.count.Store(int64(len(current)))
		changed := false
		for _, admission := range seeds {
			found := false
			for index, existing := range current {
				if existing.Account.DID != admission.Account.DID {
					continue
				}
				found = true
				if existing == admission {
					break
				}
				if !sameAdmissionAuthority(existing, admission) {
					return false, errors.New("onboardingbroker: admitted DID authority is immutable")
				}
				current[index] = admission
				changed = true
				break
			}
			if !found {
				if len(current) >= MaxExplicitAccounts {
					return false, ErrAdmissionFull
				}
				current = append(current, admission)
				changed = true
			}
		}
		if !changed {
			return false, nil
		}
		current, err = validateAdmissions(current)
		if err != nil {
			return false, err
		}
		replacement, err := encodeAdmissions(current)
		if err != nil {
			return false, err
		}
		swapped, err := registry.store.CompareAndSwapRecord(
			ctx, admissionRegistryRecord, currentEncoded, replacement, time.Time{},
		)
		if err != nil {
			return false, err
		}
		if swapped {
			registry.count.Store(int64(len(current)))
			return true, nil
		}
	}
	return false, errors.New("onboardingbroker: admission registry contention exceeded retry bound")
}

func (registry *AdmissionRegistry) Snapshot(ctx context.Context) ([]Admission, error) {
	if registry == nil || registry.store == nil {
		return nil, errors.New("onboardingbroker: encrypted admission registry is required")
	}
	_, admissions, err := registry.load(ctx)
	return admissions, err
}

func (registry *AdmissionRegistry) load(ctx context.Context) ([]byte, []Admission, error) {
	encoded, err := registry.store.GetRecord(ctx, admissionRegistryRecord)
	if errors.Is(err, authvault.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	admissions, err := decodeAdmissions(encoded)
	if err != nil {
		return nil, nil, err
	}
	return encoded, admissions, nil
}

func sameAdmissionAuthority(left, right Admission) bool {
	left.Account.Handle = ""
	right.Account.Handle = ""
	return left == right
}

func validateAdmission(admission Admission) error {
	if validateAccount(admission.Account) != nil {
		return errors.New("onboardingbroker: admission account is invalid")
	}
	provider := admission.Provider
	if provider != (ProviderCertification{}) {
		if err := validateProviderCertification(provider); err != nil {
			return err
		}
		if provider.Origin != admission.Account.PDSOrigin {
			return errors.New("onboardingbroker: provider certification is not bound to the account PDS")
		}
	}
	paths := []string{admission.ProvisioningMetadataPath, admission.SteadyMetadataPath}
	if paths[0] == paths[1] {
		return errors.New("onboardingbroker: admission OAuth metadata paths must be distinct")
	}
	for _, path := range paths {
		identityDerived := strings.Contains(path, admission.Account.DID) ||
			(admission.Account.Handle != "" && strings.Contains(path, admission.Account.Handle))
		if !validMetadataPath(path) || identityDerived {
			return errors.New("onboardingbroker: admission OAuth metadata path is invalid")
		}
	}
	return nil
}

func validateProviderCertification(provider ProviderCertification) error {
	wantProviderID := "official-spaces-transport@" + officialspaces.PinnedEpoch
	if provider.ProviderID != wantProviderID || provider.Epoch != officialspaces.PinnedEpoch ||
		provider.AuthorityGeneration != authorityv3.AuthorityGeneration ||
		strings.ContainsAny(provider.ProviderID+provider.Epoch, " \t\r\n\x00") {
		return errors.New("onboardingbroker: provider certification is not bound to the exact supported PDS epoch")
	}
	origin, err := url.Parse(provider.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return errors.New("onboardingbroker: provider certification origin is invalid")
	}
	digest, err := hex.DecodeString(provider.AuthorityCertificateSHA256)
	if err != nil || len(digest) != 32 || provider.AuthorityCertificateSHA256 != strings.ToLower(provider.AuthorityCertificateSHA256) {
		return errors.New("onboardingbroker: provider certification digest is invalid")
	}
	return nil
}

func validateAdmissions(input []Admission) ([]Admission, error) {
	if len(input) > MaxExplicitAccounts {
		return nil, errors.New("onboardingbroker: admission registry exceeds safety bound")
	}
	admissions := append([]Admission(nil), input...)
	sort.Slice(admissions, func(left, right int) bool { return admissions[left].Account.DID < admissions[right].Account.DID })
	seenDIDs := make(map[string]struct{}, len(admissions))
	seenPaths := make(map[string]struct{}, len(admissions)*2)
	providerCertificates := make(map[string]string)
	for _, admission := range admissions {
		if err := validateAdmission(admission); err != nil {
			return nil, err
		}
		if _, duplicate := seenDIDs[admission.Account.DID]; duplicate {
			return nil, errors.New("onboardingbroker: duplicate admission DID")
		}
		seenDIDs[admission.Account.DID] = struct{}{}
		if admission.Provider != (ProviderCertification{}) {
			providerKey := admission.Provider.Origin + "\x00" + admission.Provider.ProviderID + "\x00" +
				admission.Provider.Epoch + "\x00" + admission.Provider.AuthorityGeneration
			if certificate, exists := providerCertificates[providerKey]; exists && certificate != admission.Provider.AuthorityCertificateSHA256 {
				return nil, errors.New("onboardingbroker: provider epoch has conflicting authority certificates")
			}
			providerCertificates[providerKey] = admission.Provider.AuthorityCertificateSHA256
		}
		for _, path := range []string{admission.ProvisioningMetadataPath, admission.SteadyMetadataPath} {
			if _, duplicate := seenPaths[path]; duplicate {
				return nil, errors.New("onboardingbroker: duplicate admission OAuth metadata path")
			}
			seenPaths[path] = struct{}{}
		}
	}
	return admissions, nil
}

func encodeAdmissions(admissions []Admission) ([]byte, error) {
	return json.Marshal(admissionRegistryRecordValue{Version: 1, Admissions: admissions})
}

func decodeAdmissions(encoded []byte) ([]Admission, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var record admissionRegistryRecordValue
	if err := decoder.Decode(&record); err != nil || record.Version != 1 {
		return nil, errors.New("onboardingbroker: encrypted admission registry is invalid")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("onboardingbroker: encrypted admission registry has trailing data")
	}
	admissions, err := validateAdmissions(record.Admissions)
	if err != nil {
		return nil, errors.Join(errors.New("onboardingbroker: encrypted admission registry is invalid"), err)
	}
	return admissions, nil
}
