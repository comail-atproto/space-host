package onboardingbroker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const admissionRegistryRecord = "spaces-admission-registry:v1"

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
	ListRecords(context.Context, string) (map[string][]byte, error)
	UpdateRecords(context.Context, func(*authvault.RecordTransaction) error) error
}

const admissionPrefix = "admissions-v2/"

type AdmissionRegistry struct {
	store admissionRecordStore
	limit int
	// signupLimit holds back new people only; see readSignupLimit.
	signupLimit int
	count       atomic.Int64
}

// readSignupLimit gives the account count from which new people wait. It never
// exceeds the account limit. Group mailboxes and saved accounts do not use it,
// so a lower value cannot refuse a member or stop the broker from starting.
func readSignupLimit(accountLimit int) int {
	raw := os.Getenv("COMAIL_SPACES_SIGNUP_LIMIT")
	if raw == "" {
		return accountLimit
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		log.Printf("COMAIL_SPACES_SIGNUP_LIMIT is not a positive number, so signups stop at %d accounts", accountLimit)
		return accountLimit
	}
	return min(value, accountLimit)
}

type admissionRegistryRecordValue struct {
	Version    int         `json:"version"`
	Admissions []Admission `json:"admissions"`
}
type admissionCount struct {
	Version int `json:"version"`
	Count   int `json:"count"`
}

func admissionKey(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func admissionName(did string) string { return admissionPrefix + admissionKey(did) }
func providerClaim(provider ProviderCertification) string {
	provider.AuthorityCertificateSHA256 = ""
	value, _ := json.Marshal(provider)
	return "admission-providers/" + admissionKey(string(value))
}

// OpenExistingAdmissionRegistry requires a registry already initialized by the
// broker. It leaves missing and legacy records untouched.
func OpenExistingAdmissionRegistry(ctx context.Context, store admissionRecordStore, limits ...int) (*AdmissionRegistry, error) {
	if store == nil {
		return nil, errors.New("onboardingbroker: encrypted admission store is required")
	}
	limit, err := AccountLimit(limits...)
	if err != nil {
		return nil, err
	}
	registry := &AdmissionRegistry{store: store, limit: limit, signupLimit: readSignupLimit(limit)}
	count, err := registry.durableCount(ctx)
	if err != nil {
		return nil, err
	}
	if count > limit {
		return nil, ErrAdmissionFull
	}
	registry.count.Store(int64(count))
	return registry, nil
}

func OpenAdmissionRegistry(ctx context.Context, store admissionRecordStore, seeds []Admission, limits ...int) (*AdmissionRegistry, error) {
	if store == nil {
		return nil, errors.New("onboardingbroker: encrypted admission store is required")
	}
	limit, err := AccountLimit(limits...)
	if err != nil {
		return nil, err
	}
	registry := &AdmissionRegistry{store: store, limit: limit, signupLimit: readSignupLimit(limit)}
	if _, err = validateAdmissions(seeds); err != nil {
		return nil, err
	}
	count := 0
	err = store.UpdateRecords(ctx, func(tx *authvault.RecordTransaction) error {
		value, err := tx.Get(admissionRegistryRecord)
		if errors.Is(err, authvault.ErrNotFound) {
			value = nil
		} else if err != nil {
			return err
		}
		var marker admissionCount
		if len(value) > 0 && json.Unmarshal(value, &marker) != nil {
			return errors.New("onboardingbroker: encrypted admission registry is invalid")
		}
		switch marker.Version {
		case 0:
			if len(value) != 0 {
				return errors.New("onboardingbroker: encrypted admission registry version is invalid")
			}
			rows, err := tx.List(admissionPrefix)
			if err != nil {
				return err
			}
			if len(rows) != 0 {
				return errors.New("onboardingbroker: admission count is missing")
			}
		case 1:
			rows, err := tx.List(admissionPrefix)
			if err != nil {
				return err
			}
			if len(rows) != 0 {
				return errors.New("onboardingbroker: legacy admission record conflicts with account rows")
			}
			legacy, err := decodeAdmissions(value)
			if err != nil {
				return err
			}
			if len(legacy) > limit {
				return ErrAdmissionFull
			}
			for _, a := range legacy {
				if _, err = registry.admitOne(tx, a, &count); err != nil {
					return err
				}
			}
		case 2:
			marker, err = decodeAdmissionCount(value)
			if err != nil {
				return err
			}
			if marker.Count < 0 || marker.Count > limit {
				return ErrAdmissionFull
			}
			count = marker.Count
		default:
			return errors.New("onboardingbroker: encrypted admission registry version is invalid")
		}
		for _, a := range seeds {
			if _, err = registry.admitOne(tx, a, &count); err != nil {
				return err
			}
		}
		rows, err := tx.List(admissionPrefix)
		if err != nil {
			return err
		}
		admissions, err := decodeAdmissionRows(rows)
		if err != nil {
			return err
		}
		if len(admissions) != count {
			return errors.New("onboardingbroker: admission count does not match rows")
		}
		if marker.Version != 2 || count != marker.Count {
			encoded, _ := json.Marshal(admissionCount{2, count})
			return tx.Set(admissionRegistryRecord, encoded)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	registry.count.Store(int64(count))
	return registry, nil
}

var ErrAdmissionFull = errors.New("onboardingbroker: admission registry exceeds safety bound")

func (registry *AdmissionRegistry) Admit(ctx context.Context, admission Admission) (bool, error) {
	if registry == nil || registry.store == nil {
		return false, errors.New("onboardingbroker: encrypted admission registry is required")
	}
	if err := validateAdmission(admission); err != nil {
		return false, err
	}
	changed := false
	count := 0
	err := registry.store.UpdateRecords(ctx, func(tx *authvault.RecordTransaction) error {
		marker, err := tx.Get(admissionRegistryRecord)
		if err != nil {
			return err
		}
		current, err := decodeAdmissionCount(marker)
		if err != nil {
			return err
		}
		count = current.Count
		changed, err = registry.admitOne(tx, admission, &count)
		if err != nil {
			return err
		}
		if count != current.Count {
			encoded, _ := json.Marshal(admissionCount{2, count})
			return tx.Set(admissionRegistryRecord, encoded)
		}
		return nil
	})
	if err == nil || errors.Is(err, ErrAdmissionFull) {
		registry.observeCount(int64(count))
	}
	return changed && err == nil, err
}

func (registry *AdmissionRegistry) admitOne(tx *authvault.RecordTransaction, a Admission, count *int) (bool, error) {
	name := admissionName(a.Account.DID)
	value, err := tx.Get(name)
	if err == nil {
		existing, err := decodeAdmission(value)
		if err != nil {
			return false, err
		}
		if existing == a {
			return false, nil
		}
		if !sameAdmissionAuthority(existing, a) {
			return false, errors.New("onboardingbroker: admitted DID authority is immutable")
		}
	} else if errors.Is(err, authvault.ErrNotFound) {
		if *count >= registry.limit {
			return false, ErrAdmissionFull
		}
		for _, path := range []string{a.ProvisioningMetadataPath, a.SteadyMetadataPath} {
			claim := "admission-paths/" + admissionKey(path)
			if _, err := tx.Get(claim); err == nil {
				return false, errors.New("onboardingbroker: duplicate admission OAuth metadata path")
			} else if !errors.Is(err, authvault.ErrNotFound) {
				return false, err
			}
			if err := tx.Set(claim, []byte(a.Account.DID)); err != nil {
				return false, err
			}
		}
		if a.Provider != (ProviderCertification{}) {
			claim := providerClaim(a.Provider)
			certificate, err := tx.Get(claim)
			if err == nil {
				if string(certificate) != a.Provider.AuthorityCertificateSHA256 {
					return false, errors.New("onboardingbroker: provider epoch has conflicting authority certificates")
				}
			} else if !errors.Is(err, authvault.ErrNotFound) {
				return false, err
			} else if err = tx.Set(claim, []byte(a.Provider.AuthorityCertificateSHA256)); err != nil {
				return false, err
			}
		}
		*count++
	} else {
		return false, err
	}
	encoded, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	return true, tx.Set(name, encoded)
}
func (registry *AdmissionRegistry) Lookup(ctx context.Context, did string) (Admission, bool, error) {
	if registry == nil || registry.store == nil {
		return Admission{}, false, errors.New("onboardingbroker: encrypted admission registry is required")
	}
	value, err := registry.store.GetRecord(ctx, admissionName(did))
	if errors.Is(err, authvault.ErrNotFound) {
		return Admission{}, false, nil
	}
	if err != nil {
		return Admission{}, false, err
	}
	a, err := decodeAdmission(value)
	if err == nil && a.Account.DID != did {
		err = errors.New("onboardingbroker: admission row target mismatch")
	}
	return a, err == nil, err
}
func (registry *AdmissionRegistry) Snapshot(ctx context.Context) ([]Admission, error) {
	if registry == nil || registry.store == nil {
		return nil, errors.New("onboardingbroker: encrypted admission registry is required")
	}
	rows, err := registry.store.ListRecords(ctx, admissionPrefix)
	if err != nil {
		return nil, err
	}
	return decodeAdmissionRows(rows)
}
func decodeAdmissionRows(rows map[string][]byte) ([]Admission, error) {
	admissions := make([]Admission, 0, len(rows))
	for name, value := range rows {
		a, err := decodeAdmission(value)
		if err != nil {
			return nil, err
		}
		if admissionName(a.Account.DID) != name {
			return nil, errors.New("onboardingbroker: admission row target mismatch")
		}
		admissions = append(admissions, a)
	}
	return validateAdmissions(admissions)
}
func decodeAdmission(value []byte) (Admission, error) {
	var a Admission
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&a) != nil || !errors.Is(decoder.Decode(&struct{}{}), io.EOF) {
		return a, errors.New("onboardingbroker: encrypted admission is invalid")
	}
	return a, validateAdmission(a)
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
	if len(input) > MaxAccountLimit {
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

func (registry *AdmissionRegistry) durableCount(ctx context.Context) (int, error) {
	value, err := registry.store.GetRecord(ctx, admissionRegistryRecord)
	if err != nil {
		return 0, err
	}
	marker, err := decodeAdmissionCount(value)
	return marker.Count, err
}

func decodeAdmissionCount(value []byte) (admissionCount, error) {
	var marker admissionCount
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&marker) != nil || !errors.Is(decoder.Decode(&struct{}{}), io.EOF) || marker.Version != 2 || marker.Count < 0 || marker.Count > MaxAccountLimit {
		return marker, errors.New("onboardingbroker: encrypted admission count is invalid")
	}
	return marker, nil
}

// Admissions are never removed. Delayed completion of an earlier transaction
// must not overwrite a newer count that another goroutine already observed.
func (registry *AdmissionRegistry) observeCount(count int64) {
	for current := registry.count.Load(); current < count; current = registry.count.Load() {
		if registry.count.CompareAndSwap(current, count) {
			return
		}
	}
}
