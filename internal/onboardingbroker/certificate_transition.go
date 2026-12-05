package onboardingbroker

import (
	"context"
	"errors"
	"time"
)

// MigrateProviderCertificate is an explicit operator transition, separate from
// ordinary admission. The caller must validate the pinned reports first. Only
// certificate digests for this exact provider identity may change; no account,
// Space, OAuth path or other provider is added, removed or reassigned.
func (registry *AdmissionRegistry) MigrateProviderCertificate(ctx context.Context, from, to ProviderCertification, seeds []Admission) (int, error) {
	if registry == nil || registry.store == nil {
		return 0, errors.New("onboardingbroker: encrypted admission registry is required")
	}
	if err := ValidateProviderCertificateTransition(from, to); err != nil {
		return 0, err
	}
	if _, err := validateAdmissions(seeds); err != nil {
		return 0, err
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	for attempt := 0; attempt < maxAdmissionCASAttempts; attempt++ {
		encoded, admissions, err := registry.load(ctx)
		if err != nil {
			return 0, err
		}
		found, changed := false, 0
		for index, a := range admissions {
			provider := a.Provider
			provider.AuthorityCertificateSHA256 = to.AuthorityCertificateSHA256
			if provider != to {
				continue
			}
			found = true
			switch a.Provider.AuthorityCertificateSHA256 {
			case to.AuthorityCertificateSHA256:
			case from.AuthorityCertificateSHA256:
				admissions[index].Provider = to
				changed++
			default:
				return 0, errors.New("onboardingbroker: certificate transition found an unexpected certificate")
			}
		}
		if !found {
			return 0, errors.New("onboardingbroker: certificate transition has no matching admitted provider")
		}
		for _, seed := range seeds {
			matched := false
			for _, admission := range admissions {
				if admission.Account.DID == seed.Account.DID {
					if !sameAdmissionAuthority(admission, seed) {
						return 0, errors.New("onboardingbroker: configured seed conflicts with the certificate transition")
					}
					matched = true
					break
				}
			}
			if !matched {
				return 0, errors.New("onboardingbroker: certificate transition requires configured seeds to be admitted already")
			}
		}
		if changed == 0 {
			return 0, nil
		}
		admissions, err = validateAdmissions(admissions)
		if err != nil {
			return 0, err
		}
		replacement, err := encodeAdmissions(admissions)
		if err != nil {
			return 0, err
		}
		swapped, err := registry.store.CompareAndSwapRecord(ctx, admissionRegistryRecord, encoded, replacement, time.Time{})
		if err != nil {
			return 0, err
		}
		if swapped {
			return changed, nil
		}
	}
	return 0, errors.New("onboardingbroker: certificate transition contention exceeded retry bound")
}

// ValidateProviderCertificateTransition checks the public tuple without opening
// a registry. It is also used by the read-only operator proof command.
func ValidateProviderCertificateTransition(from, to ProviderCertification) error {
	if err := validateProviderCertification(from); err != nil {
		return err
	}
	if err := validateProviderCertification(to); err != nil {
		return err
	}
	identity := from
	identity.AuthorityCertificateSHA256 = to.AuthorityCertificateSHA256
	if identity != to || from.AuthorityCertificateSHA256 == to.AuthorityCertificateSHA256 {
		return errors.New("onboardingbroker: certificate transition must preserve exact provider identity")
	}
	return nil
}
