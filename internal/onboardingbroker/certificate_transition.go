package onboardingbroker

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/comail-atproto/space-host/internal/authvault"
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
	changed := 0
	err := registry.store.UpdateRecords(ctx, func(tx *authvault.RecordTransaction) error {
		rows, err := tx.List(admissionPrefix)
		if err != nil {
			return err
		}
		admissions, err := decodeAdmissionRows(rows)
		if err != nil {
			return err
		}
		found := false
		byDID := make(map[string]Admission, len(admissions))
		var updates []Admission
		for _, a := range admissions {
			provider := a.Provider
			provider.AuthorityCertificateSHA256 = to.AuthorityCertificateSHA256
			if provider == to {
				found = true
				switch a.Provider.AuthorityCertificateSHA256 {
				case to.AuthorityCertificateSHA256:
				case from.AuthorityCertificateSHA256:
					a.Provider = to
					updates = append(updates, a)
				default:
					return errors.New("onboardingbroker: certificate transition found an unexpected certificate")
				}
			}
			byDID[a.Account.DID] = a
		}
		if !found {
			return errors.New("onboardingbroker: certificate transition has no matching admitted provider")
		}
		for _, seed := range seeds {
			admission, matched := byDID[seed.Account.DID]
			if !matched {
				return errors.New("onboardingbroker: certificate transition requires configured seeds to be admitted already")
			}
			if !sameAdmissionAuthority(admission, seed) {
				return errors.New("onboardingbroker: configured seed conflicts with the certificate transition")
			}
		}
		for _, a := range updates {
			value, err := json.Marshal(a)
			if err != nil {
				return err
			}
			if err = tx.Set(admissionName(a.Account.DID), value); err != nil {
				return err
			}
		}
		changed = len(updates)
		if changed > 0 {
			return tx.Set(providerClaim(to), []byte(to.AuthorityCertificateSHA256))
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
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
