package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/securefile"
)

type certificateTransitionConfig struct {
	BrokerConfigFile          string `json:"brokerConfigFile,omitempty"`
	VaultFile                 string `json:"vaultFile"`
	VaultKeyFile              string `json:"vaultKeyFile"`
	Origin                    string `json:"origin"`
	PreviousEvidenceFile      string `json:"previousEvidenceFile"`
	PreviousCertificateSHA256 string `json:"previousCertificateSha256"`
	NextEvidenceFile          string `json:"nextEvidenceFile"`
	NextCertificateSHA256     string `json:"nextCertificateSha256"`
	Direction                 string `json:"direction"`
}

type certificateTransitionResult struct {
	ReadOnly              bool   `json:"readOnly"`
	ProviderID            string `json:"providerId"`
	Origin                string `json:"origin"`
	Epoch                 string `json:"epoch"`
	AuthorityGeneration   string `json:"authorityGeneration"`
	Version               int    `json:"version"`
	Direction             string `json:"direction"`
	ChangedAdmissions     int    `json:"changedAdmissions"`
	FromCertificateSHA256 string `json:"fromCertificateSha256"`
	ToCertificateSHA256   string `json:"toCertificateSha256"`
}

// validateCertificateTransition checks only private plan and report files.
// It never opens a vault, broker configuration or database.
func validateCertificateTransition(ctx context.Context, path string) (certificateTransitionConfig, certificateTransitionResult, error) {
	var result certificateTransitionResult
	var configured certificateTransitionConfig
	if err := ctx.Err(); err != nil {
		return configured, result, err
	}
	data, err := securefile.Read(path, maxConfigBytes)
	if err != nil {
		return configured, result, fmt.Errorf("read private certificate transition plan: %w", err)
	}
	if err := decodeTransitionJSON(data, &configured); err != nil {
		return configured, result, err
	}
	if configured.Direction != "forward" && configured.Direction != "rollback" {
		return configured, result, errors.New("certificate transition direction must be forward or rollback")
	}
	seen := map[string]bool{path: true}
	for _, file := range []string{configured.PreviousEvidenceFile, configured.NextEvidenceFile} {
		if !safeAbsolutePath(file) || seen[file] {
			return configured, result, errors.New("certificate transition requires distinct absolute file paths")
		}
		seen[file] = true
	}
	if configured.PreviousCertificateSHA256 == configured.NextCertificateSHA256 {
		return configured, result, errors.New("certificate transition requires distinct pinned reports")
	}
	providerID := "official-spaces-transport@" + officialspaces.PinnedEpoch
	// The new report must pass the ordinary current runtime guard in BOTH directions.
	// An old report is only a pinned prior record identity, not current certification.
	digest, err := authorityv3.LoadEvidence(configured.NextEvidenceFile, providerID, officialspaces.PinnedEpoch, configured.Origin)
	if err != nil {
		return configured, result, fmt.Errorf("validate new certificate transition evidence: %w", err)
	}
	if digest != configured.NextCertificateSHA256 {
		return configured, result, errors.New("new certificate transition report does not match its pin")
	}
	next, err := readTransitionEvidence(configured.NextEvidenceFile, configured.NextCertificateSHA256)
	if err != nil {
		return configured, result, err
	}
	previous, err := readTransitionEvidence(configured.PreviousEvidenceFile, configured.PreviousCertificateSHA256)
	if err != nil {
		return configured, result, err
	}
	raw, err := hex.DecodeString(previous.ApplicationValidationSHA256)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != previous.ApplicationValidationSHA256 {
		return configured, result, errors.New("prior application validation digest is invalid")
	}
	previous.ApplicationValidationSHA256 = next.ApplicationValidationSHA256
	if previous != next {
		return configured, result, errors.New("certificate transition may change only application validation for the same provider contract")
	}
	from := onboardingbroker.ProviderCertification{ProviderID: providerID, Origin: configured.Origin, Epoch: officialspaces.PinnedEpoch, AuthorityGeneration: authorityv3.AuthorityGeneration, AuthorityCertificateSHA256: configured.PreviousCertificateSHA256}
	to := from
	to.AuthorityCertificateSHA256 = configured.NextCertificateSHA256
	if configured.Direction == "rollback" {
		from, to = to, from
	}
	if err := onboardingbroker.ValidateProviderCertificateTransition(from, to); err != nil {
		return configured, result, err
	}
	result = certificateTransitionResult{Version: 1, ReadOnly: true, Direction: configured.Direction,
		ProviderID: to.ProviderID, Origin: to.Origin, Epoch: to.Epoch, AuthorityGeneration: to.AuthorityGeneration,
		FromCertificateSHA256: from.AuthorityCertificateSHA256, ToCertificateSHA256: to.AuthorityCertificateSHA256}
	return configured, result, nil
}

// runCertificateTransition runs offline before the selected broker starts.
// It validates target seeds before changing only the matching registry pins.
func runCertificateTransition(ctx context.Context, path string) (certificateTransitionResult, error) {
	configured, result, err := validateCertificateTransition(ctx, path)
	if err != nil {
		return result, err
	}
	seen := map[string]bool{path: true, configured.PreviousEvidenceFile: true, configured.NextEvidenceFile: true}
	for _, file := range []string{configured.VaultFile, configured.VaultKeyFile, configured.BrokerConfigFile} {
		if !safeAbsolutePath(file) || seen[file] {
			return result, errors.New("certificate transition requires distinct broker, vault and proof paths")
		}
		seen[file] = true
	}
	broker, err := loadConfig(configured.BrokerConfigFile)
	if err != nil {
		return result, fmt.Errorf("validate target broker configuration: %w", err)
	}
	if !broker.AuthorityEnabled || broker.VaultFile != configured.VaultFile || broker.VaultKeyFile != configured.VaultKeyFile {
		return result, errors.New("certificate transition does not match the enabled target broker vault")
	}
	loader := func(ctx context.Context, evidencePath, providerID, epoch, origin string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if providerID != result.ProviderID || epoch != result.Epoch || origin != result.Origin {
			return loadAuthorityEvidence(ctx, evidencePath, providerID, epoch, origin)
		}
		if _, err := readTransitionEvidence(evidencePath, result.ToCertificateSHA256); err != nil {
			return "", err
		}
		return result.ToCertificateSHA256, nil
	}
	seeds, err := buildAdmissionSeeds(ctx, broker, loader)
	if err != nil {
		return result, fmt.Errorf("validate target broker seeds: %w", err)
	}
	bound := false
	for _, provider := range broker.CertifiedProviders {
		if provider.Origin == result.Origin && provider.AuthorityCertificateSHA256 == result.ToCertificateSHA256 {
			bound = true
		}
	}
	for _, seed := range seeds {
		if seed.Provider.Origin == result.Origin && seed.Provider.AuthorityCertificateSHA256 == result.ToCertificateSHA256 {
			bound = true
		}
	}
	if !bound {
		return result, errors.New("certificate transition target is not pinned by the broker configuration")
	}
	from := onboardingbroker.ProviderCertification{ProviderID: result.ProviderID, Origin: result.Origin, Epoch: result.Epoch,
		AuthorityGeneration: result.AuthorityGeneration, AuthorityCertificateSHA256: result.FromCertificateSHA256}
	to := from
	to.AuthorityCertificateSHA256 = result.ToCertificateSHA256
	vault, err := authvault.Open(configured.VaultFile, configured.VaultKeyFile)
	if err != nil {
		return result, fmt.Errorf("open existing certificate transition vault: %w", err)
	}
	defer vault.Close()
	registry, err := onboardingbroker.OpenAdmissionRegistry(ctx, vault, nil, broker.accountLimit())
	if err != nil {
		return result, err
	}
	changed, err := registry.MigrateProviderCertificate(ctx, from, to, seeds)
	if err != nil {
		return result, err
	}
	result.ReadOnly = false
	result.ChangedAdmissions = changed
	return result, nil
}

func readTransitionEvidence(path, digest string) (authorityv3.Evidence, error) {
	var evidence authorityv3.Evidence
	data, err := securefile.Read(path, 64*1024)
	if err != nil {
		return evidence, fmt.Errorf("read pinned transition report: %w", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		return evidence, errors.New("certificate transition report does not match its exact pin")
	}
	if err := decodeTransitionJSON(data, &evidence); err != nil {
		return evidence, err
	}
	return evidence, nil
}

func decodeTransitionJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid certificate transition JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("certificate transition JSON contains trailing data")
	}
	return nil
}
