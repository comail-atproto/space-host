package officialspaces

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

func TestCredentialRedactionPreservesOnlySingleTargetComparisons(t *testing.T) {
	for _, test := range []struct {
		cause     error
		confirmed bool
	}{
		{repository.ErrConfirmedTargetMismatch, true},
		{fmt.Errorf("private context: %w", repository.ErrConfirmedTargetMismatch), true},
		{errors.Join(repository.ErrConfirmedTargetMismatch, errors.New("private failure")), false},
		{fmt.Errorf("private context: %w", errors.Join(repository.ErrConfirmedTargetMismatch)), false},
	} {
		got := redactAuthError("acquire read credential", test.cause)
		if !errors.Is(got, repository.ErrTarget) || errors.Is(got, repository.ErrConfirmedTargetMismatch) != test.confirmed || strings.Contains(got.Error(), "private") {
			t.Fatalf("cause=%v redacted=%v; want confirmed=%t without private text", test.cause, got, test.confirmed)
		}
	}
}

func TestReadFailuresKeepTheirRedactedBoundary(t *testing.T) {
	private := errors.New("private target and credential")
	for _, test := range []struct {
		name      string
		got, want error
	}{
		{"credential", redactAuthError("acquire read credential", private), ErrReadCredential},
		{"transport", redactReadTransportError(t.Context(), private), ErrReadTransport},
		{"verification", redactReadTransportError(t.Context(), fmt.Errorf("%s: %w", private, spacesdk.ErrVerification)), ErrReadResponseVerification},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !errors.Is(test.got, test.want) || strings.Contains(test.got.Error(), private.Error()) {
				t.Fatal("lost safe read boundary or retained private context")
			}
		})
	}
}

func TestReadCredentialRedactionKeepsOnlySafeAcquisitionDetails(t *testing.T) {
	private := errors.New("private-credential-and-response")
	err := redactAuthError("acquire read credential", spacecredential.AcquisitionFailure("credential_exchange", "http_status", 503, private))
	var details *spacecredential.AcquisitionError
	if !errors.As(err, &details) || details.Stage() != "credential_exchange" || details.Reason() != "http_status" || details.HTTPStatus() != 503 {
		t.Fatal("safe acquisition details were lost")
	}
	if !errors.Is(err, ErrReadCredential) || errors.Is(err, private) || strings.Contains(err.Error(), private.Error()) {
		t.Fatal("private cause retained or read classification lost")
	}
}

func TestReadCredentialDetailsPreserveClassification(t *testing.T) {
	for _, test := range []struct {
		name        string
		cause, want error
		metadata    bool
	}{
		{"verification", spacesdk.ErrVerification, ErrReadCredential, true},
		{"reauthorization", ErrReauthorizationRequired, ErrReauthorizationRequired, false},
		{"cancellation", context.Canceled, context.Canceled, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			private := fmt.Errorf("private-credential-and-response: %w", test.cause)
			err := redactAuthError("acquire read credential", spacecredential.AcquisitionFailure("credential_validation", "verification", 200, private))
			var details *spacecredential.AcquisitionError
			if errors.As(err, &details) != test.metadata || !errors.Is(err, test.want) || errors.Is(err, private) || strings.Contains(err.Error(), "private-credential-and-response") {
				t.Fatal("lost safe classification or retained private cause")
			}
		})
	}
}
