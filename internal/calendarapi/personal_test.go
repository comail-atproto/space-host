package calendarapi

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestPrivateProviderFailuresSelectExactActorConsentWithoutLeakingDetails(t *testing.T) {
	for _, owner := range []bool{true, false} {
		profile := personalProfile(Actor{Owner: owner})
		err := privateProviderError(fmt.Errorf("synthetic-token: %w", officialspaces.ErrReauthorizationRequired), profile)
		var required authorizationRequiredError
		if !errors.As(err, &required) || required.profile != profile || strings.Contains(err.Error(), "synthetic-token") {
			t.Fatal("private reauthorization escaped its exact actor or exposed provider details")
		}
	}
	if !errors.Is(privateProviderError(fmt.Errorf("synthetic-token: %w", repository.ErrUnauthorized), "member-personal"), ErrAccess) {
		t.Fatal("private provider denial was not preserved")
	}
	if !errors.Is(privateProviderError(errors.New("synthetic-token"), "owner-personal"), ErrUnavailable) {
		t.Fatal("unclassified private provider details escaped")
	}
}

func TestPrivateUpdateRequiresConfiguredPersonalBackend(t *testing.T) {
	for _, backend := range []*CanonicalBackend{nil, {}} {
		if _, err := backend.UpdatePrivate(t.Context(), Actor{}, "event-one", PersonalUpdateRequest{}); !errors.Is(err, ErrUnsupported) {
			t.Fatal("unconfigured private write was enabled")
		}
	}
}

func TestPrivateCalendarReadsPreserveRateLimits(t *testing.T) {
	for _, redact := range []func(error, string) error{privateProviderError, privateSourceProviderError} {
		err := redact(calendarReadRefusal{}, "owner-personal")
		var limited interface {
			HTTPStatus() int
			RetryAfterSeconds() (int, bool)
		}
		if !errors.As(err, &limited) || limited.HTTPStatus() != 429 || strings.Contains(err.Error(), "private") {
			t.Errorf("rate limit became %v", err)
			continue
		}
		if seconds, ok := limited.RetryAfterSeconds(); !ok || seconds != 120 {
			t.Errorf("retry=%d,%t", seconds, ok)
		}
	}
}
