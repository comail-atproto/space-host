package officialspaces

import (
	"errors"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type namedRefusal string

func (n namedRefusal) Error() string         { return "private-pds refused" }
func (n namedRefusal) XRPCErrorName() string { return string(n) }

func TestReadAsksSignInWhenTheSpaceOrAccountIsGone(t *testing.T) {
	for _, name := range []string{"SpaceDeleted", "SpaceNotFound", "RepoNotFound", "RepoDeactivated", "RepoSuspended", "RepoTakendown", "AccountDeactivated", "AccountTakedown"} {
		t.Run(name, func(t *testing.T) {
			refusal := spacecredential.AcquisitionFailure("credential_exchange", "http_status", http.StatusBadRequest, namedRefusal(name))
			err := redactReadTransportError(t.Context(), refusal)
			var acquisition *spacecredential.AcquisitionError
			if !errors.Is(err, ErrReauthorizationRequired) || !errors.As(err, &acquisition) || acquisition.UpstreamError() != name {
				t.Fatalf("error=%v; want reauthorization with upstream error %s", err, name)
			}
		})
	}
}

func TestReadKeepsOtherCredentialRefusalsRetryable(t *testing.T) {
	for _, name := range []string{"RateLimitExceeded", "InvalidRequest", "private-name"} {
		refusal := spacecredential.AcquisitionFailure("credential_exchange", "http_status", http.StatusBadRequest, namedRefusal(name))
		if err := redactReadTransportError(t.Context(), refusal); errors.Is(err, ErrReauthorizationRequired) || !errors.Is(err, ErrReadCredential) {
			t.Fatalf("%s: error=%v; want retryable read credential failure", name, err)
		}
	}
}
