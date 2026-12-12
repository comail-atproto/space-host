package spacecredential

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestAcquireFailuresExposeOnlyFixedBoundaryDetails(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, body, stage, reason string
		status                    int
	}{
		{"exchange rejection", `{"error":"InvalidToken","message":"private-provider-text"}`, "credential_exchange", "http_status", http.StatusUnauthorized},
		{"response schema", `{"unexpected":"private-provider-text"}`, "credential_exchange", "schema", http.StatusOK},
		{"space revision", `{"credential":"private-token","spaceRev":123}`, "credential_exchange", "space_revision", http.StatusOK},
		{"credential shape", `{}`, "credential_validation", "credential_shape", http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			x, err := New(Config{SpaceURI: testSpaceURI, SpaceHostOrigin: server.URL, SigningKeys: &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: server.URL}, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = x.Acquire(t.Context(), &fakeDelegationSource{tokens: []string{"synthetic-delegation"}})
			var details interface {
				Stage() string
				Reason() string
				HTTPStatus() int
			}
			if err == nil || !errors.As(err, &details) {
				t.Fatalf("missing safe acquisition details: %T", err)
			}
			if details.Stage() != test.stage || details.Reason() != test.reason || details.HTTPStatus() != test.status {
				t.Fatalf("wrong boundary: stage=%s reason=%s status=%d", details.Stage(), details.Reason(), details.HTTPStatus())
			}
			for _, private := range []string{"private-provider-text", "private-token", server.URL} {
				if strings.Contains(err.Error(), private) {
					t.Fatal("private acquisition context escaped")
				}
			}
		})
	}
}

func TestAcquisitionDetailsRejectPrivateLabels(t *testing.T) {
	cause := errors.New("private-provider-body")
	err := AcquisitionFailure("private-target", "private-token", 999, cause)
	var details *AcquisitionError
	if !errors.As(err, &details) || details.Stage() != "credential" || details.Reason() != "unknown" || details.HTTPStatus() != 0 {
		t.Fatal("unbounded acquisition diagnostics")
	}
	if !errors.Is(err, cause) {
		t.Fatal("internal classification lost its cause")
	}
}

type namedDelegationFailure struct {
	reason string
	status int
}

func (e *namedDelegationFailure) Error() string         { return "private-provider-text" }
func (e *namedDelegationFailure) FailureReason() string { return e.reason }
func (e *namedDelegationFailure) HTTPStatus() int       { return e.status }

type failingDelegationSource struct{ err error }

func (s failingDelegationSource) WithDelegation(context.Context, func(string) error) error {
	return s.err
}

func TestAcquireNamesWhyTheDelegationFailed(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		cause  error
		reason string
		status int
	}{
		{&namedDelegationFailure{"token_refresh", http.StatusBadRequest}, "token_refresh", http.StatusBadRequest},
		{&namedDelegationFailure{"network", 0}, "network", 0},
		{&namedDelegationFailure{"dpop", http.StatusBadGateway}, "dpop", http.StatusBadGateway},
		{&namedDelegationFailure{"private-provider-text", 0}, "unknown", 0},
		{errors.New("private-provider-text"), "delegation", 0},
	} {
		server := httptest.NewServer(http.NotFoundHandler())
		defer server.Close()
		x, err := New(Config{SpaceURI: testSpaceURI, SpaceHostOrigin: server.URL, SigningKeys: &staticSigningResolver{did: testSpaceDID, kid: "#atproto", key: public, origin: server.URL}, AllowHTTP: true, AppAccess: AppAccessOpen, Now: func() time.Time { return testNow }})
		if err != nil {
			t.Fatal(err)
		}
		_, err = x.Acquire(t.Context(), failingDelegationSource{test.cause})
		var details *AcquisitionError
		if !errors.As(err, &details) || details.Stage() != "credential_delegation" || details.Reason() != test.reason || details.HTTPStatus() != test.status {
			t.Fatalf("cause %v: details = %+v, want reason %s status %d", test.cause, details, test.reason, test.status)
		}
	}
}

type namedRefreshFailure struct{ name string }

func (e namedRefreshFailure) Error() string          { return "private-provider-text" }
func (e namedRefreshFailure) OAuthErrorName() string { return e.name }

func TestAcquisitionLogsOnlyKnownOAuthErrorCodes(t *testing.T) {
	for name, want := range map[string]string{"invalid_request": "invalid_request", "invalid_dpop_proof": "invalid_dpop_proof", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa": "other", "two words": "other", "": "", "refresh_eyJhbGciOiJFUzI1NiJ9_c2lnbmF0dXJl": "other"} {
		err := AcquisitionFailure("credential_delegation", "token_refresh", 400, namedRefreshFailure{name})
		var details *AcquisitionError
		if !errors.As(err, &details) || details.UpstreamError() != want {
			t.Fatalf("name %q: upstream error = %q, want %q", name, details.UpstreamError(), want)
		}
		redacted := details.Redacted(errors.New("public"))
		if !errors.As(redacted, &details) || details.UpstreamError() != want {
			t.Fatalf("name %q: redaction lost the error name", name)
		}
		outer := AcquisitionFailure("credential_issuer", "issue_reader", 0, err)
		if !errors.As(outer, &details) || details.UpstreamError() != want {
			t.Fatalf("name %q: outer failure lost the error name", name)
		}
	}
}

func TestAcquisitionKeepsRedactedRateLimitDelay(t *testing.T) {
	limited := repository.NewRateLimitError(http.Header{"Retry-After": {"120"}})
	err := AcquisitionFailure("credential_delegation", "delegation", 0, limited)
	var acquisition *AcquisitionError
	if !errors.As(err, &acquisition) || acquisition.HTTPStatus() != 429 {
		t.Fatalf("rate limit was lost: %v", err)
	}
	if seconds, ok := acquisition.RetryAfterSeconds(); !ok || seconds != 120 {
		t.Fatalf("retry=%d,%t", seconds, ok)
	}
}
