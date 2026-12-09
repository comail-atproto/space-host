package onboardingbroker

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type rateLimitedExchange struct{ retryAfter int }

func (rateLimitedExchange) Error() string               { return "private-pds said slow down" }
func (rateLimitedExchange) XRPCErrorName() string       { return "RateLimitExceeded" }
func (e rateLimitedExchange) RetryAfterSeconds() int    { return e.retryAfter }
func (rateLimitedExchange) RateLimitWindowSeconds() int { return 3600 }

// A PDS that answers 429 with Retry-After must not be asked again before then.
// Asking early uses up the member's limit and keeps the mailbox failing.
func TestReaderWaitsForThePDSRetryAfter(t *testing.T) {
	account := testOfficialAccount()
	store := newCredentialTestStore(t)
	putReadyRecord(t, store, account, "ready-session", nil)
	limited := spacecredential.AcquisitionFailure("credential_exchange", "http_status", http.StatusTooManyRequests, rateLimitedExchange{600})
	issuer := &fakeReaderIssuer{err: limited, fresh: true}
	runtime := &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}
	source, err := newOfficialCredentialSource(account, store, runtime, issuer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	source.now = func() time.Time { return now }
	read := func() error {
		reader, err := source.AcquireReader(t.Context(), source.Target())
		if reader != nil {
			reader.Close()
		}
		return err
	}
	isRateLimited := func(err error) bool {
		var acquisition *spacecredential.AcquisitionError
		return errors.As(err, &acquisition) && acquisition.HTTPStatus() == http.StatusTooManyRequests
	}

	if err := read(); !isRateLimited(err) || issuer.calls != 1 {
		t.Fatalf("first read: err=%v calls=%d", err, issuer.calls)
	}
	now = now.Add(599 * time.Second)
	if err := read(); !isRateLimited(err) || issuer.calls != 1 {
		t.Fatalf("read before Retry-After: err=%v calls=%d; want local 429 and no PDS call", err, issuer.calls)
	}
	now = now.Add(time.Second)
	issuer.err = nil
	if err := read(); err != nil || issuer.calls != 2 {
		t.Fatalf("read after Retry-After: err=%v calls=%d", err, issuer.calls)
	}
}
