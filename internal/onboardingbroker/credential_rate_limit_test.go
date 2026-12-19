package onboardingbroker

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type accountTakedown struct{}

func (accountTakedown) Error() string         { return "private account refusal" }
func (accountTakedown) XRPCErrorName() string { return "AccountTakedown" }

func TestReaderRecoversAfterAccountTakedown(t *testing.T) {
	for _, recovery := range []string{"next minute", "new session"} {
		t.Run(recovery, func(t *testing.T) {
			account := testOfficialAccount()
			store := newCredentialTestStore(t)
			putReadyRecord(t, store, account, "ready-session", nil)
			refusal := spacecredential.AcquisitionFailure("credential_delegation", "delegation", 401, accountTakedown{})
			issuer := &fakeReaderIssuer{err: refusal, fresh: true}
			runtime := &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}
			source, err := newOfficialCredentialSource(account, store, runtime, issuer)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			source.now = func() time.Time { return now }
			if _, err := source.AcquireReader(t.Context(), source.Target()); !errors.Is(err, refusal) {
				t.Fatalf("first refusal lost: %v", err)
			}
			issuer.err = nil
			now = now.Add(59 * time.Second)
			if reader, err := source.AcquireReader(t.Context(), source.Target()); reader != nil || !errors.Is(err, oauthclient.ErrReauthorizationRequired) || issuer.calls != 1 {
				t.Fatalf("during pause: err=%v calls=%d", err, issuer.calls)
			}
			if recovery == "new session" {
				putReadyRecord(t, store, account, "replacement-session", nil)
			} else {
				now = now.Add(time.Second)
			}
			reader, err := source.AcquireReader(t.Context(), source.Target())
			if err != nil || reader == nil || issuer.calls != 2 {
				t.Fatalf("recovery: err=%v calls=%d", err, issuer.calls)
			}
			reader.Close()
		})
	}
}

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

func TestReaderRateLimitFallback(t *testing.T) {
	for _, test := range []struct {
		name      string
		cause     error
		wantCalls int
	}{
		{"missing", errors.New("synthetic exchange refusal"), 1},
		{"invalid", rateLimitedExchange{-1}, 1},
		{"zero", rateLimitedExchange{0}, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			account := testOfficialAccount()
			store := newCredentialTestStore(t)
			putReadyRecord(t, store, account, "ready-session", nil)
			issuer := &fakeReaderIssuer{err: spacecredential.AcquisitionFailure("credential_exchange", "http_status", 429, test.cause), fresh: true}
			runtime := &fakeReadySessionRuntime{newMember: func() *fakeMemberDoer { return &fakeMemberDoer{} }}
			source, err := newOfficialCredentialSource(account, store, runtime, issuer)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			source.now = func() time.Time { return now }
			read := func() {
				_, err := source.AcquireReader(t.Context(), source.Target())
				var failure *spacecredential.AcquisitionError
				if !errors.As(err, &failure) || failure.HTTPStatus() != 429 {
					t.Fatalf("rate limit lost: %v", err)
				}
			}
			read()
			read()
			if issuer.calls != test.wantCalls {
				t.Fatalf("exchanges=%d; want %d", issuer.calls, test.wantCalls)
			}
			now = now.Add(time.Second)
			read()
			if issuer.calls != test.wantCalls+1 {
				t.Fatalf("exchange blocked after fallback: calls=%d", issuer.calls)
			}
		})
	}
}
