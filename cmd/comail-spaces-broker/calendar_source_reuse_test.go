package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type countedReader struct {
	status  int
	err     error
	expires time.Time
	renew   bool
	closed  atomic.Int32
	callsDo atomic.Int32
}

func (r *countedReader) Do(context.Context, *http.Request, string) (*http.Response, error) {
	r.callsDo.Add(1)
	if r.closed.Load() != 0 {
		return nil, spacecredential.ErrCredentialClosed
	}
	if r.err != nil {
		return nil, r.err
	}
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

func (r *countedReader) Close()                      { r.closed.Add(1) }
func (r *countedReader) NeedsRenewal(time.Time) bool { return r.renew }
func (r *countedReader) ExpiresAt() time.Time {
	return r.expires
}
func (r *countedReader) read(t *testing.T, d officialspaces.ScopedDoer) int {
	t.Helper()
	response, err := d.Do(t.Context(), nil, "com.atproto.space.getLatestCommit")
	if err != nil {
		return 0
	}
	response.Body.Close()
	return response.StatusCode
}

func reuseTestSource(reuse time.Duration, now *time.Time, readers *[]*countedReader) (*calendarOwnerSource, officialspaces.Target) {
	target := officialspaces.Target{Origin: "https://owner.example", RepoDID: testAccountDID, SpaceURI: "at://" + testAccountDID + "/space/" + contacts.SpaceType + "/personal", Epoch: contacts.PinnedEpoch}
	source := &calendarOwnerSource{target: target, reuseReaders: reuse, now: func() time.Time { return *now },
		exchange: func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
			reader := &countedReader{}
			*readers = append(*readers, reader)
			return reader, nil
		}}
	return source, target
}

func TestOwnerSourceLendsOneReadCredentialUntilItsReuseWindowEnds(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var readers []*countedReader
	source, target := reuseTestSource(time.Minute, &now, &readers)
	first, err := source.AcquireReader(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	second, err := source.AcquireReader(t.Context(), target)
	if err != nil || len(readers) != 1 {
		t.Fatalf("second read made a new exchange: readers=%d err=%v", len(readers), err)
	}
	first.Close()
	first.Close()
	if readers[0].read(t, second) != http.StatusOK || readers[0].closed.Load() != 0 {
		t.Fatal("closing one read closed the credential another read still holds")
	}
	second.Close()
	if readers[0].closed.Load() != 0 {
		t.Fatal("shared credential closed while still reusable")
	}
	if _, err := source.AcquireReader(t.Context(), officialspaces.Target{Origin: target.Origin, RepoDID: target.RepoDID, SpaceURI: target.SpaceURI + "x", Epoch: target.Epoch}); err == nil {
		t.Fatal("shared credential lent to another target")
	}
	now = now.Add(time.Minute)
	third, err := source.AcquireReader(t.Context(), target)
	if err != nil || len(readers) != 2 || readers[0].closed.Load() != 1 {
		t.Fatalf("expired credential reused or kept: readers=%d closed=%d err=%v", len(readers), readers[0].closed.Load(), err)
	}
	third.Close()
}

func TestOwnerSourceRetiresARefusedOrRenewingReadCredential(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var readers []*countedReader
	source, target := reuseTestSource(time.Minute, &now, &readers)
	held, _ := source.AcquireReader(t.Context(), target)
	refused, _ := source.AcquireReader(t.Context(), target)
	readers[0].status = http.StatusUnauthorized
	if readers[0].read(t, refused) != http.StatusUnauthorized {
		t.Fatal("refusal hidden")
	}
	refused.Close()
	if readers[0].closed.Load() != 0 {
		t.Fatal("refused credential closed under a read that still holds it")
	}
	next, err := source.AcquireReader(t.Context(), target)
	if err != nil || len(readers) != 2 {
		t.Fatalf("refused credential lent again: readers=%d err=%v", len(readers), err)
	}
	held.Close()
	if readers[0].closed.Load() != 1 {
		t.Fatal("refused credential not closed after its last read")
	}
	next.Close()
	readers[1].renew = true
	renewed, err := source.AcquireReader(t.Context(), target)
	if err != nil || len(readers) != 3 || readers[1].closed.Load() != 1 {
		t.Fatalf("credential near expiry reused: readers=%d err=%v", len(readers), err)
	}
	renewed.Close()
}

func TestOwnerSourceWithoutReuseExchangesForEveryRead(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var readers []*countedReader
	source, target := reuseTestSource(0, &now, &readers)
	for range 2 {
		reader, err := source.AcquireReader(t.Context(), target)
		if err != nil {
			t.Fatal(err)
		}
		reader.Close()
	}
	if len(readers) != 2 || readers[0].closed.Load() != 1 || readers[1].closed.Load() != 1 {
		t.Fatalf("reader reuse changed the default: readers=%d", len(readers))
	}
}

func TestOwnerSourceKeepsACredentialAfterACancelledReadOrAPlainRefusal(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var readers []*countedReader
	source, target := reuseTestSource(time.Minute, &now, &readers)
	reader, _ := source.AcquireReader(t.Context(), target)
	for _, result := range []struct {
		status int
		err    error
	}{{err: context.Canceled}, {err: context.DeadlineExceeded}, {status: http.StatusForbidden}, {status: http.StatusNotFound}} {
		readers[0].status, readers[0].err = result.status, result.err
		readers[0].read(t, reader)
	}
	reader.Close()
	readers[0].status, readers[0].err = 0, nil
	next, _ := source.AcquireReader(t.Context(), target)
	if len(readers) != 1 || readers[0].closed.Load() != 0 {
		t.Fatalf("credential dropped after a result that says nothing about it: readers=%d", len(readers))
	}
	readers[0].err = repository.ErrRevoked
	readers[0].read(t, next)
	next.Close()
	if readers[0].closed.Load() != 1 {
		t.Fatal("revoked credential kept")
	}
	last, _ := source.AcquireReader(t.Context(), target)
	readers[1].err = errors.New("connection reset")
	readers[1].read(t, last)
	last.Close()
	if len(readers) != 2 || readers[1].closed.Load() != 1 {
		t.Fatalf("failed credential kept: readers=%d", len(readers))
	}
}

func TestOwnerSourceLendsACredentialOnlyWhileItHasLifeLeft(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var readers []*countedReader
	source, target := reuseTestSource(2*time.Minute, &now, &readers)
	source.exchange = func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		reader := &countedReader{expires: now.Add(60 * time.Second)}
		readers = append(readers, reader)
		return reader, nil
	}
	first, _ := source.AcquireReader(t.Context(), target)
	first.Close()
	now = now.Add(29 * time.Second)
	second, _ := source.AcquireReader(t.Context(), target)
	second.Close()
	if len(readers) != 1 {
		t.Fatalf("credential not lent within its life: readers=%d", len(readers))
	}
	now = now.Add(time.Second)
	third, _ := source.AcquireReader(t.Context(), target)
	if len(readers) != 2 || readers[0].closed.Load() != 1 {
		t.Fatalf("credential lent within 30 seconds of expiry: readers=%d", len(readers))
	}
	third.Close()

	source.exchange = func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		reader := &countedReader{expires: now.Add(30 * time.Second)}
		readers = append(readers, reader)
		return reader, nil
	}
	source.cache.Drop()
	short, _ := source.AcquireReader(t.Context(), target)
	if short != readers[len(readers)-1] {
		t.Fatal("credential near expiry shared with other reads")
	}
	short.Close()
	if readers[len(readers)-1].closed.Load() != 1 {
		t.Fatal("unshared credential not closed by its read")
	}
}

func TestOwnerSourceMakesOneCredentialForReadsThatArriveTogether(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var readers []*countedReader
	source, target := reuseTestSource(time.Minute, &now, &readers)
	var exchanges atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	source.exchange = func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		if exchanges.Add(1) == 1 {
			close(started)
		}
		<-release
		return &countedReader{}, nil
	}
	const reads = 6
	var wg sync.WaitGroup
	results := make(chan officialspaces.ScopedDoer, reads)
	for range reads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reader, err := source.AcquireReader(t.Context(), target)
			if err != nil {
				t.Error(err)
				return
			}
			results <- reader
		}()
	}
	<-started
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(results)
	for reader := range results {
		reader.Close()
	}
	if got := exchanges.Load(); got != 1 {
		t.Fatalf("reads that arrived together made %d credentials", got)
	}

	// A read that gives up while waiting does not take a turn.
	source.cache.Drop()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.AcquireReader(ctx, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled read kept waiting: %v", err)
	}
}

func TestOwnerSourceHourlyExchangeCounts(t *testing.T) {
	for _, test := range []struct {
		name     string
		interval time.Duration
		reuse    time.Duration
		perTick  int
	}{
		{"calendar minute", time.Minute, 0, 1}, {"calendar five minutes", 5 * time.Minute, 0, 1},
		{"contacts minute", time.Minute, 2 * time.Minute, 1}, {"contacts five minutes", 5 * time.Minute, 2 * time.Minute, 1},
		{"calendar three repositories", time.Minute, 0, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now()
			var readers []*countedReader
			source, target := reuseTestSource(test.reuse, &now, &readers)
			source.exchange = func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
				r := &countedReader{expires: now.Add(10 * time.Minute)}
				readers = append(readers, r)
				return r, nil
			}
			for elapsed := time.Duration(0); elapsed < time.Hour; elapsed += test.interval {
				for range test.perTick {
					r, err := source.AcquireReader(t.Context(), target)
					if err != nil {
						t.Fatal(err)
					}
					r.Close()
				}
				now = now.Add(test.interval)
			}
			t.Logf("getDelegationToken=%d authorizeSpaceSync=%d per hour", len(readers), len(readers))
			if len(readers) != 6 {
				t.Fatalf("exchanges/hour=%d; want 6", len(readers))
			}
		})
	}
}

type boundCalendarSession struct {
	calendarSessionFake
	binding string
}

func (s *boundCalendarSession) CredentialBinding() string { return s.binding }

func TestOwnerSourceChecksGrantBeforeReusingCredential(t *testing.T) {
	now := time.Now()
	var readers []*countedReader
	source, target := reuseTestSource(0, &now, &readers)
	binding := "grant-a"
	denied := false
	source.acquire = func(context.Context) (calendarOwnerSession, error) {
		if denied {
			return nil, oauthclient.ErrReauthorizationRequired
		}
		return &boundCalendarSession{binding: binding}, nil
	}
	source.exchange = func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
		reader := &countedReader{expires: now.Add(10 * time.Minute)}
		readers = append(readers, reader)
		return reader, nil
	}
	for range 2 {
		reader, err := source.AcquireReader(t.Context(), target)
		if err != nil {
			t.Fatal(err)
		}
		reader.Close()
	}
	if len(readers) != 1 {
		t.Fatal("same grant exchanged twice")
	}
	binding = "grant-b"
	reader, err := source.AcquireReader(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	if len(readers) != 2 || readers[0].closed.Load() != 1 {
		t.Fatal("replacement reused prior grant")
	}
	denied = true
	if _, err := source.AcquireReader(t.Context(), target); !errors.Is(err, oauthclient.ErrReauthorizationRequired) || readers[1].closed.Load() != 1 {
		t.Fatal("revoked grant kept credential")
	}
}

func TestOwnerSourceAcquireFailurePreservesOtherBorrowers(t *testing.T) {
	for _, test := range []struct {
		cause  error
		denied bool
	}{
		{context.Canceled, false}, {context.DeadlineExceeded, false},
		{repository.NewRateLimitError(http.Header{}), false},
		{errors.New("temporary acquire failure"), false},
		{oauthclient.ErrReauthorizationRequired, true},
		{repository.ErrUnauthorized, true}, {repository.ErrRevoked, true},
		{repository.ErrTarget, true}, {mailbox.ErrIntegrity, true},
		{spacesdk.ErrVerification, true}, {spaceprovision.ErrSpaceNotFound, true},
		{&spaceprovision.StatusError{Status: 401}, true},
		{&spaceprovision.StatusError{Status: 403}, true},
		{&spaceprovision.StatusError{Status: 503}, false},
	} {
		cause := test.cause
		t.Run(cause.Error(), func(t *testing.T) {
			now := time.Now()
			var readers []*countedReader
			source, target := reuseTestSource(time.Hour, &now, &readers)
			source.acquire = func(context.Context) (calendarOwnerSession, error) {
				return &boundCalendarSession{binding: "grant"}, nil
			}
			held, err := source.AcquireReader(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			source.acquire = func(context.Context) (calendarOwnerSession, error) { return nil, cause }
			_, err = source.AcquireReader(t.Context(), target)
			if !errors.Is(err, cause) && !(repository.RateLimit(err) != nil && repository.RateLimit(cause) != nil) {
				t.Errorf("acquire error changed: got %v; want %v", err, cause)
			}
			response, readErr := held.Do(t.Context(), nil, "")
			if response != nil {
				response.Body.Close()
			}
			if test.denied {
				if !errors.Is(readErr, spacecredential.ErrCredentialClosed) {
					t.Fatalf("authorization loss retained borrower: %v", readErr)
				}
			} else {
				if readErr != nil {
					t.Fatalf("transient acquire failure invalidated borrower: %v", readErr)
				}
				source.acquire = func(context.Context) (calendarOwnerSession, error) {
					return &boundCalendarSession{binding: "grant"}, nil
				}
				next, err := source.AcquireReader(t.Context(), target)
				if err != nil {
					t.Fatal(err)
				}
				next.Close()
				if len(readers) != 1 {
					t.Fatalf("transient acquire failure forced %d exchanges", len(readers))
				}
			}
			source.cache.Drop()
		})
	}
}

func TestOwnerSourceCancelledSessionWaitKeepsBorrower(t *testing.T) {
	now := time.Now()
	var readers []*countedReader
	source, target := reuseTestSource(time.Hour, &now, &readers)
	source.acquire = func(context.Context) (calendarOwnerSession, error) {
		return &boundCalendarSession{binding: "grant"}, nil
	}
	held, err := source.AcquireReader(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	defer source.cache.Drop()
	waiting := make(chan struct{})
	source.acquire = func(ctx context.Context) (calendarOwnerSession, error) {
		close(waiting)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := source.AcquireReader(ctx, target); done <- err }()
	<-waiting
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("waiter: %v", err)
	}
	response, err := held.Do(t.Context(), nil, "")
	if response != nil {
		response.Body.Close()
	}
	if err != nil {
		t.Fatalf("cancelled waiter invalidated borrower: %v", err)
	}
}

func TestOwnerSourceMembershipWaitKeepsBorrower(t *testing.T) {
	for _, endpoint := range []string{"com.atproto.space.getSpace", "com.atproto.memberspace.listMembers"} {
		t.Run(endpoint, func(t *testing.T) {
			now := time.Now()
			var readers []*countedReader
			source, target := reuseTestSource(time.Hour, &now, &readers)
			held, err := source.AcquireReader(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			defer source.cache.Drop()
			waiting := make(chan struct{})
			doer := calendarMembershipDoer{acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) {
				close(waiting)
				<-ctx.Done()
				return nil, ctx.Err()
			}}
			source.acquire = func(ctx context.Context) (calendarOwnerSession, error) {
				management := sharedAccountSession{do: func(ctx context.Context, r *http.Request, method string) (*http.Response, error) {
					if method == endpoint {
						return doer.Do(ctx, r, method)
					}
					return &http.Response{StatusCode: 200, Request: r, Body: io.NopCloser(strings.NewReader(`{"space":"` + r.URL.Query().Get("space") + `","policy":{"$type":"com.atproto.memberspace.policy"}}`))}, nil
				}}
				inspector, err := spaceprovision.New(spaceprovision.Config{Origin: target.Origin, DID: target.RepoDID, SpaceKey: "personal", SpaceType: contacts.SpaceType}, &management)
				if err != nil {
					return nil, err
				}
				return nil, inspector.Verify(ctx)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := source.AcquireReader(ctx, target); done <- err }()
			select {
			case <-waiting:
			case err := <-done:
				t.Fatalf("membership did not wait for lease: %v", err)
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("waiter: %v", err)
			}
			response, err := held.Do(t.Context(), nil, "")
			if response != nil {
				response.Body.Close()
			}
			if err != nil {
				t.Fatalf("cancelled membership waiter invalidated borrower: %v", err)
			}
		})
	}
}
