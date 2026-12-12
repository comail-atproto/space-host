package spacecredential

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

type cacheTestReader struct {
	expires time.Time
	closed  bool
	err     error
}

func (r *cacheTestReader) ExpiresAt() time.Time { return r.expires }
func (r *cacheTestReader) Do(context.Context, *http.Request, string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, r.err
}
func (r *cacheTestReader) Close() { r.closed = true }

func TestReaderCacheDropsChangedGrantExpiryRevocationAndVerification(t *testing.T) {
	now := time.Now()
	cache := ReaderCache{Now: func() time.Time { return now }}
	var issued []*cacheTestReader
	acquire := func(context.Context) (Reader, error) {
		r := &cacheTestReader{expires: now.Add(10 * time.Minute)}
		issued = append(issued, r)
		return r, nil
	}
	first, _ := cache.Acquire(t.Context(), "grant-a", acquire)
	first.Close()
	second, _ := cache.Acquire(t.Context(), "grant-b", acquire)
	second.Close()
	if len(issued) != 2 || !issued[0].closed {
		t.Fatal("changed grant reused")
	}
	now = now.Add(10*time.Minute - 30*time.Second)
	third, _ := cache.Acquire(t.Context(), "grant-b", acquire)
	third.Close()
	if len(issued) != 3 || !issued[1].closed {
		t.Fatal("expiring credential reused")
	}
	for _, err := range []error{repository.ErrRevoked, spacesdk.ErrVerification} {
		reader, _ := cache.Acquire(t.Context(), "grant-b", acquire)
		issued[len(issued)-1].err = err
		_, got := reader.Do(t.Context(), nil, "")
		if !errors.Is(got, err) {
			t.Fatal(got)
		}
		reader.Close()
		if !issued[len(issued)-1].closed {
			t.Fatal("failed credential kept")
		}
		next, _ := cache.Acquire(t.Context(), "grant-b", acquire)
		next.Close()
	}
}

func TestReaderCacheSuppressesOnlyTheLimitedGrantUntilRetryAfter(t *testing.T) {
	now := time.Now()
	cache := ReaderCache{Now: func() time.Time { return now }}
	calls := 0
	failure := &AcquisitionError{status: 429, rateLimit: [2]int{601, 3601}}
	exchange := func(context.Context) (Reader, error) {
		calls++
		if calls == 1 {
			return nil, failure
		}
		return &cacheTestReader{expires: now.Add(10 * time.Minute)}, nil
	}
	if _, err := cache.Acquire(t.Context(), "alice", exchange); err == nil {
		t.Fatal("429 lost")
	}
	for range 10 {
		if _, err := cache.Acquire(t.Context(), "alice", exchange); err == nil {
			t.Fatal("429 lost")
		}
	}
	if calls != 1 {
		t.Fatalf("repeated limited exchange: calls=%d", calls)
	}
	now = now.Add(599 * time.Second)
	_, err := cache.Acquire(t.Context(), "alice", exchange)
	var limited *AcquisitionError
	if !errors.As(err, &limited) {
		t.Fatal("cached 429 lost")
	}
	if seconds, _ := limited.RetryAfterSeconds(); seconds != 1 {
		t.Fatalf("remaining retry=%d; want 1", seconds)
	}
	now = now.Add(time.Second)
	reader, err := cache.Acquire(t.Context(), "alice", exchange)
	if err != nil || calls != 2 {
		t.Fatalf("recovery: calls=%d err=%v", calls, err)
	}
	reader.Close()
	other := ReaderCache{Now: func() time.Time { return now }}
	reader, err = other.Acquire(t.Context(), "bob", exchange)
	if err != nil {
		t.Fatal("another member blocked")
	}
	reader.Close()
}

func TestReaderCacheWaitCanBeCancelled(t *testing.T) {
	cache := ReaderCache{}
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		reader, _ := cache.Acquire(t.Context(), "grant", func(context.Context) (Reader, error) {
			close(started)
			<-release
			return &cacheTestReader{expires: time.Now().Add(time.Hour)}, nil
		})
		if reader != nil {
			reader.Close()
		}
	}()
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, err := cache.Acquire(ctx, "grant", func(context.Context) (Reader, error) { t.Error("cancelled waiter exchanged"); return nil, nil })
	close(release)
	<-done
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled waiter: %v", err)
	}
}

func TestReaderCacheDropAlsoDiscardsAnExchangeInFlight(t *testing.T) {
	cache := ReaderCache{}
	started, release := make(chan struct{}), make(chan struct{})
	issued := &cacheTestReader{expires: time.Now().Add(time.Hour)}
	done := make(chan error, 1)
	go func() {
		reader, err := cache.Acquire(t.Context(), "grant", func(context.Context) (Reader, error) { close(started); <-release; return issued, nil })
		if reader != nil {
			reader.Close()
		}
		done <- err
	}()
	<-started
	cache.Drop()
	close(release)
	if err := <-done; err == nil || !issued.closed {
		t.Fatalf("dropped grant retained exchange: err=%v closed=%t", err, issued.closed)
	}
}

func TestReaderCacheRenewalLetsBorrowersFinish(t *testing.T) {
	now := time.Now()
	cache := ReaderCache{Now: func() time.Time { return now }}
	var issued []*cacheTestReader
	exchange := func(context.Context) (Reader, error) {
		r := &cacheTestReader{expires: now.Add(10 * time.Minute)}
		issued = append(issued, r)
		return r, nil
	}
	first, err := cache.Acquire(t.Context(), "grant", exchange)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	now = now.Add(10*time.Minute - 30*time.Second)
	second, err := cache.Acquire(t.Context(), "grant", exchange)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if len(issued) != 2 || issued[0].closed {
		t.Fatal("renewal closed active credential")
	}
	if _, err := first.Do(t.Context(), nil, ""); err != nil {
		t.Fatalf("active borrower failed after renewal: %v", err)
	}
	first.Close()
	if !issued[0].closed || issued[1].closed {
		t.Fatal("retired credential not closed on last release")
	}
	cache.Drop()
	if _, err := second.Do(t.Context(), nil, ""); !errors.Is(err, ErrCredentialClosed) {
		t.Fatal("explicit drop did not invalidate borrower")
	}
}

func TestReaderCacheDropInvalidatesRetiredBorrowers(t *testing.T) {
	for _, change := range []string{"drop", "grant replacement", "grant replacement after failed renewal"} {
		t.Run(change, func(t *testing.T) {
			now := time.Now()
			cache := ReaderCache{Now: func() time.Time { return now }}
			exchange := func(context.Context) (Reader, error) {
				return &cacheTestReader{expires: now.Add(10 * time.Minute)}, nil
			}
			first, _ := cache.Acquire(t.Context(), "grant", exchange)
			defer first.Close()
			now = now.Add(10*time.Minute - 30*time.Second)
			var second Reader
			if change == "grant replacement after failed renewal" {
				_, _ = cache.Acquire(t.Context(), "grant", func(context.Context) (Reader, error) { return nil, errors.New("exchange failed") })
			} else {
				second, _ = cache.Acquire(t.Context(), "grant", exchange)
				defer second.Close()
			}
			if change == "drop" {
				cache.Drop()
			} else {
				third, err := cache.Acquire(t.Context(), "new-grant", exchange)
				if err != nil {
					t.Fatal(err)
				}
				defer third.Close()
			}
			if _, err := first.Do(t.Context(), nil, ""); !errors.Is(err, ErrCredentialClosed) {
				t.Fatalf("retired borrower survived %s: %v", change, err)
			}
		})
	}
}

func TestReaderCacheRateLimitFallback(t *testing.T) {
	for _, test := range []struct {
		name      string
		encoded   int
		wantCalls int
	}{
		{"missing or invalid", 0, 1}, {"zero", 1, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now()
			cache := ReaderCache{Now: func() time.Time { return now }}
			calls := 0
			exchange := func(context.Context) (Reader, error) {
				calls++
				return nil, &AcquisitionError{status: 429, rateLimit: [2]int{test.encoded}}
			}
			for range 2 {
				_, err := cache.Acquire(t.Context(), "grant", exchange)
				if repository.RateLimit(err) == nil {
					t.Fatalf("rate limit lost: %v", err)
				}
			}
			if calls != test.wantCalls {
				t.Fatalf("exchanges=%d; want %d", calls, test.wantCalls)
			}
			now = now.Add(time.Second)
			_, _ = cache.Acquire(t.Context(), "grant", exchange)
			if calls != test.wantCalls+1 {
				t.Fatalf("exchange blocked after fallback: calls=%d", calls)
			}
		})
	}
}
