package spacecredential

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Reader is a credential lease. Implementations must support concurrent reads.
type Reader interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
	Close()
}

// ReaderCache owns one credential for one exact target and validated grant.
// Callers must check current authorization before Acquire, including cache hits.
// Credentials and grants remain in memory only.
type ReaderCache struct {
	Now func() time.Time
	// MaxAge applies only to readers that do not expose their own expiry.
	MaxAge         time.Duration
	mu             sync.Mutex
	current        *readerEntry
	binding        string
	limited        error
	limitedBinding string
	limitedUntil   time.Time
	gate           chan struct{}
	setup          sync.Once
	generation     uint64
}

type readerEntry struct {
	reader     Reader
	binding    string
	until      time.Time
	users      int
	retired    bool
	invalid    bool
	generation uint64
}
type readerLease struct {
	cache *ReaderCache
	entry *readerEntry
	once  sync.Once
}

func (c *ReaderCache) clock() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *ReaderCache) Acquire(ctx context.Context, binding string, exchange func(context.Context) (Reader, error)) (Reader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.setup.Do(func() { c.gate = make(chan struct{}, 1) })
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c.mu.Lock()
	now := c.clock()
	if c.binding != binding {
		c.generation++
		c.binding = binding
	}
	if entry := c.current; entry != nil {
		renewal, ok := entry.reader.(interface{ NeedsRenewal(time.Time) bool })
		if entry.binding == binding && now.Before(entry.until) && (!ok || !renewal.NeedsRenewal(now)) {
			entry.users++
			c.mu.Unlock()
			return &readerLease{cache: c, entry: entry}, nil
		}
		c.retireLocked(entry, entry.binding != binding)
	}
	if c.limited != nil && c.limitedBinding == binding && now.Before(c.limitedUntil) {
		err := c.limited
		var failure *AcquisitionError
		if errors.As(err, &failure) {
			err = failure.WithRetryAfterSeconds(int((c.limitedUntil.Sub(now)-1)/time.Second) + 1)
		}
		c.mu.Unlock()
		return nil, err
	}
	generation := c.generation
	c.mu.Unlock()
	reader, err := exchange(ctx)
	if err != nil {
		if reader != nil {
			reader.Close()
		}
		var failure *AcquisitionError
		if errors.As(err, &failure) && failure.HTTPStatus() == 429 {
			seconds, ok := failure.RetryAfterSeconds()
			if !ok {
				seconds = 1
			}
			if seconds > 0 {
				c.mu.Lock()
				c.limited, c.limitedBinding, c.limitedUntil = err, binding, c.clock().Add(time.Duration(seconds)*time.Second)
				c.mu.Unlock()
			}
		}
		return nil, err
	}
	if reader == nil {
		return nil, errors.New("spacecredential: exchange returned no reader")
	}
	until := now.Add(c.MaxAge)
	if lifetime, ok := reader.(interface{ ExpiresAt() time.Time }); ok && !lifetime.ExpiresAt().IsZero() {
		until = lifetime.ExpiresAt().Add(-defaultCredentialRenewal)
	}
	c.mu.Lock()
	if c.generation != generation {
		c.mu.Unlock()
		reader.Close()
		return nil, ErrCredentialClosed
	}
	if !now.Before(until) || binding == "" {
		c.mu.Unlock()
		return reader, nil
	}
	entry := &readerEntry{reader: reader, binding: binding, until: until, users: 1, generation: generation}
	c.current = entry
	c.limited = nil
	c.mu.Unlock()
	return &readerLease{cache: c, entry: entry}, nil
}

// Drop removes a credential after authorization or repository verification fails.
func (c *ReaderCache) Drop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	if c.current != nil {
		c.retireLocked(c.current, true)
	}
}
func (c *ReaderCache) retireLocked(entry *readerEntry, invalid bool) {
	entry.invalid = entry.invalid || invalid
	if c.current == entry {
		c.current = nil
	}
	if !entry.retired {
		entry.retired = true
		if entry.users == 0 {
			entry.reader.Close()
		}
	}
}
func (r *readerLease) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	r.cache.mu.Lock()
	invalid := r.entry.invalid || r.entry.generation != r.cache.generation
	r.cache.mu.Unlock()
	if invalid {
		return nil, ErrCredentialClosed
	}
	response, err := r.entry.reader.Do(ctx, request, endpoint)
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) || response != nil && response.StatusCode == http.StatusUnauthorized || response == nil && err == nil {
		r.cache.mu.Lock()
		r.cache.retireLocked(r.entry, true)
		r.cache.mu.Unlock()
	}
	return response, err
}
func (r *readerLease) Close() {
	r.once.Do(func() {
		r.cache.mu.Lock()
		defer r.cache.mu.Unlock()
		r.entry.users--
		if r.entry.retired && r.entry.users == 0 {
			r.entry.reader.Close()
		}
	})
}

// ConcurrentReader borrows this lease until its owner closes it.
func (r *readerLease) ConcurrentReader() Reader { return r }
func (c *Credential) ConcurrentReader() Reader  { return c }

func (r *readerLease) Invalidate() {
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	r.cache.retireLocked(r.entry, true)
}
