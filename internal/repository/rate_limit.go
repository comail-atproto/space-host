package repository

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RateLimitError carries only the delay before another read may be attempted.
// It does not retain the upstream error or any request or response data.
type RateLimitError struct{ retryAfter int }

func (*RateLimitError) Error() string                    { return "repository: rate limited" }
func (*RateLimitError) HTTPStatus() int                  { return http.StatusTooManyRequests }
func (e *RateLimitError) RetryAfterSeconds() (int, bool) { return e.retryAfter, true }

// RateLimit returns a safe rate limit, or nil for every other error.
func RateLimit(err error) *RateLimitError {
	var status interface{ HTTPStatus() int }
	if !errors.As(err, &status) || status.HTTPStatus() != http.StatusTooManyRequests {
		return nil
	}
	seconds := 1
	var bounded interface{ RetryAfterSeconds() (int, bool) }
	var upstream interface{ RetryAfterSeconds() int }
	if errors.As(err, &bounded) {
		if retry, ok := bounded.RetryAfterSeconds(); ok {
			seconds = retry
		}
	} else if errors.As(err, &upstream) {
		seconds = upstream.RetryAfterSeconds()
	}
	if seconds < 0 {
		seconds = 1
	}
	return &RateLimitError{retryAfter: min(seconds, 86400)}
}

// NewRateLimitError bounds Retry-After to one day, as the mailbox path does.
// Missing or invalid delays use one second so a caller can always back off.
func NewRateLimitError(header http.Header) *RateLimitError {
	value := strings.TrimSpace(header.Get("Retry-After"))
	seconds := 1
	if value != "" && strings.Trim(value, "0123456789") == "" {
		parsed, err := strconv.ParseUint(value, 10, 64)
		if errors.Is(err, strconv.ErrRange) || parsed > 86400 {
			seconds = 86400
		} else if err == nil {
			seconds = int(parsed)
		}
	} else if date, err := http.ParseTime(value); err == nil {
		delay := min(max(date.Sub(time.Now()), 0), 24*time.Hour)
		seconds = int((delay + time.Second - 1) / time.Second)
	}
	return &RateLimitError{retryAfter: min(max(seconds, 0), 86400)}
}
