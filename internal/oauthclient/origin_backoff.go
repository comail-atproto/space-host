package oauthclient

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Account cooldowns never delay another account without evidence of a shared limit.
var pinnedOriginBackoff = originBackoff{entries: make(map[string]originCooldown), origins: make(map[string]*sharedCooldown)}

type originCooldown struct {
	until    time.Time
	failures int
}

type sharedCooldown struct {
	observed time.Time
	members  map[string]time.Time
	until    time.Time
	probing  bool
}

type originBackoff struct {
	mu      sync.Mutex
	entries map[string]originCooldown
	origins map[string]*sharedCooldown
}

func cooldownKey(origin, account, route string) string {
	return origin + "\x00" + account + "\x00" + route
}

// admit allows one probe after a shared pause. Account deadlines still apply.
func (b *originBackoff) admit(origin, account, route string, now time.Time) (time.Duration, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if delay := b.entries[cooldownKey(origin, account, route)].until.Sub(now); delay > 0 {
		return delay, false
	}
	if account == "" {
		return 0, false
	}
	if shared := b.origins[origin]; shared != nil && !shared.until.IsZero() {
		if delay := shared.until.Sub(now); delay > 0 {
			return delay, false
		}
		if shared.probing {
			return time.Second, false
		}
		shared.probing = true
		return 0, true
	}
	return 0, false
}

func (b *originBackoff) observeAccount(origin, account, route string, response *http.Response, now time.Time, jitter time.Duration, probe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := cooldownKey(origin, account, route)
	entry := b.entries[key]
	if response == nil || response.StatusCode != http.StatusTooManyRequests {
		// A nonce challenge confirms that the PDS is accepting requests again.
		// Let OAuth retry immediately with its fresh proof and nonce.
		nonceChallenge := response != nil && response.StatusCode == http.StatusUnauthorized && response.Header.Get("DPoP-Nonce") != ""
		if response != nil && response.StatusCode >= 200 && response.StatusCode < 300 || nonceChallenge {
			if !now.Before(entry.until) {
				delete(b.entries, key)
			}
			if shared := b.origins[origin]; probe && shared != nil && shared.probing && !now.Before(shared.until) {
				delete(b.origins, origin)
			}
		} else if shared := b.origins[origin]; probe && shared != nil && shared.probing {
			shared.probing = false
			shared.until = now.Add(time.Second + jitter)
		}
		return
	}
	for key, value := range b.entries {
		if now.After(value.until.Add(10 * time.Minute)) {
			delete(b.entries, key)
		}
	}
	for key, shared := range b.origins {
		if !shared.probing && now.After(maxTime(shared.until, shared.observed).Add(time.Minute)) {
			delete(b.origins, key)
		}
	}
	entry.failures = min(entry.failures+1, 7)
	delay := min(time.Second<<(entry.failures-1), time.Minute)
	if retry, ok := retryAfterDelay(response.Header.Get("Retry-After"), now); ok {
		delay = max(delay, retry)
	}
	entry.until = maxTime(entry.until, now.Add(delay+jitter))
	b.entries[key] = entry
	// Anonymous discovery requests are not evidence of distinct member limits.
	if account == "" {
		return
	}
	if b.origins == nil {
		b.origins = make(map[string]*sharedCooldown)
	}
	shared := b.origins[origin]
	if shared == nil {
		shared = &sharedCooldown{members: make(map[string]time.Time)}
		b.origins[origin] = shared
	}
	for member, at := range shared.members {
		if now.Sub(at) > 10*time.Second {
			delete(shared.members, member)
		}
	}
	shared.members[account] = now
	shared.observed = now
	_, window := RateLimitSeconds(response.Header)
	if probe || len(shared.members) >= 3 || window > 0 && window <= 300 && !accountScoped(response.Header) {
		shared.until = now.Add(min(delay+jitter, time.Minute))
		shared.probing = false
	}
}

func accountScoped(header http.Header) bool {
	if strings.EqualFold(strings.Trim(header.Get("RateLimit-Scope"), "\" "), "account") {
		return true
	}
	for _, policy := range strings.Split(header.Get("RateLimit-Policy"), ",") {
		for _, part := range strings.Split(policy, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && strings.EqualFold(name, "scope") {
				switch strings.ToLower(strings.Trim(value, "\" ")) {
				case "account", "member", "user", "did":
					return true
				}
			}
		}
	}
	return false
}

// WithRateLimitAccount binds internal requests to their member, never a caller header.
func WithRateLimitAccount(ctx context.Context, account string) context.Context {
	return context.WithValue(ctx, rateLimitAccountKey{}, account)
}

type rateLimitAccountKey struct{}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Retry-After accepts either delta seconds or an HTTP date. Saturate values
// beyond time.Duration's range instead of overflowing into an immediate retry.
func retryAfterDelay(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value != "" && strings.Trim(value, "0123456789") == "" {
		seconds, err := strconv.ParseUint(value, 10, 64)
		const maxDelay = time.Duration(1<<63 - 1)
		if err != nil || seconds > uint64(maxDelay/time.Second) {
			return maxDelay - time.Second, true
		}
		return min(time.Duration(seconds)*time.Second, maxDelay-time.Second), true
	}
	date, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	return min(max(0, date.Sub(now)), time.Duration(1<<63-1)-time.Second), true
}

type originBackoffTransport struct {
	*http.Transport
	origin  string
	account string
}

func (t *originBackoffTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	account, _ := request.Context().Value(rateLimitAccountKey{}).(string)
	if account == "" {
		account = t.account
	}
	delay, probe := pinnedOriginBackoff.admit(t.origin, account, rateLimitRoute(request), time.Now())
	if delay > 0 {
		// Fail promptly rather than queue authenticated requests past their
		// credential or caller deadlines. Callers retain their own retry policy.
		header := make(http.Header)
		header.Set("Content-Type", "application/json")
		header.Set("Cache-Control", "no-store")
		header.Set("Retry-After", strconv.FormatInt(int64((delay-1)/time.Second)+1, 10))
		if request.Body != nil {
			_ = request.Body.Close()
		}
		return &http.Response{StatusCode: http.StatusTooManyRequests, Status: "429 Too Many Requests", Header: header, Body: io.NopCloser(strings.NewReader(`{"error":"RateLimitExceeded"}`)), Request: request}, nil
	}
	response, err := t.Transport.RoundTrip(request)
	pinnedOriginBackoff.observeAccount(t.origin, account, rateLimitRoute(request), response, time.Now(), time.Duration(rand.Int64N(int64(time.Second))), probe)
	return response, err
}

// Only fixed classes enter cooldown keys; caller-controlled paths cannot grow them.
func rateLimitRoute(request *http.Request) string {
	switch request.URL.Path {
	case "/xrpc/com.atproto.space.getDelegationToken", "/xrpc/com.atproto.space.authorizeSpaceSync":
		return "exchange"
	default:
		return "other"
	}
}

func bindRateLimitAccount(client *http.Client, account string) {
	if transport, ok := client.Transport.(*originBackoffTransport); ok {
		transport.account = account
	}
}
