package oauthclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	delegationEndpoint         = "com.atproto.space.getDelegationToken"
	maxDelegationResponseBytes = 16 * 1024
	maxDelegationTokenBytes    = 12 * 1024
)

var ErrDelegationConsumed = errors.New("oauthclient: delegation token already consumed")

type delegationHTTPError struct {
	status       int
	scopeMissing bool
	// name and challenge are raw upstream values; spacecredential filters
	// them through a fixed list before they reach a log.
	name, challenge string
	// rateLimit holds Retry-After and the policy window plus one; 0 is absent.
	rateLimit [2]int
}

func (e *delegationHTTPError) XRPCErrorName() string { return e.name }

// The seconds are -1 unless a 429 named them; see RateLimitSeconds.
func (e *delegationHTTPError) RetryAfterSeconds() int      { return e.rateLimit[0] - 1 }
func (e *delegationHTTPError) RateLimitWindowSeconds() int { return e.rateLimit[1] - 1 }
func (e *delegationHTTPError) AuthChallenge() string       { return e.challenge }

func (e *delegationHTTPError) Error() string {
	return fmt.Sprintf("oauthclient: delegation request failed with HTTP %d", e.status)
}

// The reference PDS answers 403 ScopeMissingError, and group hosts answer
// ScopeMissing, when the member's OAuth grant does not cover this Space. Only a new sign-in can change the grant.
// Other 403 answers may be temporary, so they keep their plain HTTP failure.
func (e *delegationHTTPError) Unwrap() error {
	if e.scopeMissing {
		return ErrReauthorizationRequired
	}
	return nil
}

// ScopeMissing reports an XRPC error name that only a new sign-in can clear.
func ScopeMissing(name string) bool {
	return name == "ScopeMissingError" || name == "ScopeMissing"
}

func (e *delegationHTTPError) HTTPStatus() int {
	if e.status < 100 || e.status > 599 {
		return 0
	}
	return e.status
}

// Delegation contains one short-lived, single-use official Spaces delegation.
// Its token is never stored or included in formatted output. Only Use releases it.
type Delegation struct {
	mu    sync.Mutex
	token string
	used  bool
}

func (d *Delegation) String() string   { return "oauthclient.Delegation(redacted)" }
func (d *Delegation) GoString() string { return "oauthclient.Delegation{redacted}" }

// Use releases the token to one callback and clears the reference before invoking
// it. The callback exchanges the token or sends it to the private sync service.
// It must not log or persist it.
func (d *Delegation) Use(exchange func(token string) error) error {
	if d == nil || exchange == nil {
		return ErrDelegationConsumed
	}
	d.mu.Lock()
	if d.used || d.token == "" {
		d.mu.Unlock()
		return ErrDelegationConsumed
	}
	d.used = true
	token := d.token
	d.token = ""
	d.mu.Unlock()
	return exchange(token)
}

// MintDelegation asks the pinned member PDS for a delegation over the one
// exact Space configured into this OAuth session. No request input can
// select another DID, space type, key, or origin.
func (d *SessionDoer) MintDelegation(ctx context.Context) (*Delegation, error) {
	if d == nil || d.profile == grantCalendarMembership || d.profile == grantDropbat || d.profile == grantAtdrive {
		return nil, repository.ErrUnauthorized
	}
	authority, spaceType := d.did, mailbox.MailboxSpaceType
	if d.inboxResource == InboxAtmail {
		spaceType = atmail.MailboxSpaceType
	} else if d.profile == grantCalendar || d.profile == grantCalendarAccount {
		authority = d.authorityDID
		var err error
		spaceType, err = calendarNamespace(false, d.calendarNamespace)
		if err != nil {
			return nil, err
		}
	} else if d.profile == grantCalendarPersonal || d.profile == grantCalendarPersonalSources {
		var err error
		spaceType, err = calendarNamespace(true, d.calendarNamespace)
		if err != nil {
			return nil, err
		}
	} else if d.profile == grantFilePersonal || d.profile == grantFilesAccount {
		spaceType = fileauthority.PersonalSpaceType
	} else if d.profile == grantContactsPersonal || d.profile == grantContactsAccount {
		spaceType = contacts.SpaceType
	} else if d.profile == grantAtmosphereMail {
		spaceType = incoming.SpaceType
	}
	did, rkey, err := parseSteadyTarget(authority, d.spaceKey)
	if err != nil {
		return nil, err
	}
	spaceURI := "at://" + did.String() + "/space/" + spaceType + "/" + rkey.String()
	target, err := url.Parse(d.origin + "/xrpc/" + delegationEndpoint)
	if err != nil {
		return nil, errors.New("oauthclient: construct delegation endpoint")
	}
	query := make(url.Values)
	query.Set("space", spaceuri.Wire(spaceURI))
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: construct delegation request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := d.Do(ctx, request, delegationEndpoint)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		var refusal struct {
			Error string `json:"error"`
		}
		failure := &delegationHTTPError{status: response.StatusCode}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		failure.scopeMissing = json.Unmarshal(data, &refusal) == nil && ScopeMissing(refusal.Error)
		failure.name = refusal.Error
		// Log only the fixed classification, never the upstream body or account.
		signal := "unrecognized"
		if failure.scopeMissing {
			signal = "scope_missing"
		}
		slog.Warn("member PDS refused delegation", "status", response.StatusCode, "signal", signal)
		return nil, failure
	}
	if response.StatusCode != http.StatusOK {
		var refusal struct {
			Error string `json:"error"`
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		_ = json.Unmarshal(data, &refusal)
		failure := &delegationHTTPError{status: response.StatusCode, name: refusal.Error}
		if response.StatusCode == http.StatusUnauthorized {
			failure.challenge = AuthChallenge(response.Header.Values("WWW-Authenticate"))
		}
		if response.StatusCode == http.StatusTooManyRequests {
			failure.rateLimit = rateLimitOf(response.Header)
		}
		return nil, &RequestFailure{"http_status", failure}
	}
	var output struct {
		Token string `json:"token"`
	}
	if err := decodeBoundedJSON(response.Body, maxDelegationResponseBytes, &output); err != nil {
		return nil, &RequestFailure{"schema", fmt.Errorf("oauthclient: invalid delegation response: %w", err)}
	}
	if !validCompactJWT(output.Token, maxDelegationTokenBytes) {
		return nil, &RequestFailure{"schema", errors.New("oauthclient: delegation response contained an invalid token")}
	}
	return &Delegation{token: output.Token}, nil
}

// AuthChallenge names a 401's WWW-Authenticate header: "none" when absent,
// "present" without an error parameter, or its raw error value.
func AuthChallenge(headers []string) string {
	if len(headers) == 0 {
		return "none"
	}
	for _, header := range headers {
		if value, found := challengeError(header); found {
			return value
		}
	}
	return "present"
}

// challengeError walks auth-params (RFC 9110 section 11.2) and returns the
// value of a top-level parameter named error, in any case, quoted or not.
// Text inside quoted strings is never read as a parameter.
func challengeError(header string) (string, bool) {
	for i := 0; i < len(header); {
		if strings.IndexByte(" \t,", header[i]) >= 0 {
			i++
			continue
		}
		if header[i] == '"' {
			_, i, _ = quotedString(header, i)
			continue
		}
		start := i
		for i < len(header) && strings.IndexByte(" \t,=\"", header[i]) < 0 {
			i++
		}
		name := header[start:i]
		for i < len(header) && (header[i] == ' ' || header[i] == '\t') {
			i++
		}
		if i >= len(header) || header[i] != '=' {
			continue // an auth scheme
		}
		// token68 ends in one or more "=" followed by a comma or the end.
		equals := i
		for equals < len(header) && header[equals] == '=' {
			equals++
		}
		next := equals
		for next < len(header) && (header[next] == ' ' || header[next] == '\t') {
			next++
		}
		if equals-i > 1 || next == len(header) || header[next] == ',' {
			i = next
			continue
		}
		i++
		for i < len(header) && (header[i] == ' ' || header[i] == '\t') {
			i++
		}
		var value string
		if i < len(header) && header[i] == '"' {
			var closed bool
			if value, i, closed = quotedString(header, i); !closed {
				return "", false
			}
		} else {
			valueStart := i
			for i < len(header) && strings.IndexByte(" \t,", header[i]) < 0 {
				i++
			}
			value = header[valueStart:i]
		}
		if strings.EqualFold(name, "error") {
			return value, true
		}
	}
	return "", false
}

// quotedString reads the quoted string that starts at header[start] and
// returns its unescaped text, the index after its closing quote, and whether
// that closing quote exists.
func quotedString(header string, start int) (string, int, bool) {
	var value strings.Builder
	for i := start + 1; i < len(header); i++ {
		switch header[i] {
		case '\\':
			if i+1 < len(header) {
				i++
				value.WriteByte(header[i])
			}
		case '"':
			return value.String(), i + 1, true
		default:
			value.WriteByte(header[i])
		}
	}
	return "", len(header), false
}

// RateLimitSeconds reads a 429's Retry-After and the w= window of its first
// RateLimit-Policy as whole seconds, clamped to one day. Retry-After also
// accepts an HTTP date. An absent or invalid value is -1.
func RateLimitSeconds(header http.Header) (retryAfter, window int) {
	window = -1
	policy, _, _ := strings.Cut(header.Get("RateLimit-Policy"), ",")
	for _, parameter := range strings.Split(policy, ";") {
		if name, value, found := strings.Cut(strings.TrimSpace(parameter), "="); found && strings.EqualFold(name, "w") {
			window = boundedSeconds(value)
			break
		}
	}
	retryAfter = boundedSeconds(header.Get("Retry-After"))
	if retryAfter < 0 {
		if date, err := http.ParseTime(strings.TrimSpace(header.Get("Retry-After"))); err == nil {
			delay := min(max(date.Sub(time.Now()), 0), 24*time.Hour)
			retryAfter = int((delay + time.Second - 1) / time.Second)
		}
	}
	return retryAfter, window
}

// rateLimitOf stores RateLimitSeconds plus one, so the zero value is absent.
func rateLimitOf(header http.Header) [2]int {
	retry, window := RateLimitSeconds(header)
	return [2]int{retry + 1, window + 1}
}

func boundedSeconds(value string) int {
	value = strings.TrimSpace(value)
	if value == "" || strings.Trim(value, "0123456789") != "" {
		return -1
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if errors.Is(err, strconv.ErrRange) || (err == nil && seconds > 86400) {
		return 86400
	}
	if err != nil {
		return -1
	}
	return int(seconds)
}

// WithDelegation mints one new single-use delegation and exposes it only to
// the supplied in-process credential exchange callback.
func (d *SessionDoer) WithDelegation(ctx context.Context, exchange func(token string) error) error {
	delegation, err := d.MintDelegation(ctx)
	if err != nil {
		return err
	}
	return delegation.Use(exchange)
}

func decodeBoundedJSON(body io.Reader, maximum int64, output any) error {
	data, err := io.ReadAll(io.LimitReader(body, maximum+1))
	if err != nil {
		return errors.New("read bounded JSON")
	}
	if int64(len(data)) > maximum {
		return errors.New("JSON response exceeded limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return errors.New("decode strict JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("JSON response contained trailing data")
	}
	return nil
}

func validCompactJWT(token string, maximum int) bool {
	if token == "" || len(token) > maximum || strings.ContainsAny(token, " \t\r\n") {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		if _, err := base64.RawURLEncoding.DecodeString(part); err != nil {
			return false
		}
	}
	return true
}
