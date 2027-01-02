// Package failurelog writes one safe line for each answer that failed, so an
// operator can find out why a request failed without seeing anything private.
//
// The line is built only from the fields below. Each text field comes from a
// fixed list, so a path, a query, an error text or an answer body can never
// reach the log. Comail's other apps write the same line. Space Host leaves the
// account out; the request ID ties its line to the one from Inbox.
package failurelog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// Header carries the request ID between the edge, the apps and the browser.
const Header = "X-Request-ID"

// Reason says in one word why a request failed.
type Reason string

const (
	Timeout        Reason = "timeout"
	Unreachable    Reason = "unreachable"
	RateLimited    Reason = "rate_limited"
	NeedsReconnect Reason = "needs_reconnect"
	PDSError       Reason = "pds_error"
	PDSUnavailable Reason = "pds_unavailable"
	BadAnswer      Reason = "bad_answer"
	UpstreamError  Reason = "upstream_error"
	Storage        Reason = "storage"
	Full           Reason = "full"
	Conflict       Reason = "conflict"
	Refused        Reason = "refused"
	NotConfigured  Reason = "not_configured"
	Cancelled      Reason = "cancelled"
	Panic          Reason = "panic"
	Unknown        Reason = "unknown"
)

var reasons = map[Reason]bool{
	Timeout: true, Unreachable: true, RateLimited: true, NeedsReconnect: true,
	PDSError: true, PDSUnavailable: true, BadAnswer: true, UpstreamError: true,
	Storage: true, Full: true, Conflict: true, Refused: true,
	NotConfigured: true, Cancelled: true, Panic: true,
}

// codes are the `error` words our own answers use. A word that is not here is
// logged as "other", because an answer can also repeat what a member typed.
var codes = func() map[string]bool {
	known := map[string]bool{}
	for _, code := range strings.Fields(`
		AmbiguousTarget Conflict CopyFailed InvalidActor InvalidRequest InvalidTarget MailboxNotFound
		MethodNotAllowed NativeCreateUnsupported NativeDraftUnsupported NativeIMAPUnsupported
		NativeInventorySummaryUnsupported NativeInventoryUnsupported NativeReadUnsupported
		NativeSubmissionUnsupported NotFound ReadFailed ReaderCompatibilityRequired ReauthorizationRequired
		ResourceLimit SetFailed SnapshotFailed SnapshotTooLarge StoreFailed SubmissionInventoryFailed
		SubmissionNotDue SubmissionReadFailed TargetUnavailable Unauthorized authorization_required conflict
		files_unavailable forbidden invalid_request method_not_allowed not_found provider_unsupported
		rate_limited storage_full too_large unauthorized unavailable unsupported upload_permission_needed
		AppendFailed SubmissionFailed InventoryFailed IMAPMailboxFailed PDSMoved ProviderUnavailable contacts_unavailable atmail_unavailable settings_unavailable sign_in_required read_only not_empty`) {
		known[code] = true
	}
	return known
}()

var methods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

type entry struct {
	ref string

	mu       sync.Mutex
	reason   Reason
	upstream int
	// from names the server that gave the last failure, so that a later good
	// answer from the same server clears it.
	from  string
	noted time.Time
}

type key struct{}

func from(ctx context.Context) *entry {
	found, _ := ctx.Value(key{}).(*entry)
	return found
}

// Ref returns the request's ID, or "" outside a request.
func Ref(ctx context.Context) string {
	if e := from(ctx); e != nil {
		return e.ref
	}
	return ""
}

// Because notes why the request is about to fail. It wins over what Answered saw.
func Because(ctx context.Context, reason Reason) {
	if e := from(ctx); e != nil {
		e.mu.Lock()
		e.reason, e.from = reason, ""
		e.mu.Unlock()
	}
}

// Handler writes the failure line for next. route must return a fixed name,
// never the path itself.
func Handler(app, version string, route func(*http.Request) string, next http.Handler) http.Handler {
	version = safeVersion(version)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		e := &entry{ref: validRef(r.Header.Get(Header))}
		answer := &recorder{ResponseWriter: w}
		w.Header().Set(Header, e.ref)
		request := r.WithContext(context.WithValue(r.Context(), key{}, e))
		defer func() {
			took := time.Since(started)
			crash := recover()
			if crash == http.ErrAbortHandler {
				panic(crash)
			}
			if crash != nil {
				// net/http would log the panic's text and the caller's address. The
				// type and the stack are enough to find the line of code.
				Because(request.Context(), Panic)
				log.Print(e.line(app, version, r.Method, route(r), http.StatusInternalServerError, "none", took))
				log.Printf("comail.panic: ref=%s type=%T\n%s", e.ref, crash, debug.Stack())
				panic(http.ErrAbortHandler)
			}
			name := route(r)
			if r.Context().Err() != nil {
				// The caller left. After a short time that is a closed page. After a
				// long time it is a request that hung, and its caller gave up.
				if answer.status != 0 && answer.status < 400 || took < longWait || strings.HasSuffix(name, "/changes") {
					return
				}
				Because(request.Context(), Cancelled)
				answer.status = statusCallerLeft
			} else if !e.worthLogging(answer.status) {
				return
			}
			if code := answer.code(); !reconnect[code] {
				log.Print(e.line(app, version, r.Method, name, answer.status, code, took))
			}
		}()
		next.ServeHTTP(answer, request)
	})
}

// longWait is when a caller that left was most likely waiting, not reading on.
const longWait = 5 * time.Second

// statusCallerLeft is what nginx logs for a caller that left.
const statusCallerLeft = 499

// reconnect are the answers for an account that must sign in again. An open tab
// asks again every few seconds and gets the same answer.
// Inbox writes that line, because it knows the account.
var reconnect = map[string]bool{"PDSMoved": true, "ReauthorizationRequired": true, "authorization_required": true}

// worthLogging leaves out normal answers that a check can ask for every minute:
// 401 (signed out), 404 (not there) and 501 (this PDS can't do it). They do count
// when they hide that another server had a fault.
func (e *entry) worthLogging(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusNotFound, http.StatusNotImplemented:
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.reason == Timeout || e.reason == Unreachable || e.reason == PDSUnavailable
	}
	return status >= 400
}

func (e *entry) line(app, version, method, route string, status int, code string, took time.Duration) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !methods[method] {
		method = "OTHER"
	}
	reason := fromCode(code)
	if reason == "" {
		reason = e.reason
	}
	if !reasons[reason] {
		reason = fromStatus(status)
	}
	line := fmt.Sprintf("comail.failure: v=1 ref=%s app=%s version=%s method=%s route=%s status=%d code=%s reason=%s",
		e.ref, app, version, method, route, status, code, reason)
	if e.upstream != 0 {
		line += fmt.Sprintf(" upstream_status=%d", e.upstream)
	}
	line += fmt.Sprintf(" ms=%d", took.Milliseconds())
	return line
}

// fromCode gives the reason of a code that leaves no doubt.
func fromCode(code string) Reason {
	if reconnect[code] {
		return NeedsReconnect
	}
	switch code {
	case "storage_full":
		return Full
	case "not_configured":
		return NotConfigured
	}
	return ""
}

// fromStatus is used when nothing noted a reason.
func fromStatus(status int) Reason {
	switch status {
	case http.StatusTooManyRequests:
		return RateLimited
	case http.StatusConflict, http.StatusPreconditionFailed:
		return Conflict
	case http.StatusInsufficientStorage:
		return Full
	}
	if status < 500 {
		return Refused
	}
	return Unknown
}

func validRef(ref string) string {
	if len(ref) == 32 && strings.Trim(ref, "0123456789abcdef") == "" {
		return ref
	}
	var fresh [16]byte
	_, _ = rand.Read(fresh[:])
	return hex.EncodeToString(fresh[:])
}

func safeVersion(version string) string {
	if version == "" || len(version) > 128 || strings.Trim(version, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._-") != "" {
		return "unknown"
	}
	return version[:min(len(version), 40)]
}

// Answered notes what a PDS answered to a call that started at started, or why it
// gave no answer. It gets the status only, never the answer.
func Answered(ctx context.Context, server string, started time.Time, status int, err error) {
	e := from(ctx)
	// A cancelled call is the result of another failure, not the cause.
	if e == nil || errors.Is(err, context.Canceled) {
		return
	}
	switch {
	case err != nil:
		e.note(server, NetworkReason(err), 0)
	case status == http.StatusTooManyRequests:
		e.note(server, RateLimited, status)
	case status == http.StatusUnauthorized:
		e.note(server, NeedsReconnect, status)
	case status >= 500:
		e.note(server, PDSUnavailable, status)
	case status >= 400:
		e.note(server, PDSError, status)
	default:
		// A call that ran beside the failed one says nothing about it.
		e.mu.Lock()
		if e.from == server && started.After(e.noted) {
			e.reason, e.upstream, e.from = "", 0, ""
		}
		e.mu.Unlock()
	}
}

// Body notes an answer of a PDS that stopped halfway.
func Body(ctx context.Context, server string, answer io.ReadCloser) io.ReadCloser {
	if from(ctx) == nil {
		return answer
	}
	return &body{answer, ctx, server}
}

type body struct {
	io.ReadCloser
	ctx    context.Context
	server string
}

func (b *body) Read(data []byte) (int, error) {
	n, err := b.ReadCloser.Read(data)
	if err != nil && err != io.EOF {
		Answered(b.ctx, b.server, time.Time{}, 0, err)
	}
	return n, err
}

func (e *entry) note(server string, reason Reason, status int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reason, e.upstream, e.from = reason, status, server
	e.noted = time.Now()
}

// NetworkReason says why a call got no answer. The error itself can name a URL.
func NetworkReason(err error) Reason {
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return Timeout
	}
	return Unreachable
}

// bodyLimit is more than any of our error answers needs.
const bodyLimit = 4 << 10

// recorder keeps the status and, for a failure, the start of the answer. Only
// a known code word is ever taken from it.
type recorder struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (w *recorder) WriteHeader(status int) {
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *recorder) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.status >= 400 && len(w.body) < bodyLimit {
		w.body = append(w.body, data[:min(len(data), bodyLimit-len(w.body))]...)
	}
	return w.ResponseWriter.Write(data)
}

func (w *recorder) Flush() { _ = http.NewResponseController(w.ResponseWriter).Flush() }

// Unwrap lets http.ResponseController reach the server's own writer.
func (w *recorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *recorder) code() string {
	var answer struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(w.body, &answer) != nil || len(answer.Error) == 0 {
		return "none"
	}
	var code string
	if json.Unmarshal(answer.Error, &code) != nil || !codes[code] {
		return "other"
	}
	return code
}
