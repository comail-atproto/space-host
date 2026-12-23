package authorityv3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

// Match onboardingbroker.MaxExplicitAccounts.
const maxAuthorityBindings = 12000

// Binding is one exact, preconfigured official-v3 mailbox authority. Request
// data can select only among these complete targets; it cannot construct a
// new provider destination or credential scope.
type Binding struct {
	Target Target
	Engine Engine
	// Sync is optional. Without it the mailbox is never offered to the sync service.
	Sync SyncSource
}

// Multiplexer checks the route's bearer token before reading the body.
// Most routes select an exact registered target from the request. The
// submission discovery route looks up the sole binding for the actor DID.
// A selected Handler repeats authentication and decodes the full request.
type Multiplexer struct {
	tokenHash           [sha256.Size]byte
	submissionInboxHash [sha256.Size]byte
	submissionRelayHash [sha256.Size]byte
	mu                  sync.RWMutex
	limit               int
	repositories        map[[2]string]struct{}
	byDID               map[string][]*Handler
	handlers            map[Target]*Handler
	sync                map[string]SyncSource
}

// NewMultiplexer constructs a bounded set of exact authority bindings behind
// one independent relay bearer.
func NewMultiplexer(token string, bindings []Binding) (*Multiplexer, error) {
	return NewMultiplexerWithSubmissionTokens(token, "", "", bindings)
}

// NewMultiplexerWithSubmissionTokens configures separate Inbox and Relay
// tokens for durable send records. Both tokens must be configured before
// a mailbox handler supports those operations.
func NewMultiplexerWithSubmissionTokens(token, inboxToken, relayToken string, bindings []Binding, limits ...int) (*Multiplexer, error) {
	limit := maxAuthorityBindings
	if len(limits) > 1 {
		return nil, errors.New("authorityv3: one account limit is required")
	}
	if len(limits) == 1 && limits[0] != 0 {
		limit = limits[0]
	}
	if limit < 1 || limit > 100000 {
		return nil, errors.New("authorityv3: account limit must be between 1 and 100000")
	}
	if !validBearer(token) || (inboxToken != "" && !validBearer(inboxToken)) || (relayToken != "" && !validBearer(relayToken)) ||
		(inboxToken != "" && inboxToken == token) || (relayToken != "" && (relayToken == token || relayToken == inboxToken)) {
		return nil, errors.New("authorityv3: exact bearer token is required")
	}
	if len(bindings) > limit {
		return nil, errors.New("authorityv3: exact bindings exceed the account limit")
	}
	mux := &Multiplexer{limit: limit, repositories: make(map[[2]string]struct{}, len(bindings)), byDID: make(map[string][]*Handler, len(bindings)),
		tokenHash:           sha256.Sum256([]byte(token)),
		submissionInboxHash: optionalTokenHash(inboxToken), submissionRelayHash: optionalTokenHash(relayToken),
		handlers: make(map[Target]*Handler, len(bindings)),
		sync:     make(map[string]SyncSource, len(bindings)),
	}
	for _, binding := range bindings {
		added, err := mux.AddBinding(binding)
		if err != nil {
			return nil, err
		}
		if !added {
			return nil, errors.New("authorityv3: duplicate exact target binding")
		}
	}
	return mux, nil
}

// AddBinding installs one complete target and engine atomically. Repeating an
// installed target is an idempotent no-op; requests can never observe a
// partially constructed authority handler.
func (mux *Multiplexer) AddBinding(binding Binding) (bool, error) {
	if mux == nil {
		return false, errors.New("authorityv3: multiplexer is required")
	}
	handler, err := newHandlerWithTokenHashes(mux.tokenHash, mux.submissionInboxHash, mux.submissionRelayHash, binding.Target, binding.Engine)
	if err != nil {
		return false, err
	}
	mux.mu.Lock()
	defer mux.mu.Unlock()
	if _, duplicate := mux.handlers[binding.Target]; duplicate {
		return false, nil
	}
	repository := [2]string{binding.Target.RepoDID, binding.Target.SpaceURI}
	if _, duplicate := mux.repositories[repository]; duplicate {
		return false, errors.New("authorityv3: repository already has an authority engine")
	}
	if len(mux.handlers) >= mux.limit {
		return false, errors.New("authorityv3: exact binding directory exceeds safety bound")
	}
	mux.handlers[binding.Target] = handler
	mux.repositories[repository] = struct{}{}
	mux.byDID[binding.Target.RepoDID] = append(mux.byDID[binding.Target.RepoDID], handler)
	mux.setSyncLocked(binding)
	return true, nil
}

func (mux *Multiplexer) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	if request.Method != http.MethodPost {
		response.Header().Set("Allow", http.MethodPost)
		writeError(response, http.StatusMethodNotAllowed, "MethodNotAllowed")
		return
	}
	isTargetResolution := request.URL.Path == "/v3/submissions/resolve"
	role := submissionRouteRole(request.URL.Path)
	authorized := false
	if mux != nil {
		if isTargetResolution {
			authorized = mux.authorizedWithHash(request.Header.Get("Authorization"), mux.submissionRelayHash)
		} else if role == "inbox" {
			authorized = mux.authorizedWithHash(request.Header.Get("Authorization"), mux.submissionInboxHash)
		} else if role == "relay" {
			authorized = mux.authorizedWithHash(request.Header.Get("Authorization"), mux.submissionRelayHash)
		} else {
			authorized = mux.authorized(request.Header.Get("Authorization"))
		}
	}
	if !authorized {
		writeError(response, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if request.URL.RawQuery != "" || !isJSONContentType(request.Header.Get("Content-Type")) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	request.Body = http.MaxBytesReader(response, request.Body, maxRequestBytes)
	body, err := io.ReadAll(request.Body)
	if err != nil {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	if isTargetResolution {
		spacesdk.AdmissionHandler(requestClass(request), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mux.resolveSubmissionTarget(r.Context(), w, body)
		})).ServeHTTP(response, request)
		return
	}
	var envelope struct {
		Target Target `json:"target"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if decoder.Decode(&envelope) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	mux.mu.RLock()
	handler, ok := mux.handlers[envelope.Target]
	mux.mu.RUnlock()
	if !ok {
		writeError(response, http.StatusBadRequest, "InvalidTarget")
		return
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	handler.ServeHTTP(response, request)
}

func (mux *Multiplexer) authorized(header string) bool {
	return mux.authorizedWithHash(header, mux.tokenHash)
}

func (mux *Multiplexer) authorizedWithHash(header string, tokenHash [sha256.Size]byte) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) || len(header) <= len(prefix) || len(header) > len(prefix)+16*1024 {
		return false
	}
	presented := sha256.Sum256([]byte(strings.TrimPrefix(header, prefix)))
	return tokenHash != [sha256.Size]byte{} && subtle.ConstantTimeCompare(presented[:], tokenHash[:]) == 1
}

func (mux *Multiplexer) resolveSubmissionTarget(ctx context.Context, response http.ResponseWriter, body []byte) {
	var input submissionTargetRequest
	if decodeStrict(bytes.NewReader(body), &input) != nil || input.Version != ProtocolVersion {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	if _, err := syntax.ParseDID(input.ActorDID); err != nil {
		writeError(response, http.StatusBadRequest, "InvalidActor")
		return
	}
	mux.mu.RLock()
	var match *Handler
	matches := mux.byDID[input.ActorDID]
	if len(matches) > 1 {
		mux.mu.RUnlock()
		writeError(response, http.StatusConflict, "AmbiguousTarget")
		return
	}
	if len(matches) == 1 {
		match = matches[0]
	}
	mux.mu.RUnlock()
	if match == nil || !match.hasSubmissionTokens() {
		writeError(response, http.StatusNotFound, "TargetUnavailable")
		return
	}
	capabilities, err := match.engine.Capabilities(ctx)
	if err != nil {
		writeError(response, http.StatusNotFound, "TargetUnavailable")
		return
	}
	_, supportsSubmission := match.engine.(SubmissionEngine)
	_, supportsMessageRead := match.engine.(SubmissionMessageEngine)
	grantEngine, hasGrantCheck := match.engine.(SubmissionGrantEngine)
	grant := false
	if hasGrantCheck {
		var grantErr error
		grant, grantErr = grantEngine.SubmissionCollectionsGranted(ctx)
		if grantErr != nil {
			writeError(response, http.StatusNotFound, "TargetUnavailable")
			return
		}
	}
	if !supportsSubmission || !supportsMessageRead || !hasGrantCheck || !grant || !capabilities.supports(match.target) {
		writeError(response, http.StatusNotFound, "TargetUnavailable")
		return
	}
	writeJSON(response, submissionTargetResponse{Version: ProtocolVersion, Target: match.target, Supported: true})
}

// MoveBinding switches both exact requests and submission discovery together.
// The durable write runs only after all preconditions for the swap pass.
func (mux *Multiplexer) MoveBinding(old Target, binding Binding, save func() error) error {
	expected := old
	expected.Origin = binding.Target.Origin
	if expected != binding.Target || old == expected || old.AuthorityCertificateSHA256 != "" || save == nil {
		return errors.New("authorityv3: invalid mailbox move")
	}
	handler, err := newHandlerWithTokenHashes(mux.tokenHash, mux.submissionInboxHash, mux.submissionRelayHash, binding.Target, binding.Engine)
	if err != nil {
		return err
	}
	mux.mu.Lock()
	defer mux.mu.Unlock()
	matches := mux.byDID[old.RepoDID]
	// A DNS failure during startup can leave the previous binding absent.
	if len(matches) == 0 {
		if len(mux.handlers) >= mux.limit {
			return errors.New("authorityv3: binding directory full")
		}
	} else if len(matches) != 1 || matches[0] != mux.handlers[old] {
		return errors.New("authorityv3: mailbox changed during move")
	}
	if err := save(); err != nil {
		return err
	}
	delete(mux.handlers, old)
	mux.handlers[binding.Target] = handler
	mux.repositories[[2]string{old.RepoDID, old.SpaceURI}] = struct{}{}
	mux.byDID[old.RepoDID] = []*Handler{handler}
	mux.setSyncLocked(binding)
	return nil
}
