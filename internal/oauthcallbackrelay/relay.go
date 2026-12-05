// Package oauthcallbackrelay provides a default-off public OAuth callback
// rendezvous for operator-run hosted certification. It never receives PKCE,
// DPoP, access-token, refresh-token, or encrypted-vault material.
package oauthcallbackrelay

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	indigooauth "github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const (
	ProvisioningMetadataPath = "/certification/oauth/provision/client-metadata.json"
	SteadyMetadataPath       = "/certification/oauth/steady/client-metadata.json"
	ProvisioningCallbackPath = "/certification/oauth/provision/callback"
	SteadyCallbackPath       = "/certification/oauth/steady/callback"
	RegisterPath             = "/certification/operator/register"
	TakePath                 = "/certification/operator/take"

	maxOperatorBodyBytes  = 4096
	maxCallbackQueryBytes = 8192
)

const (
	provisioningScope = "atproto " +
		"space:email.atmos.mailbox?authority=*&skey=*" +
		"&collection=email.atmos.folderOperation" +
		"&collection=email.atmos.folderRevision" +
		"&collection=email.atmos.message" +
		"&collection=email.atmos.messageStateOperation" +
		"&collection=email.atmos.messageStateRevision" +
		"&collection=email.atmos.submissionIntent" +
		"&collection=email.atmos.submissionAttempt" +
		"&collection=email.atmos.submissionResult" +
		"&collection=email.atmos.imapIdentity" +
		"&action=read&manage=create"
	steadyScope = "atproto blob:message/rfc822 " +
		"space:email.atmos.mailbox?authority=*&skey=*" +
		"&collection=email.atmos.folderOperation" +
		"&collection=email.atmos.folderRevision" +
		"&collection=email.atmos.message" +
		"&collection=email.atmos.messageStateOperation" +
		"&collection=email.atmos.messageStateRevision" +
		"&collection=email.atmos.submissionIntent" +
		"&collection=email.atmos.submissionAttempt" +
		"&collection=email.atmos.submissionResult" +
		"&collection=email.atmos.imapIdentity" +
		"&action=read&action=create"
)

type Profile string

const (
	ProvisioningProfile Profile = "provision"
	SteadyProfile       Profile = "steady"
)

type Config struct {
	Origin        string
	OperatorToken string
	TTL           time.Duration
	MaxPending    int
	Now           func() time.Time
}

type entry struct {
	profile       Profile
	expires       time.Time
	callbackQuery string
}

type Handler struct {
	mu       sync.Mutex
	origin   string
	token    string
	ttl      time.Duration
	max      int
	now      func() time.Time
	pending  map[string]entry
	metadata map[string]indigooauth.ClientMetadata
}

func New(config Config) (*Handler, error) {
	origin, err := cleanHTTPSOrigin(config.Origin)
	if err != nil || len(config.OperatorToken) < 32 || len(config.OperatorToken) > 4096 ||
		config.TTL <= 0 || config.TTL > time.Hour || config.MaxPending < 1 || config.MaxPending > 128 {
		return nil, errors.New("oauthcallbackrelay: invalid configuration")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	handler := &Handler{
		origin: origin, token: config.OperatorToken, ttl: config.TTL, max: config.MaxPending,
		now: now, pending: make(map[string]entry, config.MaxPending),
	}
	handler.metadata = map[string]indigooauth.ClientMetadata{
		ProvisioningMetadataPath: clientMetadata(origin+ProvisioningMetadataPath, origin+ProvisioningCallbackPath, provisioningScope),
		SteadyMetadataPath:       clientMetadata(origin+SteadyMetadataPath, origin+SteadyCallbackPath, steadyScope),
	}
	return handler, nil
}

func (handler *Handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if handler == nil || request == nil {
		http.NotFound(response, request)
		return
	}
	switch request.URL.Path {
	case ProvisioningMetadataPath, SteadyMetadataPath:
		if request.Method != http.MethodGet {
			methodNotAllowed(response, http.MethodGet)
			return
		}
		handler.serveMetadata(response, request)
	case ProvisioningCallbackPath, SteadyCallbackPath:
		if request.Method != http.MethodGet {
			methodNotAllowed(response, http.MethodGet)
			return
		}
		handler.capture(response, request)
	case RegisterPath:
		if request.Method != http.MethodPost {
			methodNotAllowed(response, http.MethodPost)
			return
		}
		handler.register(response, request)
	case TakePath:
		if request.Method != http.MethodPost {
			methodNotAllowed(response, http.MethodPost)
			return
		}
		handler.take(response, request)
	default:
		http.NotFound(response, request)
	}
}

func (handler *Handler) serveMetadata(response http.ResponseWriter, request *http.Request) {
	if request.URL.Fragment != "" || request.URL.ForceQuery {
		http.NotFound(response, request)
		return
	}
	metadata, ok := handler.metadata[request.URL.Path]
	if !ok {
		http.NotFound(response, request)
		return
	}
	if request.URL.RawQuery != "" {
		authority, key, err := oauthclient.ParseMetadataTarget(request.URL.RawQuery)
		if err != nil {
			http.NotFound(response, request)
			return
		}
		var scopes []string
		if request.URL.Path == ProvisioningMetadataPath {
			scopes, err = oauthclient.ProvisioningScopes(authority, key)
		} else {
			scopes, err = oauthclient.MailboxScopes(authority, key)
		}
		if err != nil {
			http.NotFound(response, request)
			return
		}
		metadata.ClientID += "?" + request.URL.RawQuery
		metadata.Scope = strings.Join(scopes, " ")
	}
	writeJSON(response, http.StatusOK, metadata)
}

type operatorRequest struct {
	Version int     `json:"version"`
	Profile Profile `json:"profile"`
	State   string  `json:"state"`
}

func (handler *Handler) register(response http.ResponseWriter, request *http.Request) {
	if !handler.authorized(request) {
		unauthorized(response)
		return
	}
	var input operatorRequest
	if decodeOperatorRequest(request, &input) != nil || input.Version != 1 || !validProfile(input.Profile) || !validState(input.State) {
		writeProblem(response, http.StatusBadRequest, "invalid request")
		return
	}

	handler.mu.Lock()
	defer handler.mu.Unlock()
	now := handler.now().UTC()
	handler.expireLocked(now)
	if existing, ok := handler.pending[input.State]; ok {
		if existing.profile != input.Profile || existing.callbackQuery != "" {
			writeProblem(response, http.StatusConflict, "state unavailable")
			return
		}
		response.WriteHeader(http.StatusNoContent)
		return
	}
	if len(handler.pending) >= handler.max {
		writeProblem(response, http.StatusServiceUnavailable, "relay capacity unavailable")
		return
	}
	handler.pending[input.State] = entry{profile: input.Profile, expires: now.Add(handler.ttl)}
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(http.StatusNoContent)
}

func (handler *Handler) capture(response http.ResponseWriter, request *http.Request) {
	if len(request.URL.RawQuery) == 0 || len(request.URL.RawQuery) > maxCallbackQueryBytes || request.URL.Fragment != "" {
		writeProblem(response, http.StatusBadRequest, "invalid OAuth callback")
		return
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeProblem(response, http.StatusBadRequest, "invalid OAuth callback")
		return
	}
	if !validCallback(values) {
		writeProblem(response, http.StatusBadRequest, "invalid OAuth callback")
		return
	}
	profile := profileForCallback(request.URL.Path)
	state := values.Get("state")

	handler.mu.Lock()
	now := handler.now().UTC()
	handler.expireLocked(now)
	registered, ok := handler.pending[state]
	if !ok || registered.profile != profile {
		handler.mu.Unlock()
		writeProblem(response, http.StatusGone, "OAuth callback unavailable")
		return
	}
	if registered.callbackQuery != "" {
		handler.mu.Unlock()
		writeProblem(response, http.StatusConflict, "OAuth callback already captured")
		return
	}
	registered.callbackQuery = values.Encode()
	handler.pending[state] = registered
	handler.mu.Unlock()

	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "text/plain; charset=utf-8")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	response.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(response, "Comail captured the certification callback. You may close this tab.\n")
}

func (handler *Handler) take(response http.ResponseWriter, request *http.Request) {
	if !handler.authorized(request) {
		unauthorized(response)
		return
	}
	var input operatorRequest
	if decodeOperatorRequest(request, &input) != nil || input.Version != 1 || !validProfile(input.Profile) || !validState(input.State) {
		writeProblem(response, http.StatusBadRequest, "invalid request")
		return
	}

	handler.mu.Lock()
	defer handler.mu.Unlock()
	now := handler.now().UTC()
	handler.expireLocked(now)
	registered, ok := handler.pending[input.State]
	if !ok || registered.profile != input.Profile {
		writeProblem(response, http.StatusGone, "OAuth callback unavailable")
		return
	}
	if registered.callbackQuery == "" {
		writeJSON(response, http.StatusAccepted, map[string]any{"version": 1, "status": "pending"})
		return
	}
	delete(handler.pending, input.State)
	writeJSON(response, http.StatusOK, map[string]any{"version": 1, "callbackQuery": registered.callbackQuery})
}

func (handler *Handler) authorized(request *http.Request) bool {
	presented := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
	if presented == "" || len(presented) != len(handler.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(handler.token)) == 1
}

func (handler *Handler) expireLocked(now time.Time) {
	for state, item := range handler.pending {
		if !item.expires.After(now) {
			delete(handler.pending, state)
		}
	}
}

func clientMetadata(clientID, callback, scope string) indigooauth.ClientMetadata {
	applicationType := "web"
	return oauthclient.WithInboxBranding(indigooauth.ClientMetadata{
		ClientID: clientID, ApplicationType: &applicationType,
		GrantTypes: []string{"authorization_code", "refresh_token"}, Scope: scope,
		ResponseTypes: []string{"code"}, RedirectURIs: []string{callback},
		TokenEndpointAuthMethod: "none", DPoPBoundAccessTokens: true,
	})
}

func cleanHTTPSOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.Port() != "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ToLower(parsed.Hostname()) != parsed.Hostname() {
		return "", errors.New("invalid HTTPS origin")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func decodeOperatorRequest(request *http.Request, output *operatorRequest) error {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("JSON required")
	}
	data, err := io.ReadAll(io.LimitReader(request.Body, maxOperatorBodyBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxOperatorBodyBytes {
		return errors.New("invalid body")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing body")
	}
	return nil
}

func validCallback(values url.Values) bool {
	allowed := map[string]bool{"state": true, "iss": true, "code": true, "error": true, "error_description": true}
	for field, items := range values {
		if !allowed[field] || len(items) != 1 || len(items[0]) > 4096 || hasControl(items[0]) {
			return false
		}
	}
	if !validState(values.Get("state")) || !validIssuer(values.Get("iss")) {
		return false
	}
	code, oauthError := values.Get("code"), values.Get("error")
	if (code == "") == (oauthError == "") {
		return false
	}
	if code != "" && (len(code) < 8 || values.Get("error_description") != "") {
		return false
	}
	if oauthError != "" && !validOAuthError(oauthError) {
		return false
	}
	return true
}

func validIssuer(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 {
		return false
	}
	issuer, err := url.Parse(raw)
	return err == nil && issuer.Scheme == "https" && issuer.Hostname() != "" && issuer.User == nil && issuer.Fragment == ""
}

func validState(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func validOAuthError(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func hasControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func validProfile(profile Profile) bool {
	return profile == ProvisioningProfile || profile == SteadyProfile
}

func profileForCallback(path string) Profile {
	if path == ProvisioningCallbackPath {
		return ProvisioningProfile
	}
	return SteadyProfile
}

func unauthorized(response http.ResponseWriter) {
	response.Header().Set("WWW-Authenticate", `Bearer realm="comail-certification"`)
	writeProblem(response, http.StatusUnauthorized, "unauthorized")
}

func methodNotAllowed(response http.ResponseWriter, allowed string) {
	response.Header().Set("Allow", allowed)
	writeProblem(response, http.StatusMethodNotAllowed, "method not allowed")
}

func writeProblem(response http.ResponseWriter, status int, message string) {
	writeJSON(response, status, map[string]any{"version": 1, "error": message})
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
