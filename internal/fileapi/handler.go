// Package fileapi serves the actor-private file HTTP contract.
package fileapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

const (
	FilesAudience     = "comail-space-host-files"
	apiPrefix         = "/files/api/v1"
	MaxUploadBytes    = fileauthority.MaxFileBytes
	MaxRequestBody    = ((MaxUploadBytes+2)/3)*4 + (1 << 20)
	maxControlBody    = 1 << 20
	maxInventoryBytes = 8 << 20
)

var ErrInvalid = errors.New("fileapi: invalid request")

type HandlerConfig struct {
	Issuer, ActorDID, SpaceURI, ProfileID, Epoch string
	Authorize                                    func(context.Context) (string, error)
}

var ErrAuthorizationRequired = errors.New("fileapi: authorization required")

// ErrProviderUnsupported means private file storage is disabled for the selected provider.
var ErrProviderUnsupported = errors.New("fileapi: private storage is disabled for this provider")

type ActorClaims struct {
	SpaceURI      string `json:"space_uri"`
	OwnerDID      string `json:"owner_did"`
	Epoch         string `json:"epoch"`
	ProfileID     string `json:"profile_id"`
	Method        string `json:"method"`
	RequestTarget string `json:"request_target"`
	BodySHA256    string `json:"body_sha256"`
	jwt.RegisteredClaims
}

// Access checks fresh actor-only membership with the separate file grant.
// Verify must release its OAuth session lease before any source operation.
type Access interface {
	Target() officialspaces.Target
	Verify(context.Context) error
}
type Handler struct {
	config    HandlerConfig
	key       ed25519.PublicKey
	authority *fileauthority.Authority
	acl       Access
	load      func(context.Context) (*fileauthority.Authority, Access, error)
	now       func() time.Time
}

func validHandlerConfig(config HandlerConfig, key ed25519.PublicKey) bool {
	issuer, err := url.Parse(config.Issuer)
	return err == nil && issuer.Scheme == "https" && issuer.Host != "" && issuer.User == nil && issuer.Path == "" && issuer.RawPath == "" && issuer.RawQuery == "" && !issuer.ForceQuery && issuer.Fragment == "" && len(key) == ed25519.PublicKeySize && config.ProfileID != "" && config.ActorDID != "" && officialspaces.ValidFilePersonalTarget(config.SpaceURI, config.Epoch) && strings.HasPrefix(config.SpaceURI, "at://"+config.ActorDID+"/space/")
}

func matchesAuthority(config HandlerConfig, authority *fileauthority.Authority, acl Access) bool {
	if authority == nil || acl == nil {
		return false
	}
	target := authority.Target()
	expected := officialspaces.Target{Origin: target.Origin, RepoDID: target.ActorDID, SpaceURI: target.SpaceURI, Epoch: config.Epoch}
	return target.ActorDID == config.ActorDID && target.SpaceURI == config.SpaceURI && acl.Target() == expected
}

func NewHandler(config HandlerConfig, key ed25519.PublicKey, authority *fileauthority.Authority, acl Access) (*Handler, error) {
	if !validHandlerConfig(config, key) || !matchesAuthority(config, authority, acl) {
		return nil, ErrInvalid
	}
	return &Handler{config: config, key: append(ed25519.PublicKey(nil), key...), authority: authority, acl: acl, now: time.Now}, nil
}

// NewLazyHandler validates the exact Inbox assertion before opening the vault.
func NewLazyHandler(config HandlerConfig, key ed25519.PublicKey, load func(context.Context) (*fileauthority.Authority, Access, error)) (*Handler, error) {
	if !validHandlerConfig(config, key) || load == nil {
		return nil, ErrInvalid
	}
	return &Handler{config: config, key: append(ed25519.PublicKey(nil), key...), load: load, now: time.Now}, nil
}

type putRequest struct {
	FileID      string `json:"fileId"`
	OperationID string `json:"operationId"`
	Name        string `json:"name"`
	MIMEType    string `json:"mimeType"`
	// Without bytes, the new version keeps the content of its one parent.
	Bytes    []byte   `json:"bytes"`
	Parents  []string `json:"parents"`
	ParentID string   `json:"parentId,omitempty"`
}
type tombstoneRequest struct {
	FileID        string   `json:"fileId"`
	OperationID   string   `json:"operationId"`
	ExpectedHeads []string `json:"expectedHeads"`
}
type downloadRequest struct {
	FileID     string `json:"fileId"`
	RevisionID string `json:"revisionId"`
}
type Inventory struct {
	ActorDID string               `json:"actorDID"`
	Files    []fileauthority.File `json:"files"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	if h == nil || r == nil || r.URL == nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	route := strings.TrimPrefix(r.URL.Path, apiPrefix+"/")
	if r.URL.Path != apiPrefix+"/"+route || route != "inventory" && route != "put" && route != "tombstone" && route != "download" && route != "authorization" {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	method := http.MethodPost
	if route == "inventory" {
		method = http.MethodGet
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Origin")) != 0 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	for name := range r.Header {
		if strings.HasPrefix(strings.ToLower(name), "sec-fetch-") {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}
	if route == "inventory" {
		if len(r.Header.Values("Content-Type")) != 0 {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	} else {
		values := r.Header.Values("Content-Type")
		media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if len(values) != 1 || err != nil || media != "application/json" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	token := r.Header.Get("Authorization")
	if !strings.HasPrefix(token, "Bearer ") {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	expectedDigest, valid := h.verifyHeader(strings.TrimPrefix(token, "Bearer "), r.Method, r.RequestURI)
	if !valid {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	limit := maxControlBody
	if route == "put" {
		limit = MaxRequestBody
	}
	if route == "inventory" {
		limit = 0
	}
	var body []byte
	var err error
	if r.Body != nil {
		defer r.Body.Close()
		body, err = io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	}
	defer clear(body)
	if err != nil || len(body) > limit || route != "inventory" && len(body) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	digest := sha256.Sum256(body)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(expectedDigest)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var put putRequest
	var tombstone tombstoneRequest
	var download downloadRequest
	switch route {
	case "authorization":
		err = DecodeRequest(body, &struct{}{})
	case "put":
		err = DecodeRequest(body, &put)
		defer clear(put.Bytes)
		if err == nil && (len(put.Bytes) > MaxUploadBytes || put.Parents == nil || put.Bytes == nil && len(put.Parents) != 1) {
			err = ErrInvalid
		}
	case "tombstone":
		err = DecodeRequest(body, &tombstone)
		if err == nil && tombstone.ExpectedHeads == nil {
			err = ErrInvalid
		}
	case "download":
		err = DecodeRequest(body, &download)
		if err == nil && (download.FileID == "" || download.RevisionID == "") {
			err = ErrInvalid
		}
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if route == "authorization" {
		if h.config.Authorize == nil {
			writeError(w, http.StatusServiceUnavailable, "files_unavailable")
			return
		}
		ticket, ticketErr := h.config.Authorize(ctx)
		if ticketErr != nil || len(ticket) != 43 {
			writeError(w, http.StatusServiceUnavailable, "files_unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Status string `json:"status"`
			Ticket string `json:"ticket"`
		}{"authorization_required", ticket})
		return
	}
	if h.load != nil {
		authority, acl, loadErr := h.load(ctx)
		if errors.Is(loadErr, ErrProviderUnsupported) {
			writeError(w, http.StatusNotImplemented, "provider_unsupported")
			return
		}
		if loadErr != nil || !matchesAuthority(h.config, authority, acl) {
			writeError(w, http.StatusServiceUnavailable, "files_unavailable")
			return
		}
		loaded := *h
		loaded.authority, loaded.acl, loaded.load = authority, acl, nil
		h = &loaded
	}
	if err = h.acl.Verify(ctx); err != nil {
		writeBackendError(w, err)
		return
	}
	var result any
	var file fileauthority.File
	var data []byte
	switch route {
	case "inventory":
		var state fileauthority.State
		state, err = h.authority.Recover(ctx)
		if err == nil {
			inventory := Inventory{ActorDID: h.config.ActorDID, Files: []fileauthority.File{}}
			for id, files := range state.Files {
				for _, entry := range files {
					if slices.Contains(state.Heads[id], entry.RevisionID) {
						inventory.Files = append(inventory.Files, entry)
					}
				}
			}
			sort.Slice(inventory.Files, func(i, j int) bool { return inventory.Files[i].RevisionID < inventory.Files[j].RevisionID })
			result = inventory
		}
	case "put":
		result, err = h.authority.Put(ctx, fileauthority.PutRequest{FileID: put.FileID, OperationID: put.OperationID, Name: put.Name, MIMEType: put.MIMEType, Bytes: put.Bytes, SameContent: put.Bytes == nil, Parents: put.Parents, ParentID: put.ParentID})
	case "tombstone":
		err = h.authority.Tombstone(ctx, fileauthority.TombstoneRequest{FileID: tombstone.FileID, OperationID: tombstone.OperationID, ExpectedHeads: tombstone.ExpectedHeads})
		result = struct {
			Deleted bool `json:"deleted"`
		}{true}
	case "download":
		file, data, err = h.authority.Download(ctx, download.FileID, download.RevisionID)
		defer clear(data)
	}
	// A policy change can race a source operation. Never acknowledge or release
	// bytes after the actor-only ACL ceases to hold, even if a write already landed.
	if aclErr := h.acl.Verify(ctx); aclErr != nil {
		writeBackendError(w, aclErr)
		return
	}
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if route == "download" {
		if len(data) > MaxUploadBytes {
			writeError(w, http.StatusServiceUnavailable, "files_unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": file.Name}))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded)+1 > maxInventoryBytes {
		writeError(w, http.StatusServiceUnavailable, "files_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(encoded, '\n'))
}

// verifyHeader rejects unauthenticated uploads before allocating their byte body.
func (h *Handler) verifyHeader(raw, method, target string) (string, bool) {
	return VerifyAssertion(h.config, h.key, FilesAudience, raw, method, target, h.now())
}

// VerifyAssertion checks the signed member, resource, request target and body digest.
// The caller must compare the returned digest with the bounded request body.
func VerifyAssertion(config HandlerConfig, key ed25519.PublicKey, audience, raw, method, target string, at time.Time) (string, bool) {
	if raw == "" || len(raw) > 8192 {
		return "", false
	}
	claims := new(ActorClaims)
	now := at.UTC()
	parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}), jwt.WithIssuer(config.Issuer), jwt.WithAudience(audience), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	token, err := parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodEdDSA || token.Header["typ"] != "JWT" {
			return nil, ErrInvalid
		}
		return key, nil
	})
	if err != nil || token == nil || !token.Valid || claims.IssuedAt == nil || claims.ExpiresAt == nil {
		return "", false
	}
	issued, expires := claims.IssuedAt.Time, claims.ExpiresAt.Time
	if !expires.After(issued) || expires.After(issued.Add(time.Minute)) || issued.After(now.Add(5*time.Second)) || expires.After(now.Add(65*time.Second)) || len(claims.Audience) != 1 || claims.Audience[0] != audience || len(claims.ID) < 16 || len(claims.ID) > 128 {
		return "", false
	}
	for _, c := range claims.ID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false
		}
	}
	if claims.Subject != config.ActorDID || claims.OwnerDID != config.ActorDID || claims.SpaceURI != config.SpaceURI || claims.Epoch != config.Epoch || claims.ProfileID != config.ProfileID || claims.Method != method || claims.RequestTarget != target {
		return "", false
	}
	if len(claims.BodySHA256) != sha256.Size*2 {
		return "", false
	}
	if _, err := hex.DecodeString(claims.BodySHA256); err != nil {
		return "", false
	}
	return claims.BodySHA256, true
}

// DecodeRequest rejects duplicate top-level fields, null values and unknown fields.
func DecodeRequest(body []byte, value any) error {
	if !utf8.Valid(body) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(body))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return ErrInvalid
		}
		seen[key] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return ErrInvalid
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}
func writeBackendError(w http.ResponseWriter, err error) {
	if limited := repository.RateLimit(err); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	switch {
	case errors.Is(err, ErrAuthorizationRequired):
		writeError(w, http.StatusConflict, "authorization_required")
	case errors.Is(err, fileauthority.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, repository.ErrUnauthorized):
		writeError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, fileauthority.ErrConflict), errors.Is(err, fileauthority.ErrTombstoned):
		writeError(w, http.StatusConflict, "conflict")
	case errors.Is(err, fileauthority.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, fileauthority.ErrNeedsUploadPermission):
		writeError(w, http.StatusRequestEntityTooLarge, "upload_permission_needed")
	case errors.Is(err, fileauthority.ErrFull):
		writeError(w, http.StatusRequestEntityTooLarge, "storage_full")
	case errors.Is(err, fileauthority.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large")
	default:
		writeError(w, http.StatusServiceUnavailable, "files_unavailable")
	}
}
func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{code})
}
