// Package dropbatapi lets Inbox list, open and change a member's dropb.at files.
package dropbatapi

import (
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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/dropbat"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	// Prefix sits below the Files API, so it needs no route of its own.
	Prefix   = "/files/api/v1/dropbat/"
	Audience = "comail-space-host-dropbat"
	// Epoch names this contract in the signed request.
	Epoch = "dropbat-read-v1"

	maxRequestBytes   = 4096
	maxInventoryBytes = 8 << 20
)

// Drive is one member's dropb.at connection.
type Drive interface {
	List(ctx context.Context, changes bool) (dropbat.Inventory, error)
	Version(ctx context.Context, changes bool) (string, error)
	Download(ctx context.Context, id string) (dropbat.Entry, []byte, error)
	Authorize(ctx context.Context, changes bool) (ticket string, err error)
	Disconnect(context.Context) error
	Change(ctx context.Context, action string, request Request) (dropbat.Entry, error)
}

// Request is the body of a route. Each route takes only its own fields.
type Request struct {
	ID       string  `json:"id,omitempty"`
	Revision string  `json:"revision,omitempty"`
	Key      string  `json:"key,omitempty"`
	Name     *string `json:"name,omitempty"`
	ParentID *string `json:"parentId,omitempty"`
	MIMEType string  `json:"mimeType,omitempty"`
	Bytes    []byte  `json:"bytes,omitempty"`
	// Changes asks for what the member needs to change files.
	Changes bool `json:"changes,omitempty"`
}

type route struct {
	needs, allows []string
	limit         int64
}

var routes = map[string]route{
	"inventory":     {allows: []string{"changes"}, limit: maxRequestBytes},
	"version":       {allows: []string{"changes"}, limit: maxRequestBytes},
	"authorization": {allows: []string{"changes"}, limit: maxRequestBytes},
	"disconnect":    {limit: maxRequestBytes},
	"download":      {needs: []string{"id"}, limit: maxRequestBytes},
	"upload":        {needs: []string{"key", "name", "mimeType", "bytes"}, allows: []string{"parentId"}, limit: fileapi.MaxRequestBody},
	"folder":        {needs: []string{"key", "name"}, allows: []string{"parentId"}, limit: maxRequestBytes},
	"update":        {needs: []string{"id", "revision"}, allows: []string{"name", "parentId"}, limit: maxRequestBytes},
	"replace":       {needs: []string{"id", "revision", "mimeType", "bytes"}, limit: fileapi.MaxRequestBody},
	"delete":        {needs: []string{"id", "revision"}, limit: maxRequestBytes},
}

func (r route) decode(body []byte, input *Request) error {
	var fields map[string]json.RawMessage
	if err := fileapi.DecodeRequest(body, input); err != nil {
		return err
	}
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	for _, name := range r.needs {
		if _, found := fields[name]; !found {
			return fileapi.ErrInvalid
		}
	}
	for name := range fields {
		if !slices.Contains(r.needs, name) && !slices.Contains(r.allows, name) {
			return fileapi.ErrInvalid
		}
	}
	return nil
}

type Handler struct {
	Config fileapi.HandlerConfig
	Key    ed25519.PublicKey
	Drive  Drive
	Now    func() time.Time
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	action, found := strings.CutPrefix(r.URL.Path, Prefix)
	route, known := routes[action]
	if !found || !known || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		problem(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		problem(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest, valid := "", false
	if bearer && len(r.Header.Values("Authorization")) == 1 && len(r.Header.Values("Origin")) == 0 {
		digest, valid = fileapi.VerifyAssertion(h.Config, h.Key, Audience, token, r.Method, r.RequestURI, h.Now())
	}
	if !valid {
		problem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Body == nil {
		problem(w, http.StatusBadRequest, "invalid_request")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, route.limit+1))
	defer clear(body)
	if err != nil || int64(len(body)) > route.limit {
		problem(w, http.StatusBadRequest, "invalid_request")
		return
	}
	actual := sha256.Sum256(body)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(actual[:])), []byte(digest)) != 1 {
		problem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var input Request
	defer func() { clear(input.Bytes) }()
	if route.decode(body, &input) != nil {
		problem(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var result any
	switch action {
	case "inventory":
		result, err = h.Drive.List(ctx, input.Changes)
	case "version":
		var version string
		version, err = h.Drive.Version(ctx, input.Changes)
		result = map[string]string{"version": version}
	case "authorization":
		var ticket string
		ticket, err = h.Drive.Authorize(ctx, input.Changes)
		result = map[string]string{"status": "authorization_required", "ticket": ticket}
	case "disconnect":
		err = h.Drive.Disconnect(ctx)
		result = map[string]bool{"disconnected": true}
	case "download":
		h.download(ctx, w, input.ID)
		return
	default:
		var entry dropbat.Entry
		entry, err = h.Drive.Change(ctx, action, input)
		result = map[string]any{"changed": true}
		if entry.ID != "" {
			result = map[string]any{"changed": true, "entry": entry}
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) >= maxInventoryBytes {
		problem(w, http.StatusServiceUnavailable, "files_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(encoded, '\n'))
}

func (h Handler) download(ctx context.Context, w http.ResponseWriter, id string) {
	entry, data, err := h.Drive.Download(ctx, id)
	defer clear(data)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": entry.Name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

func failure(w http.ResponseWriter, err error) {
	if limited := repository.RateLimit(err); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		problem(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	switch {
	case errors.Is(err, dropbat.ErrNotConnected):
		problem(w, http.StatusConflict, "authorization_required")
	case errors.Is(err, dropbat.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found")
	case errors.Is(err, dropbat.ErrReadOnly):
		problem(w, http.StatusForbidden, "read_only")
	case errors.Is(err, dropbat.ErrConflict):
		problem(w, http.StatusConflict, "conflict")
	case errors.Is(err, dropbat.ErrNotEmpty):
		problem(w, http.StatusConflict, "not_empty")
	case errors.Is(err, dropbat.ErrUnknown):
		problem(w, http.StatusConflict, "unknown_format")
	case errors.Is(err, dropbat.ErrInvalid):
		problem(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, dropbat.ErrTooLarge):
		problem(w, http.StatusRequestEntityTooLarge, "too_large")
	default:
		problem(w, http.StatusServiceUnavailable, "files_unavailable")
	}
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
