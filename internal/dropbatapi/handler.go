// Package dropbatapi serves a member's dropb.at files to Inbox, read-only.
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
	List(context.Context) (dropbat.Inventory, error)
	Download(context.Context, string) (dropbat.Entry, []byte, error)
	Authorize(context.Context) (ticket string, err error)
	Disconnect(context.Context) error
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
	route, found := strings.CutPrefix(r.URL.Path, Prefix)
	if !found || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" ||
		route != "inventory" && route != "download" && route != "authorization" && route != "disconnect" {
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
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(body) > maxRequestBytes {
		problem(w, http.StatusBadRequest, "invalid_request")
		return
	}
	actual := sha256.Sum256(body)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(actual[:])), []byte(digest)) != 1 {
		problem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var input struct {
		ID string `json:"id,omitempty"`
	}
	if fileapi.DecodeRequest(body, &input) != nil || (input.ID != "") != (route == "download") {
		problem(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var result any
	switch route {
	case "inventory":
		result, err = h.Drive.List(ctx)
	case "authorization":
		var ticket string
		ticket, err = h.Drive.Authorize(ctx)
		result = map[string]string{"status": "authorization_required", "ticket": ticket}
	case "disconnect":
		err = h.Drive.Disconnect(ctx)
		result = map[string]bool{"disconnected": true}
	case "download":
		h.download(ctx, w, input.ID)
		return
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
