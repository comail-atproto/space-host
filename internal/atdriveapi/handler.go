// Package atdriveapi lets Inbox list a member's AT Drive documents.
package atdriveapi

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/atdrive"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	// Prefix sits below the Files API, so it needs no route of its own.
	Prefix   = "/files/api/v1/atdrive/"
	Audience = "comail-space-host-atdrive"
	// Epoch names this contract in the signed request.
	Epoch = "atdrive-read-v1"

	maxRequestBytes  = 4096
	maxResponseBytes = 8 << 20
)

// Drive is one member's AT Drive connection.
type Drive interface {
	List(context.Context) (atdrive.Inventory, error)
	Access(ctx context.Context, kind, key string) (string, error)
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
	action, found := strings.CutPrefix(r.URL.Path, Prefix)
	if !found || action != "documents" && action != "access" && action != "authorization" && action != "disconnect" {
		problem(w, http.StatusNotFound, "not_found")
		return
	}
	body, status, code := fileapi.ReadSigned(w, r, h.Config, h.Key, Audience, maxRequestBytes, h.Now())
	defer clear(body)
	if code != "" {
		problem(w, status, code)
		return
	}
	var input struct {
		Kind string `json:"kind,omitempty"`
		Key  string `json:"key,omitempty"`
	}
	if fileapi.DecodeRequest(body, &input) != nil || (action == "access") != (input.Kind != "" && input.Key != "") || action != "access" && input.Kind+input.Key != "" {
		problem(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var result any
	var err error
	switch action {
	case "documents":
		result, err = h.Drive.List(ctx)
	case "access":
		var access string
		access, err = h.Drive.Access(ctx, input.Kind, input.Key)
		result = map[string]string{"access": access}
	case "authorization":
		var ticket string
		ticket, err = h.Drive.Authorize(ctx)
		result = map[string]string{"status": "authorization_required", "ticket": ticket}
	case "disconnect":
		err = h.Drive.Disconnect(ctx)
		result = map[string]bool{"disconnected": true}
	}
	if err != nil {
		failure(w, err)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) >= maxResponseBytes {
		problem(w, http.StatusServiceUnavailable, "documents_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(encoded, '\n'))
}

func failure(w http.ResponseWriter, err error) {
	if limited := repository.RateLimit(err); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		problem(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	switch {
	case errors.Is(err, atdrive.ErrNotConnected):
		problem(w, http.StatusConflict, "authorization_required")
	case errors.Is(err, atdrive.ErrNotFound):
		problem(w, http.StatusNotFound, "not_found")
	default:
		problem(w, http.StatusServiceUnavailable, "documents_unavailable")
	}
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
