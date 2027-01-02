// Package settingsapi lets Inbox read and save a member's settings on their PDS.
package settingsapi

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/settings"
)

const (
	// Prefix sits below the Files API, so it needs no route of its own.
	Prefix   = "/files/api/v1/settings/"
	Audience = "comail-space-host-settings"
	// Epoch names this contract in the signed request.
	Epoch = "settings-v1"

	maxBodyBytes = 1 << 20
)

// Settings is one member's settings Space. Key names the document in it.
type Settings interface {
	Read(ctx context.Context, key string) (settings.Document, error)
	Save(ctx context.Context, key, value, revision string) (string, error)
	Delete(ctx context.Context, key string) error
}

type Handler struct {
	Config   fileapi.HandlerConfig
	Key      ed25519.PublicKey
	Settings Settings
	Now      func() time.Time
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, status, code := fileapi.ReadSigned(w, r, h.Config, h.Key, Audience, maxBodyBytes, h.Now())
	if code != "" {
		problem(w, status, code)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// A route without a document name is about the settings of webmail.
	key, action, named := strings.Cut(strings.TrimPrefix(r.URL.Path, Prefix), "/")
	if !named {
		key, action = settings.Webmail, key
	} else if !settings.ValidKey(key) {
		problem(w, http.StatusNotFound, "not_found")
		return
	}
	var result any
	var err error
	switch action {
	case "read":
		if err = fileapi.DecodeRequest(body, &struct{}{}); err == nil {
			// Nothing saved yet is an empty answer. A 404 always means that this
			// route is not there.
			if result, err = h.Settings.Read(ctx, key); errors.Is(err, settings.ErrNotFound) {
				result, err = settings.Document{}, nil
			}
		}
	case "save":
		// Without a revision, nothing may be saved yet.
		var input settings.Document
		if err = fileapi.DecodeRequest(body, &input); err == nil {
			var revision string
			revision, err = h.Settings.Save(ctx, key, input.Settings, input.Revision)
			result = map[string]string{"revision": revision}
		}
	case "delete":
		if err = fileapi.DecodeRequest(body, &struct{}{}); err == nil {
			err = h.Settings.Delete(ctx, key)
			result = map[string]bool{"deleted": true}
		}
	default:
		problem(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func failure(w http.ResponseWriter, err error) {
	if limited := repository.RateLimit(err); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		problem(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	switch {
	case errors.Is(err, settings.ErrNotConnected):
		problem(w, http.StatusConflict, "authorization_required")
	case errors.Is(err, settings.ErrConflict):
		problem(w, http.StatusConflict, "conflict")
	case errors.Is(err, settings.ErrTooLarge):
		problem(w, http.StatusRequestEntityTooLarge, "too_large")
	case errors.Is(err, settings.ErrInvalid), errors.Is(err, fileapi.ErrInvalid):
		problem(w, http.StatusBadRequest, "invalid_request")
	default:
		problem(w, http.StatusServiceUnavailable, "settings_unavailable")
	}
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
