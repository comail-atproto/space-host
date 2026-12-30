// Package atmospheremail lets Inbox connect a member to Atmosphere Mail, read
// what other people left for them, and leave mail for other people.
package atmospheremail

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	// Prefix sits below the Files API, so it needs no route of its own.
	Prefix   = "/files/api/v1/atmosphere-mail/"
	Audience = "comail-space-host-atmosphere-mail"
	// Epoch names this contract in the signed request.
	Epoch = "atmosphere-mail-v1"

	maxRequestBytes = 16 << 10
	// maxSendBytes holds the largest email as base64, and its small fields.
	maxSendBytes = (mailbox.MaxRawMessageBytes+2)/3*4 + maxRequestBytes
)

var (
	// ErrNotJoined means that the member has to join, or join again.
	ErrNotJoined = errors.New("atmospheremail: member has not joined")
	// ErrDeclined means that the member said no on their server's page.
	ErrDeclined = errors.New("atmospheremail: member declined")
	// ErrSignIn means that the member's normal Comail sign-in has ended.
	ErrSignIn = errors.New("atmospheremail: member has to sign in again")
	// ErrNoMailbox means that the account takes no Atmosphere Mail.
	ErrNoMailbox = errors.New("atmospheremail: account has no mailbox for this")
	ErrInvalid   = errors.New("atmospheremail: invalid request")
)

// Mail is one member's Atmosphere Mail.
type Mail interface {
	Joined(context.Context) (bool, error)
	// Start returns the page where the member allows everything at once.
	Start(context.Context) (string, error)
	// Finish takes the query that the member's server sent back.
	Finish(context.Context, url.Values) error
	Leave(context.Context) error
	Senders(ctx context.Context, after string) ([]officialspaces.IncomingSender, string, error)
	Deliveries(ctx context.Context, sender, after string) ([]officialspaces.IncomingKey, bool, error)
	Message(ctx context.Context, sender string, key officialspaces.IncomingKey) ([]byte, error)
	Send(ctx context.Context, delivery Delivery) error
}

// Delivery is one email for one account. The same values again are the same
// delivery.
type Delivery struct {
	Recipient string `json:"recipient"`
	Key       string `json:"key"`
	CreatedAt string `json:"createdAt"`
	Message   []byte `json:"message"`
}

type Handler struct {
	Config fileapi.HandlerConfig
	Key    ed25519.PublicKey
	Mail   Mail
	Now    func() time.Time
}

type sender struct {
	DID     string `json:"did"`
	Removed bool   `json:"removed,omitempty"`
}

type delivery struct {
	Key string `json:"key"`
	CID string `json:"cid"`
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimPrefix(r.URL.Path, Prefix)
	limit := int64(maxRequestBytes)
	if action == "send" {
		limit = maxSendBytes
	}
	body, status, code := fileapi.ReadSigned(w, r, h.Config, h.Key, Audience, limit, h.Now())
	defer clear(body)
	if code != "" {
		problem(w, status, code)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	result, err := h.run(ctx, action, body)
	if err != nil {
		if failure(w, err) == http.StatusServiceUnavailable {
			slog.Warn("Atmosphere Mail failed", "step", action, "reason", calendaroauth.SafeReason(err))
		}
		return
	}
	if message, ok := result.([]byte); ok {
		defer clear(message)
		w.Header().Set("Content-Type", mailbox.MessageMIMEType)
		w.Header().Set("Content-Length", strconv.Itoa(len(message)))
		_, _ = w.Write(message)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

var errNoRoute = errors.New("atmospheremail: no such route")

func (h Handler) run(ctx context.Context, action string, body []byte) (any, error) {
	decode := func(input any) error {
		if fileapi.DecodeRequest(body, input) != nil {
			return ErrInvalid
		}
		return nil
	}
	switch action {
	case "status", "start", "leave":
		if err := decode(&struct{}{}); err != nil {
			return nil, err
		}
		switch action {
		case "start":
			address, err := h.Mail.Start(ctx)
			return map[string]string{"authorizeUrl": address}, err
		case "leave":
			return map[string]bool{"joined": false}, h.Mail.Leave(ctx)
		}
		joined, err := h.Mail.Joined(ctx)
		return map[string]bool{"joined": joined}, err
	case "finish":
		var input struct {
			Query string `json:"query"`
		}
		if err := decode(&input); err != nil {
			return nil, err
		}
		values, err := url.ParseQuery(input.Query)
		if err != nil || values.Get("state") == "" {
			return nil, ErrInvalid
		}
		return map[string]bool{"joined": true}, h.Mail.Finish(ctx, values)
	case "senders":
		var input struct {
			After string `json:"after,omitempty"`
		}
		if err := decode(&input); err != nil {
			return nil, err
		}
		changes, next, err := h.Mail.Senders(ctx, input.After)
		output := struct {
			Senders []sender `json:"senders"`
			Next    string   `json:"next"`
		}{[]sender{}, next}
		for _, change := range changes {
			output.Senders = append(output.Senders, sender(change))
		}
		return output, err
	case "deliveries":
		var input struct {
			Sender string `json:"sender"`
			After  string `json:"after,omitempty"`
		}
		if err := decode(&input); err != nil {
			return nil, err
		}
		keys, more, err := h.Mail.Deliveries(ctx, input.Sender, input.After)
		output := struct {
			Deliveries []delivery `json:"deliveries"`
			More       bool       `json:"more"`
		}{[]delivery{}, more}
		for _, key := range keys {
			output.Deliveries = append(output.Deliveries, delivery(key))
		}
		return output, err
	case "message":
		var input struct {
			Sender string `json:"sender"`
			Key    string `json:"key"`
			CID    string `json:"cid"`
		}
		if err := decode(&input); err != nil {
			return nil, err
		}
		return h.Mail.Message(ctx, input.Sender, officialspaces.IncomingKey{Key: input.Key, CID: input.CID})
	case "send":
		var input Delivery
		defer func() { clear(input.Message) }()
		if err := decode(&input); err != nil {
			return nil, err
		}
		return map[string]bool{"sent": true}, h.Mail.Send(ctx, input)
	}
	return nil, errNoRoute
}

// failure answers with one short code, and returns the status.
func failure(w http.ResponseWriter, err error) int {
	if limited := repository.RateLimit(err); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		return problem(w, http.StatusTooManyRequests, "rate_limited")
	}
	switch {
	case errors.Is(err, errNoRoute):
		return problem(w, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrNotJoined):
		return problem(w, http.StatusConflict, "authorization_required")
	case errors.Is(err, ErrSignIn):
		return problem(w, http.StatusConflict, "sign_in_required")
	case errors.Is(err, ErrDeclined):
		return problem(w, http.StatusConflict, "declined")
	case errors.Is(err, ErrNoMailbox):
		return problem(w, http.StatusConflict, "no_mailbox")
	case errors.Is(err, officialspaces.ErrDeliveryConflict), errors.Is(err, officialspaces.ErrSourceChanged):
		return problem(w, http.StatusConflict, "conflict")
	case errors.Is(err, mailbox.ErrMessageTooLarge):
		return problem(w, http.StatusRequestEntityTooLarge, "too_large")
	case errors.Is(err, officialspaces.ErrInvalidDelivery):
		return problem(w, http.StatusUnprocessableEntity, "invalid_delivery")
	case errors.Is(err, ErrInvalid), errors.Is(err, mailbox.ErrInvalidRecord):
		return problem(w, http.StatusBadRequest, "invalid_request")
	default:
		return problem(w, http.StatusServiceUnavailable, "unavailable")
	}
}

func problem(w http.ResponseWriter, status int, code string) int {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	return status
}
