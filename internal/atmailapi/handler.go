// Package atmailapi serves the opt-in Inbox Atmail contract.
package atmailapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

const Audience = "comail-space-host-atmail"
const MaxRequestBody = 1 << 20

var (
	ErrNoDeclaration = errors.New("atmailapi: no declaration")
	ErrUnsupported   = errors.New("atmailapi: unsupported destination")
	ErrUnavailable   = errors.New("atmailapi: unavailable")
)

type Destination struct {
	SpaceURI string
	Limits   atmail.Limits
}
type Receipt struct {
	URI string `json:"uri,omitempty"`
	CID string `json:"cid,omitempty"`
}

// Backend operations run only after authentication and input validation.
// Verify must release the OAuth lease before returning.
type Backend struct {
	Verify    func(context.Context) error
	Provision func(context.Context) error
	Discover  func(context.Context, string) (Destination, error)
	Publish   func(context.Context, string, string, json.RawMessage) (Receipt, error)
	Read      func(context.Context) (officialspaces.AtmailRead, error)
}
type Handler struct {
	config  fileapi.HandlerConfig
	key     ed25519.PublicKey
	backend Backend
}

func NewHandler(config fileapi.HandlerConfig, key ed25519.PublicKey, backend Backend) (*Handler, error) {
	issuer, err := url.Parse(config.Issuer)
	owner, spaceErr := spacecredential.ParseAtmailSpaceURI(config.SpaceURI)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || spaceErr != nil || owner != config.ActorDID || config.ProfileID == "" || config.Epoch != officialspaces.AtmailMailboxPinnedEpoch || len(key) != ed25519.PublicKeySize || backend.Verify == nil || backend.Provision == nil || backend.Discover == nil || backend.Publish == nil || backend.Read == nil {
		return nil, ErrUnavailable
	}
	return &Handler{config: config, key: append(ed25519.PublicKey(nil), key...), backend: backend}, nil
}

type sendRequest struct {
	Recipients     []string                   `json:"recipients"`
	Subject        *string                    `json:"subject"`
	Markdown       *string                    `json:"markdown"`
	IdempotencyKey string                     `json:"idempotencyKey"`
	CreatedAt      time.Time                  `json:"createdAt"`
	Extensions     map[string]json.RawMessage `json:"extensions,omitempty"`
}
type recipientResult struct {
	DID    string `json:"did"`
	Status string `json:"status"`
	Receipt
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		problem(w, 400, "invalid_request")
		return
	}
	route := strings.TrimPrefix(r.URL.Path, "/atmail/api/v1/")
	if r.URL.Path != "/atmail/api/v1/"+route || route != "provision" && route != "send" && route != "sync" {
		problem(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		problem(w, 405, "method_not_allowed")
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Origin")) != 0 {
		problem(w, 401, "unauthorized")
		return
	}
	for name := range r.Header {
		if strings.HasPrefix(strings.ToLower(name), "sec-fetch-") {
			problem(w, 401, "unauthorized")
			return
		}
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || media != "application/json" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
		problem(w, 400, "invalid_request")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	expected, ok := fileapi.VerifyAssertion(h.config, h.key, Audience, token, r.Method, r.RequestURI, time.Now())
	if !ok {
		problem(w, 401, "unauthorized")
		return
	}
	var body []byte
	if r.Body != nil {
		defer r.Body.Close()
		body, err = io.ReadAll(io.LimitReader(r.Body, MaxRequestBody+1))
	}
	defer clear(body)
	if err != nil || len(body) == 0 || len(body) > MaxRequestBody {
		problem(w, 400, "invalid_request")
		return
	}
	digest := sha256.Sum256(body)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(expected)) != 1 {
		problem(w, 401, "unauthorized")
		return
	}
	var input sendRequest
	var record json.RawMessage
	var id string
	if route == "send" {
		err = fileapi.DecodeRequest(body, &input)
		if err == nil {
			id, record, err = prepare(h.config.ActorDID, input)
		}
	} else {
		err = fileapi.DecodeRequest(body, &struct{}{})
	}
	if err != nil {
		problem(w, 400, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err = h.backend.Verify(ctx); err != nil {
		backendError(w, err)
		return
	}
	var result any
	switch route {
	case "provision":
		err = h.backend.Provision(ctx)
		result = map[string]any{"spaceUri": h.config.SpaceURI}
	case "send":
		results := make([]recipientResult, 0, len(input.Recipients))
		for _, did := range input.Recipients {
			item := recipientResult{DID: did, Status: "failed"}
			destination, lookupErr := h.backend.Discover(ctx, did)
			switch {
			case errors.Is(lookupErr, ErrNoDeclaration):
				item.Status = "no_declaration"
			case errors.Is(lookupErr, ErrUnsupported):
				item.Status = "unsupported"
			case lookupErr == nil:
				if _, checkErr := atmail.ReadDelivery(destination.SpaceURI, h.config.ActorDID, record, destination.Limits); checkErr == nil {
					receipt, publishErr := h.backend.Publish(ctx, destination.SpaceURI, recordKey(h.config.ActorDID, input.IdempotencyKey, did), record)
					if publishErr == nil {
						item.Status = "published"
						item.Receipt = receipt
					}
				}
			}
			results = append(results, item)
		}
		result = map[string]any{"messageId": id, "results": results}
	case "sync":
		var read officialspaces.AtmailRead
		read, err = h.backend.Read(ctx)
		result = syncOutput(read)
	}
	if err != nil {
		backendError(w, err)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > 8<<20 {
		problem(w, 503, "atmail_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(encoded, '\n'))
}
func prepare(actor string, in sendRequest) (string, json.RawMessage, error) {
	if in.Subject == nil || in.Markdown == nil || len(in.IdempotencyKey) < 1 || len(in.IdempotencyKey) > 128 || strings.TrimSpace(in.IdempotencyKey) != in.IdempotencyKey || strings.ContainsAny(in.IdempotencyKey, "\x00\r\n") || len(in.Recipients) < 1 || len(in.Recipients) > 100 {
		return "", nil, atmail.ErrInvalidMessage
	}
	digest := sha256.Sum256([]byte("atmail-message-v1\x00" + actor + "\x00" + in.IdempotencyKey))
	digest[6] = digest[6]&15 | 64
	digest[8] = digest[8]&63 | 128
	id := fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
	var extensions map[string]any
	if in.Extensions != nil {
		raw, err := json.Marshal(in.Extensions)
		if err != nil {
			return "", nil, atmail.ErrInvalidMessage
		}
		// The pinned Atproto JSON parser uses float64. Refuse integers it
		// would round instead of publishing changed extension contents.
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", nil, atmail.ErrInvalidMessage
			}
			if number, ok := token.(json.Number); ok {
				value, err := number.Int64()
				if err != nil || int64(float64(value)) != value {
					return "", nil, atmail.ErrInvalidMessage
				}
			}
		}
		extensions, err = atdata.UnmarshalJSON(raw)
		if err != nil {
			return "", nil, atmail.ErrInvalidMessage
		}
	}
	record, err := atmail.Delivery(atmail.Message{ID: id, Sender: actor, To: in.Recipients, Cc: []string{}, Subject: *in.Subject, Markdown: *in.Markdown, CreatedAt: in.CreatedAt, Extensions: extensions}, in.CreatedAt)
	if err == nil {
		_, err = atmail.ReadDelivery("at://"+actor+"/space/network.atmail.mailbox/atmail", actor, record, atmail.Ceilings())
	}
	return id, record, err
}
func recordKey(actor, key, recipient string) string {
	digest := sha256.Sum256([]byte("atmail-delivery-v1\x00" + actor + "\x00" + key + "\x00" + recipient))
	return hex.EncodeToString(digest[:])
}
func backendError(w http.ResponseWriter, err error) {
	if errors.Is(err, fileapi.ErrAuthorizationRequired) {
		problem(w, 409, "authorization_required")
	} else {
		problem(w, 503, "atmail_unavailable")
	}
}
func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

type syncDelivery struct {
	URI        string         `json:"uri"`
	CID        string         `json:"cid"`
	Sender     string         `json:"sender"`
	MessageID  string         `json:"messageId"`
	To         []string       `json:"to"`
	Cc         []string       `json:"cc"`
	Subject    string         `json:"subject"`
	BodyType   string         `json:"bodyType"`
	Markdown   string         `json:"markdown"`
	CreatedAt  time.Time      `json:"createdAt"`
	Extensions map[string]any `json:"extensions"`
}

func syncOutput(read officialspaces.AtmailRead) any {
	rows := make([]syncDelivery, 0, len(read.Deliveries))
	for _, entry := range read.Deliveries {
		m := entry.Delivery.Message
		to, cc := append([]string{}, m.To...), append([]string{}, m.Cc...)
		rows = append(rows, syncDelivery{entry.URI, entry.CID, m.Sender, m.ID, to, cc, m.Subject, entry.Delivery.BodyType, m.Markdown, m.CreatedAt, m.Extensions})
	}
	return struct {
		Deliveries  []syncDelivery `json:"deliveries"`
		Invalid     int            `json:"invalid"`
		Unsupported int            `json:"unsupported"`
		Unavailable int            `json:"unavailable"`
	}{rows, read.Invalid, read.Unsupported, len(read.UnavailableWriters)}
}
