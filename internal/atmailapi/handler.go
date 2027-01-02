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
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const Audience = "comail-space-host-atmail"
const MaxRequestBody = 1 << 20

var (
	ErrNoDeclaration = errors.New("atmailapi: no declaration")
	ErrUnsupported   = errors.New("atmailapi: unsupported destination")
	ErrUnavailable   = errors.New("atmailapi: unavailable")
	// ErrBadDeclaration is a public record that breaks the rules of the format.
	ErrBadDeclaration = fmt.Errorf("%w: bad declaration", ErrUnavailable)
	ErrAlreadyExists  = errors.New("atmailapi: record already exists")
	ErrConflict       = errors.New("atmailapi: record content conflict")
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
	Verify        func(context.Context) error
	Provision     func(context.Context) error
	Disable       func(context.Context) error
	Discover      func(context.Context, string) (Destination, error)
	CheckDelivery func(context.Context, string, string, string) (Receipt, bool, error)
	Publish       func(context.Context, string, string, json.RawMessage) (Receipt, error)
	Read          func(context.Context) (officialspaces.AtmailRead, error)
	Retain        func(context.Context, atmail.PreparedPair) error
	ReadStore     func(context.Context) (officialspaces.AtmailStoreRead, error)
}
type Handler struct {
	config        fileapi.HandlerConfig
	storeSpaceURI string
	key           ed25519.PublicKey
	backend       Backend
}

func NewHandler(config fileapi.HandlerConfig, key ed25519.PublicKey, backend Backend) (*Handler, error) {
	issuer, err := url.Parse(config.Issuer)
	owner, spaceErr := spacecredential.ParseAtmailSpaceURI(config.SpaceURI)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || spaceErr != nil || owner != config.ActorDID || config.ProfileID == "" || config.Epoch != officialspaces.AtmailMailboxPinnedEpoch || len(key) != ed25519.PublicKeySize || backend.Verify == nil || backend.Provision == nil || backend.Discover == nil || backend.Publish == nil || backend.Read == nil {
		return nil, ErrUnavailable
	}
	parts := strings.Split(strings.TrimPrefix(config.SpaceURI, "at://"), "/")
	storeSpaceURI := "at://" + config.ActorDID + "/space/" + atmail.StoreSpaceType + "/" + parts[3]
	return &Handler{config: config, storeSpaceURI: storeSpaceURI, key: append(ed25519.PublicKey(nil), key...), backend: backend}, nil
}

type sendRequest struct {
	Recipients      []string                   `json:"recipients,omitempty"`
	To              []string                   `json:"to,omitempty"`
	Cc              []string                   `json:"cc,omitempty"`
	Bcc             []string                   `json:"bcc,omitempty"`
	PinnedMailboxes map[string]string          `json:"pinnedMailboxes,omitempty"`
	Subject         *string                    `json:"subject"`
	Markdown        *string                    `json:"markdown"`
	Ancestors       []atmail.MessageRef        `json:"ancestors,omitempty"`
	IdempotencyKey  string                     `json:"idempotencyKey"`
	CreatedAt       time.Time                  `json:"createdAt"`
	Extensions      map[string]json.RawMessage `json:"extensions,omitempty"`
	SaveSentCopy    bool                       `json:"saveSentCopy,omitempty"`
}

type discoverRequest struct {
	DID string `json:"did"`
}

type storeGetRequest struct {
	RecordKey string `json:"recordKey"`
}

type recipientResult struct {
	DID             string `json:"did"`
	Status          string `json:"status"`
	MailboxSpaceURI string `json:"mailboxSpaceUri,omitempty"`
	Receipt
}

type preparedSend struct {
	id             string
	envelopeCID    string
	deliveryCID    string
	recordKey      string
	message        atmail.Message
	targets        []string
	sentRecipients []atmail.SentRecipient
	pinned         map[string]string
	record         json.RawMessage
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
	switch route {
	case "provision", "disable", "discover", "send", "sync", "import", "store/list", "store/get":
		if r.URL.Path != "/atmail/api/v1/"+route {
			problem(w, 404, "not_found")
			return
		}
	default:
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
	var sendIn sendRequest
	var prep preparedSend
	var discoverIn discoverRequest
	var getIn storeGetRequest
	switch route {
	case "send":
		err = fileapi.DecodeRequest(body, &sendIn)
		if err == nil {
			prep, err = prepare(h.config.ActorDID, sendIn)
		}
	case "discover":
		err = fileapi.DecodeRequest(body, &discoverIn)
		if err == nil {
			_, err = syntax.ParseDID(discoverIn.DID)
		}
	case "store/get":
		err = fileapi.DecodeRequest(body, &getIn)
		if err == nil && (len(getIn.RecordKey) != 64 || !isLowerHex(getIn.RecordKey)) {
			err = atmail.ErrInvalidMessage
		}
	default:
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
		result = map[string]any{
			"spaceUri":        h.config.SpaceURI,
			"mailboxSpaceUri": spaceuri.Wire(h.config.SpaceURI),
			"storeSpaceUri":   spaceuri.Wire(h.storeSpaceURI),
		}
	case "disable":
		if h.backend.Disable == nil {
			problem(w, 503, "atmail_unavailable")
			return
		}
		err = h.backend.Disable(ctx)
		result = map[string]any{
			"disabled":        true,
			"mailboxSpaceUri": spaceuri.Wire(h.config.SpaceURI),
		}
	case "discover":
		dest, lookupErr := h.backend.Discover(ctx, discoverIn.DID)
		switch {
		case errors.Is(lookupErr, ErrNoDeclaration):
			result = map[string]any{"did": discoverIn.DID, "status": "no_declaration"}
		case errors.Is(lookupErr, ErrUnsupported):
			result = map[string]any{"did": discoverIn.DID, "status": "unsupported"}
		case lookupErr == nil:
			result = map[string]any{
				"did":             discoverIn.DID,
				"status":          "eligible",
				"mailboxSpaceUri": spaceuri.Wire(dest.SpaceURI),
				"limits": map[string]int64{
					"maxDeliveryBytes":        dest.Limits.DeliveryBytes,
					"maxAttachments":          dest.Limits.Attachments,
					"maxAttachmentBytes":      dest.Limits.AttachmentBytes,
					"maxTotalAttachmentBytes": dest.Limits.TotalAttachmentBytes,
				},
			}
		default:
			err = lookupErr
		}
	case "send":
		result, err = h.handleSend(ctx, sendIn, prep)
	case "sync":
		var read officialspaces.AtmailRead
		read, err = h.backend.Read(ctx)
		result = syncOutput(read)
	case "import":
		result, err = h.handleImport(ctx)
	case "store/list":
		if h.backend.ReadStore == nil {
			problem(w, 503, "atmail_unavailable")
			return
		}
		var read officialspaces.AtmailStoreRead
		read, err = h.backend.ReadStore(ctx)
		if err == nil {
			result = storeListOutput(read)
		}
	case "store/get":
		if h.backend.ReadStore == nil {
			problem(w, 503, "atmail_unavailable")
			return
		}
		var read officialspaces.AtmailStoreRead
		read, err = h.backend.ReadStore(ctx)
		if err == nil {
			found := false
			for _, item := range read.Items {
				if item.RecordKey == getIn.RecordKey {
					result = storeItemOutput(item)
					found = true
					break
				}
			}
			if !found {
				problem(w, 404, "not_found")
				return
			}
		}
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

func (h *Handler) handleSend(ctx context.Context, input sendRequest, prep preparedSend) (any, error) {
	results := make([]recipientResult, 0, len(prep.targets))
	allPublished := len(prep.targets) > 0
	for _, did := range prep.targets {
		item := recipientResult{DID: did, Status: "failed"}
		rkey := recordKey(h.config.ActorDID, input.IdempotencyKey, did)
		if pinnedSpace, ok := prep.pinned[did]; ok {
			item.MailboxSpaceURI = spaceuri.Wire(pinnedSpace)
			if h.backend.CheckDelivery != nil {
				receipt, found, checkErr := h.backend.CheckDelivery(ctx, pinnedSpace, rkey, prep.deliveryCID)
				if checkErr == nil && found {
					item.Status = "published"
					item.Receipt = receipt
					results = append(results, item)
					continue
				}
				if checkErr != nil {
					allPublished = false
					results = append(results, item)
					continue
				}
			}
			destination, lookupErr := h.backend.Discover(ctx, did)
			switch {
			case errors.Is(lookupErr, ErrNoDeclaration):
				item.Status = "mailbox_changed"
			case errors.Is(lookupErr, ErrUnsupported):
				item.Status = "unsupported"
			case lookupErr == nil && destination.SpaceURI != pinnedSpace:
				item.Status = "mailbox_changed"
			case lookupErr == nil:
				if _, checkErr := atmail.ReadDelivery(pinnedSpace, h.config.ActorDID, prep.record, destination.Limits); checkErr == nil {
					receipt, publishErr := h.backend.Publish(ctx, pinnedSpace, rkey, prep.record)
					if publishErr == nil {
						item.Status = "published"
						item.Receipt = receipt
					}
				}
			}
		} else {
			destination, lookupErr := h.backend.Discover(ctx, did)
			switch {
			case errors.Is(lookupErr, ErrNoDeclaration):
				item.Status = "no_declaration"
			case errors.Is(lookupErr, ErrUnsupported):
				item.Status = "unsupported"
			case lookupErr == nil:
				item.MailboxSpaceURI = spaceuri.Wire(destination.SpaceURI)
				if _, checkErr := atmail.ReadDelivery(destination.SpaceURI, h.config.ActorDID, prep.record, destination.Limits); checkErr == nil {
					receipt, publishErr := h.backend.Publish(ctx, destination.SpaceURI, rkey, prep.record)
					if publishErr == nil {
						item.Status = "published"
						item.Receipt = receipt
					}
				}
			}
		}
		if item.Status != "published" {
			allPublished = false
		}
		results = append(results, item)
	}
	sentSaved := false
	if input.SaveSentCopy && allPublished && h.backend.Retain != nil {
		now := time.Now().UTC()
		pair, err := atmail.BuildSentPair(h.config.ActorDID, prep.message, prep.sentRecipients, now, now)
		if err == nil {
			retainErr := h.backend.Retain(ctx, pair)
			if retainErr == nil {
				sentSaved = true
			} else if errors.Is(retainErr, ErrAlreadyExists) && h.backend.ReadStore != nil {
				if existing, readErr := h.backend.ReadStore(ctx); readErr == nil {
					for _, item := range existing.Items {
						if item.RecordKey == pair.RecordKey && item.Mail.EnvelopeCID == pair.EnvelopeCID {
							sentSaved = true
							break
						}
					}
				}
			}
		}
	}
	return map[string]any{
		"messageId":   prep.id,
		"envelopeCid": prep.envelopeCID,
		"recordKey":   prep.recordKey,
		"sentSaved":   sentSaved,
		"results":     results,
	}, nil
}

func (h *Handler) handleImport(ctx context.Context) (any, error) {
	if h.backend.Retain == nil || h.backend.ReadStore == nil {
		return nil, ErrUnavailable
	}
	read, err := h.backend.Read(ctx)
	if err != nil {
		return nil, err
	}
	store, err := h.backend.ReadStore(ctx)
	if err != nil {
		return nil, err
	}
	existing := make(map[string]bool, len(store.Items))
	for _, item := range store.Items {
		existing[item.RecordKey] = true
	}
	imported, duplicates, failed := 0, 0, 0
	for _, entry := range read.Deliveries {
		rkey, err := atmail.MailRecordKey(entry.Delivery.Message.Sender, entry.Delivery.Message.ID)
		if err != nil {
			read.Invalid++
			continue
		}
		if existing[rkey] || store.DeletedKeys[rkey] {
			duplicates++
			continue
		}
		pair, err := atmail.BuildImportedPair(h.config.ActorDID, entry.Delivery, spaceuri.Wire(entry.URI), entry.CID, time.Now().UTC())
		if err != nil {
			read.Invalid++
			continue
		}
		retainErr := h.backend.Retain(ctx, pair)
		switch {
		case retainErr == nil:
			imported++
			existing[rkey] = true
		case errors.Is(retainErr, ErrAlreadyExists):
			duplicates++
			existing[rkey] = true
		default:
			failed++
		}
	}
	return struct {
		Imported    int `json:"imported"`
		Duplicates  int `json:"duplicates"`
		Failed      int `json:"failed"`
		Invalid     int `json:"invalid"`
		Unsupported int `json:"unsupported"`
		Unavailable int `json:"unavailable"`
	}{imported, duplicates, failed, read.Invalid, read.Unsupported, len(read.UnavailableWriters)}, nil
}

func prepare(actor string, in sendRequest) (preparedSend, error) {
	if in.Subject == nil || in.Markdown == nil || len(in.IdempotencyKey) < 1 || len(in.IdempotencyKey) > 128 || strings.TrimSpace(in.IdempotencyKey) != in.IdempotencyKey || strings.ContainsAny(in.IdempotencyKey, "\x00\r\n") {
		return preparedSend{}, atmail.ErrInvalidMessage
	}
	hasRoles := len(in.To) > 0 || len(in.Cc) > 0 || len(in.Bcc) > 0
	to := in.To
	cc := in.Cc
	if !hasRoles {
		to = in.Recipients
		cc = []string{}
	}
	if to == nil {
		to = []string{}
	}
	if cc == nil {
		cc = []string{}
	}
	var targets []string
	var sentRecipients []atmail.SentRecipient
	seenRole := map[string]bool{}
	addSent := func(list []string, role string) error {
		for _, did := range list {
			if _, err := syntax.ParseDID(did); err != nil || seenRole[did] {
				return atmail.ErrInvalidMessage
			}
			seenRole[did] = true
			sentRecipients = append(sentRecipients, atmail.SentRecipient{DID: did, Role: role})
		}
		return nil
	}
	if err := addSent(to, "to"); err != nil {
		return preparedSend{}, err
	}
	if err := addSent(cc, "cc"); err != nil {
		return preparedSend{}, err
	}
	if err := addSent(in.Bcc, "bcc"); err != nil {
		return preparedSend{}, err
	}
	if len(in.Recipients) > 0 && hasRoles {
		seenTarget := map[string]bool{}
		for _, did := range in.Recipients {
			if !seenRole[did] || seenTarget[did] {
				return preparedSend{}, atmail.ErrInvalidMessage
			}
			seenTarget[did] = true
			targets = append(targets, did)
		}
	} else {
		for _, r := range sentRecipients {
			targets = append(targets, r.DID)
		}
	}
	if len(targets) < 1 || len(targets) > 100 || len(sentRecipients) < 1 || len(sentRecipients) > 100 {
		return preparedSend{}, atmail.ErrInvalidMessage
	}
	pinned := make(map[string]string, len(in.PinnedMailboxes))
	for did, rawSpace := range in.PinnedMailboxes {
		if !slices.Contains(targets, did) {
			return preparedSend{}, atmail.ErrInvalidMessage
		}
		internal := spaceuri.Internal(rawSpace)
		owner, err := spacecredential.ParseAtmailSpaceURI(internal)
		if err != nil || owner != did {
			return preparedSend{}, atmail.ErrInvalidMessage
		}
		pinned[did] = internal
	}
	digest := sha256.Sum256([]byte("atmail-message-v1\x00" + actor + "\x00" + in.IdempotencyKey))
	digest[6] = digest[6]&15 | 64
	digest[8] = digest[8]&63 | 128
	id := fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
	var extensions map[string]any
	if in.Extensions != nil {
		raw, err := json.Marshal(in.Extensions)
		if err != nil {
			return preparedSend{}, atmail.ErrInvalidMessage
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
				return preparedSend{}, atmail.ErrInvalidMessage
			}
			if number, ok := token.(json.Number); ok {
				value, err := number.Int64()
				if err != nil || int64(float64(value)) != value {
					return preparedSend{}, atmail.ErrInvalidMessage
				}
			}
		}
		extensions, err = atdata.UnmarshalJSON(raw)
		if err != nil {
			return preparedSend{}, atmail.ErrInvalidMessage
		}
	}
	msg := atmail.Message{
		ID:         id,
		Sender:     actor,
		To:         to,
		Cc:         cc,
		Subject:    *in.Subject,
		Markdown:   *in.Markdown,
		CreatedAt:  in.CreatedAt,
		Ancestors:  in.Ancestors,
		Extensions: extensions,
	}
	record, err := atmail.Delivery(msg, in.CreatedAt)
	if err != nil {
		return preparedSend{}, err
	}
	received, err := atmail.ReadDelivery("at://"+actor+"/space/network.atmail.mailbox/atmail", actor, record, atmail.Ceilings())
	if err != nil {
		return preparedSend{}, err
	}
	deliveryObj, err := atdata.UnmarshalJSON(record)
	if err != nil {
		return preparedSend{}, err
	}
	deliveryCID, _, err := atmail.CID(deliveryObj)
	if err != nil {
		return preparedSend{}, err
	}
	mailKey, err := atmail.MailRecordKey(actor, id)
	if err != nil {
		return preparedSend{}, err
	}
	return preparedSend{
		id:             id,
		envelopeCID:    received.EnvelopeCID,
		deliveryCID:    deliveryCID.String(),
		recordKey:      mailKey,
		message:        msg,
		targets:        targets,
		sentRecipients: sentRecipients,
		pinned:         pinned,
		record:         record,
	}, nil
}

func recordKey(actor, key, recipient string) string {
	digest := sha256.Sum256([]byte("atmail-delivery-v1\x00" + actor + "\x00" + key + "\x00" + recipient))
	return hex.EncodeToString(digest[:])
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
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
	URI         string              `json:"uri"`
	CID         string              `json:"cid"`
	EnvelopeCID string              `json:"envelopeCid"`
	Sender      string              `json:"sender"`
	MessageID   string              `json:"messageId"`
	To          []string            `json:"to"`
	Cc          []string            `json:"cc"`
	Subject     string              `json:"subject"`
	BodyType    string              `json:"bodyType"`
	Markdown    string              `json:"markdown"`
	CreatedAt   time.Time           `json:"createdAt"`
	Ancestors   []atmail.MessageRef `json:"ancestors,omitempty"`
	Extensions  map[string]any      `json:"extensions"`
}

func syncOutput(read officialspaces.AtmailRead) any {
	rows := make([]syncDelivery, 0, len(read.Deliveries))
	for _, entry := range read.Deliveries {
		m := entry.Delivery.Message
		to, cc := append([]string{}, m.To...), append([]string{}, m.Cc...)
		ancestors := append([]atmail.MessageRef(nil), m.Ancestors...)
		rows = append(rows, syncDelivery{entry.URI, entry.CID, entry.Delivery.EnvelopeCID, m.Sender, m.ID, to, cc, m.Subject, entry.Delivery.BodyType, m.Markdown, m.CreatedAt, ancestors, m.Extensions})
	}
	return struct {
		Deliveries  []syncDelivery `json:"deliveries"`
		Invalid     int            `json:"invalid"`
		Unsupported int            `json:"unsupported"`
		Unavailable int            `json:"unavailable"`
	}{rows, read.Invalid, read.Unsupported, len(read.UnavailableWriters)}
}

type storeItemView struct {
	RecordKey   string                     `json:"recordKey"`
	MailCID     string                     `json:"mailCid"`
	StateCID    string                     `json:"stateCid"`
	Sender      string                     `json:"sender"`
	MessageID   string                     `json:"messageId"`
	EnvelopeCID string                     `json:"envelopeCid"`
	To          []string                   `json:"to"`
	Cc          []string                   `json:"cc"`
	Subject     string                     `json:"subject"`
	BodyType    string                     `json:"bodyType"`
	Markdown    string                     `json:"markdown"`
	CreatedAt   time.Time                  `json:"createdAt"`
	Ancestors   []atmail.MessageRef        `json:"ancestors,omitempty"`
	Extensions  map[string]any             `json:"extensions,omitempty"`
	StoredAt    time.Time                  `json:"storedAt"`
	Received    *atmail.ReceivedProvenance `json:"received,omitempty"`
	Recipients  []atmail.SentRecipient     `json:"recipients,omitempty"`
	Read        bool                       `json:"read"`
	Placement   string                     `json:"placement"`
	Labels      []string                   `json:"labels"`
	SentAt      *time.Time                 `json:"sentAt,omitempty"`
}

func storeItemOutput(item officialspaces.AtmailStoredItem) storeItemView {
	m := item.Mail.Message
	return storeItemView{
		RecordKey:   item.RecordKey,
		MailCID:     item.MailCID,
		StateCID:    item.StateCID,
		Sender:      m.Sender,
		MessageID:   m.ID,
		EnvelopeCID: item.Mail.EnvelopeCID,
		To:          append([]string{}, m.To...),
		Cc:          append([]string{}, m.Cc...),
		Subject:     m.Subject,
		BodyType:    item.Mail.BodyType,
		Markdown:    m.Markdown,
		CreatedAt:   m.CreatedAt,
		Ancestors:   append([]atmail.MessageRef(nil), m.Ancestors...),
		Extensions:  m.Extensions,
		StoredAt:    item.Mail.StoredAt,
		Received:    item.Mail.Received,
		Recipients:  append([]atmail.SentRecipient(nil), item.Mail.Recipients...),
		Read:        item.State.Read,
		Placement:   item.State.Placement,
		Labels:      append([]string{}, item.State.Labels...),
		SentAt:      item.State.SentAt,
	}
}

func storeListOutput(read officialspaces.AtmailStoreRead) any {
	items := make([]storeItemView, 0, len(read.Items))
	for _, item := range read.Items {
		items = append(items, storeItemOutput(item))
	}
	return struct {
		Items   []storeItemView `json:"items"`
		Invalid int             `json:"invalid"`
	}{items, read.Invalid}
}
