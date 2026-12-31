package contactapi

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
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/contactstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

const (
	ContactsAudience     = "comail-space-host-contacts"
	contactsPrefix       = "/contacts/api/v1"
	MaxRequestBody       = 128 << 10
	maxBookResponseBytes = 8 << 20
)

var (
	ErrInvalid   = errors.New("contactapi: invalid request")
	ErrAssertion = errors.New("contactapi: actor assertion rejected")
)

type HandlerConfig struct {
	Issuer, ActorDID, SpaceURI, ProfileID, AddressBookID, Epoch string
	Authorize                                                   func(context.Context) (string, error)
}

type ActorClaims struct {
	AddressBookID string `json:"address_book_id"`
	SpaceURI      string `json:"space_uri"`
	OwnerDID      string `json:"owner_did"`
	Epoch         string `json:"epoch"`
	ProfileID     string `json:"profile_id"`
	Method        string `json:"method"`
	RequestTarget string `json:"request_target"`
	BodySHA256    string `json:"body_sha256"`
	jwt.RegisteredClaims
}

type BookSnapshot struct {
	State    string
	Contacts []contactstate.Contact
}

type ContactBook struct {
	ActorDID        string                       `json:"actorDID"`
	AddressBookID   string                       `json:"addressBookId"`
	State           string                       `json:"state"`
	Contacts        []BookContact                `json:"contacts"`
	AcceptedRequest *contactstate.ContactRequest `json:"acceptedRequest,omitempty"`
}

type BookContact struct {
	ID   string          `json:"id"`
	Card json.RawMessage `json:"card"`
}

type contactAuthority interface {
	OwnerDID() string
	Target() officialspaces.Target
	ReadSnapshot(context.Context) (BookSnapshot, error)
	ApplySnapshot(context.Context, contactstate.ContactRequest) (BookSnapshot, error)
}

type Handler struct {
	config    HandlerConfig
	key       ed25519.PublicKey
	authority contactAuthority
	load      func(context.Context) (*PersonalContacts, error)
	now       func() time.Time
}

func newHandler(config HandlerConfig, key ed25519.PublicKey, authority contactAuthority) (*Handler, error) {
	if validateHandlerConfig(config, key) != nil || authority == nil || !matchesAuthority(config, authority) {
		return nil, ErrInvalid
	}
	return &Handler{config: config, key: append(ed25519.PublicKey(nil), key...), authority: authority, now: time.Now}, nil
}

// NewLazyHandler authenticates and validates the request before opening its
// configured authority. The loader must return the same actor and Space binding.
func NewLazyHandler(config HandlerConfig, key ed25519.PublicKey, load func(context.Context) (*PersonalContacts, error)) (*Handler, error) {
	if validateHandlerConfig(config, key) != nil || load == nil {
		return nil, ErrInvalid
	}
	return &Handler{config: config, key: append(ed25519.PublicKey(nil), key...), load: load, now: time.Now}, nil
}

func validateHandlerConfig(config HandlerConfig, key ed25519.PublicKey) error {
	issuer, err := url.Parse(config.Issuer)
	owner, targetErr := contacts.ParseSpaceURI(config.SpaceURI)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.Fragment != "" ||
		len(key) != ed25519.PublicKeySize || targetErr != nil || owner != config.ActorDID || config.ProfileID == "" || config.AddressBookID == "" || !contacts.ValidProfile(config.SpaceURI, config.Epoch) {
		return ErrInvalid
	}
	return nil
}

func matchesAuthority(config HandlerConfig, authority contactAuthority) bool {
	target := authority.Target()
	return authority.OwnerDID() == config.ActorDID && target.RepoDID == config.ActorDID && target.SpaceURI == config.SpaceURI && target.Epoch == config.Epoch && target.Origin != ""
}

// KnownPath reports the fixed contacts API routes without accepting a route
// based only on a broad prefix.
func KnownPath(method, path string) bool {
	_, status := contactRoute(method, path)
	return status == 0
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setContactHeaders(w)
	if h == nil || r == nil || r.URL == nil || !strings.HasPrefix(r.URL.Path, contactsPrefix+"/") {
		writeContactError(w, http.StatusNotFound, "not_found")
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeContactError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	route, status := contactRoute(r.Method, r.URL.Path)
	if status != 0 {
		if status == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", "GET, POST")
		}
		writeContactError(w, status, contactErrorCode(status))
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Origin")) != 0 || hasContactFetchHeader(r.Header) {
		writeContactError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	body, err := readContactBody(r, route)
	if err != nil || validateContactContentType(r.Header, route) != nil {
		writeContactError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var request contactstate.ContactRequest
	if (route == "rebuild" || route == "authorize") && decodeEmptyContactObject(body) != nil || route == "apply" && decodeContactJSON(body, &request) != nil {
		writeContactError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	token := r.Header.Get("Authorization")
	if !strings.HasPrefix(token, "Bearer ") || len(token) <= len("Bearer ") {
		writeContactError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := verifyActorAssertion(strings.TrimPrefix(token, "Bearer "), h.key, h.config, r.Method, r.RequestURI, body, h.now().UTC()); err != nil {
		writeContactError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if route == "authorize" {
		if h.config.Authorize == nil {
			writeContactError(w, http.StatusServiceUnavailable, "contacts_unavailable")
			return
		}
		ticket, err := h.config.Authorize(ctx)
		if err != nil || len(ticket) != 43 {
			writeContactError(w, http.StatusServiceUnavailable, "contacts_unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Status string `json:"status"`
			Ticket string `json:"ticket"`
		}{"authorization_required", ticket})
		return
	}
	authority := h.authority
	if h.load != nil {
		personal, loadErr := h.load(ctx)
		if loadErr != nil || personal == nil || !matchesAuthority(h.config, personal) {
			writeContactError(w, http.StatusServiceUnavailable, "contacts_unavailable")
			return
		}
		authority = personal
	}
	var snapshot BookSnapshot
	var acceptedRequest *contactstate.ContactRequest
	switch route {
	case "book", "rebuild":
		snapshot, err = authority.ReadSnapshot(ctx)
	case "apply":
		snapshot, err = authority.ApplySnapshot(ctx, request)
		if err == nil {
			// The immutable claim confirms a retry even after a later contact edit.
			acceptedRequest = &request
		}
	}
	if err != nil {
		writeContactBackendError(w, err, route == "book" || route == "rebuild")
		return
	}
	book, err := h.book(snapshot)
	if err != nil {
		writeContactError(w, http.StatusServiceUnavailable, "contacts_unavailable")
		return
	}
	book.AcceptedRequest = acceptedRequest
	encoded, err := json.Marshal(book)
	if err != nil || len(encoded)+1 > maxBookResponseBytes {
		writeContactError(w, http.StatusServiceUnavailable, "contacts_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(encoded, '\n'))
}

func (h *Handler) book(snapshot BookSnapshot) (ContactBook, error) {
	if snapshot.State == "" {
		return ContactBook{}, ErrUnavailable
	}
	book := ContactBook{ActorDID: h.config.ActorDID, AddressBookID: h.config.AddressBookID, State: snapshot.State, Contacts: make([]BookContact, 0, len(snapshot.Contacts))}
	for _, contact := range snapshot.Contacts {
		if contact.Deleted {
			continue
		}
		if contact.ID == "" || len(contact.Card) == 0 || !utf8.Valid(contact.Card) || !json.Valid(contact.Card) {
			return ContactBook{}, ErrUnavailable
		}
		book.Contacts = append(book.Contacts, BookContact{ID: contact.ID, Card: append(json.RawMessage(nil), contact.Card...)})
	}
	return book, nil
}

func verifyActorAssertion(raw string, key ed25519.PublicKey, config HandlerConfig, method, requestTarget string, body []byte, now time.Time) error {
	if len(key) != ed25519.PublicKeySize || raw == "" || len(raw) > 8192 || config.Issuer == "" || config.ActorDID == "" || config.SpaceURI == "" || config.ProfileID == "" || config.AddressBookID == "" || !contacts.ValidProfile(config.SpaceURI, config.Epoch) || method == "" || requestTarget == "" {
		return ErrAssertion
	}
	claims := new(ActorClaims)
	parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}), jwt.WithIssuer(config.Issuer), jwt.WithAudience(ContactsAudience), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	token, err := parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodEdDSA || token.Header["typ"] != "JWT" {
			return nil, ErrAssertion
		}
		return key, nil
	})
	if err != nil || token == nil || !token.Valid {
		return ErrAssertion
	}
	issued, expires := claims.IssuedAt, claims.ExpiresAt
	if issued == nil || expires == nil || expires.Time.After(issued.Time.Add(time.Minute)) || issued.Time.After(now.Add(5*time.Second)) || expires.Time.After(now.Add(65*time.Second)) || !expires.Time.After(issued.Time) {
		return ErrAssertion
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != ContactsAudience || claims.Issuer != config.Issuer || len(claims.ID) < 16 || len(claims.ID) > 128 || !safeContactTokenID(claims.ID) {
		return ErrAssertion
	}
	if claims.Subject != config.ActorDID || claims.OwnerDID != config.ActorDID || claims.SpaceURI != config.SpaceURI || claims.Epoch != config.Epoch || claims.ProfileID != config.ProfileID || claims.AddressBookID != config.AddressBookID || claims.Method != method || claims.RequestTarget != requestTarget || len(claims.BodySHA256) != sha256.Size*2 {
		return ErrAssertion
	}
	digest := sha256.Sum256(body)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(claims.BodySHA256)) != 1 {
		return ErrAssertion
	}
	return nil
}

func contactRoute(method, path string) (string, int) {
	switch {
	case path == contactsPrefix+"/authorization" && method == http.MethodPost:
		return "authorize", 0
	case path == contactsPrefix+"/book" && method == http.MethodGet:
		return "book", 0
	case path == contactsPrefix+"/apply" && method == http.MethodPost:
		return "apply", 0
	case path == contactsPrefix+"/rebuild" && method == http.MethodPost:
		return "rebuild", 0
	case path == contactsPrefix+"/book" || path == contactsPrefix+"/apply" || path == contactsPrefix+"/rebuild":
		return "", http.StatusMethodNotAllowed
	default:
		return "", http.StatusNotFound
	}
}

func readContactBody(r *http.Request, route string) ([]byte, error) {
	if route == "book" {
		if r.Body == nil {
			return nil, nil
		}
		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(body) != 0 {
			return nil, ErrInvalid
		}
		return nil, nil
	}
	if r.Body == nil {
		return nil, ErrInvalid
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBody+1))
	if err != nil || len(body) == 0 || len(body) > MaxRequestBody {
		return nil, ErrInvalid
	}
	return body, nil
}

func validateContactContentType(header http.Header, route string) error {
	values := header.Values("Content-Type")
	if route == "book" {
		if len(values) != 0 {
			return ErrInvalid
		}
		return nil
	}
	if len(values) != 1 {
		return ErrInvalid
	}
	mediaType, params, err := mime.ParseMediaType(values[0])
	if err != nil || mediaType != "application/json" || len(params) > 1 || (len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8")) {
		return ErrInvalid
	}
	return nil
}

func decodeContactJSON(body []byte, value any) error {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return ErrInvalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func decodeEmptyContactObject(body []byte) error {
	var value map[string]json.RawMessage
	if decodeContactJSON(body, &value) != nil || value == nil || len(value) != 0 {
		return ErrInvalid
	}
	return nil
}

func hasContactFetchHeader(header http.Header) bool {
	for name := range header {
		if strings.HasPrefix(strings.ToLower(name), "sec-fetch-") {
			return true
		}
	}
	return false
}

func safeContactTokenID(value string) bool {
	if strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func writeContactBackendError(w http.ResponseWriter, err error, reading bool) {
	if limited := repository.RateLimit(err); limited != nil {
		seconds, _ := limited.RetryAfterSeconds()
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeContactError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	switch {
	case errors.Is(err, ErrAuthorizationRequired):
		writeContactError(w, http.StatusConflict, "authorization_required")
	case errors.Is(err, ErrAccess):
		writeContactError(w, http.StatusForbidden, "forbidden")
	case reading:
		writeContactError(w, http.StatusServiceUnavailable, "contacts_unavailable")
	case errors.Is(err, contactstate.ErrAccess):
		writeContactError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, contactstate.ErrNotFound):
		writeContactError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, contactstate.ErrConflict), errors.Is(err, contactstate.ErrIdentity), errors.Is(err, contactstate.ErrTombstone):
		writeContactError(w, http.StatusConflict, "conflict")
	case errors.Is(err, ErrInvalid), errors.Is(err, contactstate.ErrInvalid):
		writeContactError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, contactstate.ErrFull):
		writeContactError(w, http.StatusRequestEntityTooLarge, "storage_full")
	default:
		writeContactError(w, http.StatusServiceUnavailable, "contacts_unavailable")
	}
}

func setContactHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
}

func contactErrorCode(status int) string {
	switch status {
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusBadRequest:
		return "invalid_request"
	default:
		return "not_found"
	}
}

func writeContactError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: code})
}
