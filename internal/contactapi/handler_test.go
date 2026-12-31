package contactapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/contactstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/golang-jwt/jwt/v5"
)

const (
	contactAPITestActor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	contactAPITestSpace = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.contacts/personal"
	contactAPITestBook  = "personal-address-book"
	contactAPITestPath  = "/contacts/api/v1/book"
)

type contactAuthorityStub struct {
	owner        string
	target       officialspaces.Target
	book         BookSnapshot
	readErr      error
	applyErr     error
	reads        int
	applications []contactstate.ContactRequest
}

func (s *contactAuthorityStub) OwnerDID() string              { return s.owner }
func (s *contactAuthorityStub) Target() officialspaces.Target { return s.target }
func (s *contactAuthorityStub) ReadSnapshot(context.Context) (BookSnapshot, error) {
	s.reads++
	return s.book, s.readErr
}
func (s *contactAuthorityStub) ApplySnapshot(_ context.Context, request contactstate.ContactRequest) (BookSnapshot, error) {
	s.applications = append(s.applications, request)
	return s.book, s.applyErr
}

type contactAssertionClaims struct {
	OwnerDID      string `json:"owner_did"`
	SpaceURI      string `json:"space_uri"`
	ProfileID     string `json:"profile_id"`
	Epoch         string `json:"epoch"`
	AddressBookID string `json:"address_book_id"`
	Method        string `json:"method"`
	RequestTarget string `json:"request_target"`
	BodySHA256    string `json:"body_sha256"`
	jwt.RegisteredClaims
}

func contactAPITestAuthority() *contactAuthorityStub {
	return &contactAuthorityStub{
		owner:  contactAPITestActor,
		target: officialspaces.Target{Origin: "https://spaces.example", SpaceURI: contactAPITestSpace, RepoDID: contactAPITestActor, Epoch: contacts.PinnedEpoch},
		book: BookSnapshot{State: "contact-state-test", Contacts: []contactstate.Contact{
			{ID: "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"}`)},
			{ID: "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", Deleted: true},
		}},
	}
}

func newContactAPIHandler(t *testing.T, authority contactAuthority) (*Handler, ed25519.PrivateKey, time.Time) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(HandlerConfig{
		Issuer: "https://inbox.example", ActorDID: contactAPITestActor, SpaceURI: contactAPITestSpace,
		ProfileID: "contacts-personal", AddressBookID: contactAPITestBook, Epoch: contacts.PinnedEpoch,
	}, public, authority)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	handler.now = func() time.Time { return now }
	return handler, private, now
}

func contactAPIToken(t *testing.T, private ed25519.PrivateKey, now time.Time, method, target string, body []byte, mutate func(*contactAssertionClaims)) string {
	t.Helper()
	digest := sha256.Sum256(body)
	claims := contactAssertionClaims{
		OwnerDID: contactAPITestActor, SpaceURI: contactAPITestSpace, ProfileID: "contacts-personal",
		Epoch: contacts.PinnedEpoch, AddressBookID: contactAPITestBook, Method: method,
		RequestTarget: target, BodySHA256: hex.EncodeToString(digest[:]),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "https://inbox.example", Subject: contactAPITestActor, Audience: jwt.ClaimStrings{ContactsAudience},
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)),
			ID: "0123456789abcdef0123456789abcdef",
		},
	}
	if mutate != nil {
		mutate(&claims)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func contactAPIRequest(t *testing.T, handler http.Handler, private ed25519.PrivateKey, now time.Time, method, path string, body []byte, mutate func(*contactAssertionClaims)) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+contactAPIToken(t, private, now, method, path, body, mutate))
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestPersonalContactsHandlerReadsAppliesAndRebuildsCanonicalBook(t *testing.T) {
	backend := contactAPITestAuthority()
	handler, private, now := newContactAPIHandler(t, backend)

	read := contactAPIRequest(t, handler, private, now, http.MethodGet, contactAPITestPath, nil, nil)
	var book ContactBook
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &book) != nil || book.ActorDID != contactAPITestActor || book.AddressBookID != contactAPITestBook || book.State != backend.book.State || len(book.Contacts) != 1 || strings.Contains(read.Body.String(), "deleted") {
		t.Fatalf("book read: status=%d body=%s", read.Code, read.Body.String())
	}

	requestBody := []byte(`{"requestId":"contact-request-create-0001","baseState":"contact-state-test","operation":"create","contactId":"urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d","card":{"@type":"Card","version":"1.0","uid":"urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"}}`)
	apply := contactAPIRequest(t, handler, private, now, http.MethodPost, "/contacts/api/v1/apply", requestBody, nil)
	if apply.Code != http.StatusOK || len(backend.applications) != 1 || backend.applications[0].RequestID != "contact-request-create-0001" {
		t.Fatalf("operation failed: status=%d calls=%d body=%s", apply.Code, len(backend.applications), apply.Body.String())
	}

	rebuild := contactAPIRequest(t, handler, private, now, http.MethodPost, "/contacts/api/v1/rebuild", []byte(`{}`), nil)
	if rebuild.Code != http.StatusOK || backend.reads != 2 {
		t.Fatalf("canonical rebuild failed: status=%d reads=%d body=%s", rebuild.Code, backend.reads, rebuild.Body.String())
	}
}

func TestPersonalContactsHandlerIdentifiesAcceptedRequestAfterLaterEdit(t *testing.T) {
	backend := contactAPITestAuthority()
	handler, private, now := newContactAPIHandler(t, backend)
	id := backend.book.Contacts[0].ID
	backend.book.Contacts[0].Card = json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `","name":{"full":"Later edit"}}`)
	request := contactstate.ContactRequest{RequestID: "contact-request-lost-reply-01", BaseState: "contact-state-before", Operation: contactstate.UpdateContact,
		ContactID: id, Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `","name":{"full":"Accepted edit"}}`)}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	response := contactAPIRequest(t, handler, private, now, http.MethodPost, "/contacts/api/v1/apply", body, nil)
	var result struct {
		AcceptedRequest *contactstate.ContactRequest `json:"acceptedRequest"`
		Contacts        []BookContact                `json:"contacts"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.AcceptedRequest == nil {
		t.Fatalf("accepted request missing: status=%d body=%s", response.Code, response.Body.String())
	}
	accepted, _ := json.Marshal(result.AcceptedRequest)
	if !bytes.Equal(accepted, body) || len(result.Contacts) != 1 || !bytes.Equal(result.Contacts[0].Card, backend.book.Contacts[0].Card) {
		t.Fatal("acceptance must identify the original request without replacing the newer book")
	}
	read := contactAPIRequest(t, handler, private, now, http.MethodGet, contactAPITestPath, nil, nil)
	if bytes.Contains(read.Body.Bytes(), []byte(`"acceptedRequest"`)) {
		t.Fatal("a book read must not claim to accept a request")
	}
	backend.applyErr = contactstate.ErrIdentity
	denied := contactAPIRequest(t, handler, private, now, http.MethodPost, "/contacts/api/v1/apply", body, nil)
	if denied.Code == http.StatusOK || bytes.Contains(denied.Body.Bytes(), []byte(`"acceptedRequest"`)) {
		t.Fatal("a failed request must not carry acceptance")
	}
}

func TestPersonalContactsHandlerRejectsUnboundAssertionsBeforeBackend(t *testing.T) {
	backend := contactAPITestAuthority()
	handler, private, now := newContactAPIHandler(t, backend)
	for name, mutate := range map[string]func(*contactAssertionClaims){
		"actor": func(c *contactAssertionClaims) {
			c.OwnerDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			c.Subject = c.OwnerDID
		},
		"profile":  func(c *contactAssertionClaims) { c.ProfileID = "other-profile" },
		"issuer":   func(c *contactAssertionClaims) { c.Issuer = "https://other-inbox.example" },
		"audience": func(c *contactAssertionClaims) { c.Audience = jwt.ClaimStrings{"comail-space-host-calendar"} },
		"space":    func(c *contactAssertionClaims) { c.SpaceURI += "-foreign" },
		"epoch":    func(c *contactAssertionClaims) { c.Epoch = "other-epoch" },
		"book":     func(c *contactAssertionClaims) { c.AddressBookID = "other-book" },
		"method":   func(c *contactAssertionClaims) { c.Method = http.MethodPost },
		"body":     func(c *contactAssertionClaims) { c.BodySHA256 = strings.Repeat("0", 64) },
		"path":     func(c *contactAssertionClaims) { c.RequestTarget = "/contacts/api/v1/rebuild" },
		"expired":  func(c *contactAssertionClaims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Second)) },
	} {
		t.Run(name, func(t *testing.T) {
			response := contactAPIRequest(t, handler, private, now, http.MethodGet, contactAPITestPath, nil, mutate)
			if response.Code != http.StatusUnauthorized || backend.reads != 0 {
				t.Fatalf("unbound assertion reached backend: status=%d reads=%d body=%s", response.Code, backend.reads, response.Body.String())
			}
		})
	}
}

func TestPersonalContactsHandlerAcceptsAnInboxClockUpToFiveSecondsAhead(t *testing.T) {
	handler, private, now := newContactAPIHandler(t, contactAPITestAuthority())
	for ahead, want := range map[time.Duration]int{0: http.StatusOK, time.Second: http.StatusOK, 5 * time.Second: http.StatusOK, 6 * time.Second: http.StatusUnauthorized} {
		if response := contactAPIRequest(t, handler, private, now.Add(ahead), http.MethodGet, contactAPITestPath, nil, nil); response.Code != want {
			t.Errorf("clock %s ahead: status = %d, want %d", ahead, response.Code, want)
		}
	}
}

func TestPersonalContactsHandlerRejectsMalformedRequestsAndHeaders(t *testing.T) {
	backend := contactAPITestAuthority()
	handler, private, now := newContactAPIHandler(t, backend)
	for _, test := range []struct {
		name, path, contentType, body string
	}{
		{"query", "/contacts/api/v1/apply?actor=" + contactAPITestActor, "application/json", `{}`},
		{"unknown field", "/contacts/api/v1/apply", "application/json", `{"requestId":"x","unexpected":true}`},
		{"unknown rebuild field", "/contacts/api/v1/rebuild", "application/json", `{"actorDID":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}`},
		{"unsupported media", "/contacts/api/v1/rebuild", "text/plain", `{}`},
		{"partial JSON", "/contacts/api/v1/apply", "application/json", `{"requestId":`},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := test.path
			body := []byte(test.body)
			request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
			request.Header.Set("Authorization", "Bearer "+contactAPIToken(t, private, now, http.MethodPost, path, body, nil))
			request.Header.Set("Content-Type", test.contentType)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || len(backend.applications) != 0 || backend.reads != 0 {
				t.Fatalf("invalid request reached backend: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}

	request := httptest.NewRequest(http.MethodGet, contactAPITestPath, nil)
	request.Header.Set("Authorization", "Bearer "+contactAPIToken(t, private, now, http.MethodGet, contactAPITestPath, nil, nil))
	request.Header.Set("Origin", "https://evil.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || backend.reads != 0 {
		t.Fatalf("browser-origin request reached backend: status=%d reads=%d", response.Code, backend.reads)
	}
	request = httptest.NewRequest(http.MethodGet, contactAPITestPath, nil)
	token := contactAPIToken(t, private, now, http.MethodGet, contactAPITestPath, nil, nil)
	request.Header.Add("Authorization", "Bearer "+token)
	request.Header.Add("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || backend.reads != 0 {
		t.Fatalf("duplicate authorization header reached backend: status=%d reads=%d", response.Code, backend.reads)
	}

	request = httptest.NewRequest(http.MethodGet, contactAPITestPath, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || backend.reads != 0 {
		t.Fatalf("browser fetch metadata reached backend: status=%d reads=%d", response.Code, backend.reads)
	}

	large := bytes.Repeat([]byte("x"), MaxRequestBody+1)
	request = httptest.NewRequest(http.MethodPost, "/contacts/api/v1/rebuild", bytes.NewReader(large))
	request.Header.Set("Authorization", "Bearer "+contactAPIToken(t, private, now, http.MethodPost, request.URL.RequestURI(), large, nil))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || backend.reads != 0 {
		t.Fatalf("oversized request reached backend: status=%d reads=%d", response.Code, backend.reads)
	}
}

func TestPersonalContactsHandlerFailsClosedOnAuthorityErrors(t *testing.T) {
	for name, err := range map[string]error{
		"denied":           ErrAccess,
		"partial source":   ErrUnavailable,
		"provider failure": errors.New("private provider details"),
	} {
		t.Run(name, func(t *testing.T) {
			backend := contactAPITestAuthority()
			backend.readErr = err
			handler, private, now := newContactAPIHandler(t, backend)
			response := contactAPIRequest(t, handler, private, now, http.MethodGet, contactAPITestPath, nil, nil)
			if response.Code != http.StatusForbidden && response.Code != http.StatusServiceUnavailable {
				t.Fatalf("authority error status=%d body=%s", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "private provider details") {
				t.Fatal("provider error leaked in response")
			}
		})
	}
}

func TestFullAddressBookHasItsOwnAnswer(t *testing.T) {
	response := httptest.NewRecorder()
	writeContactBackendError(response, contactstate.ErrFull, false)
	if response.Code != http.StatusRequestEntityTooLarge || !strings.Contains(response.Body.String(), `"storage_full"`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
}

func TestNewPersonalContactsHandlerRequiresExactConfiguredTarget(t *testing.T) {
	backend := contactAPITestAuthority()
	backend.target.SpaceURI += "-other"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	if _, err := newHandler(HandlerConfig{
		Issuer: "https://inbox.example", ActorDID: contactAPITestActor, SpaceURI: contactAPITestSpace,
		ProfileID: "contacts-personal", AddressBookID: contactAPITestBook, Epoch: contacts.PinnedEpoch,
	}, public, backend); err == nil {
		t.Fatal("handler accepted an authority configured for another Space")
	}
}

func TestPersonalContactsHandlerBoundsBookResponse(t *testing.T) {
	backend := contactAPITestAuthority()
	backend.book.Contacts = []contactstate.Contact{{
		ID:   "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d",
		Card: json.RawMessage(`"` + strings.Repeat("x", maxBookResponseBytes) + `"`),
	}}
	handler, private, now := newContactAPIHandler(t, backend)
	response := contactAPIRequest(t, handler, private, now, http.MethodGet, contactAPITestPath, nil, nil)
	if response.Code != http.StatusServiceUnavailable || response.Body.Len() > 128 {
		t.Fatalf("oversized book response was not bounded: status=%d bytes=%d", response.Code, response.Body.Len())
	}
}

func TestLazyContactsHandlerRejectsForeignAuthority(t *testing.T) {
	original, private, now := newContactAPIHandler(t, contactAPITestAuthority())
	loads := 0
	handler, err := NewLazyHandler(original.config, original.key, func(context.Context) (*PersonalContacts, error) {
		loads++
		return &PersonalContacts{actor: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	handler.now = func() time.Time { return now }
	response := contactAPIRequest(t, handler, private, now, http.MethodGet, contactAPITestPath, nil, nil)
	if response.Code != http.StatusServiceUnavailable || loads != 1 {
		t.Fatalf("foreign lazy authority accepted: status=%d loads=%d", response.Code, loads)
	}
}

func TestContactsAuthorizationUsesBoundAssertionBeforeLoadingAuthority(t *testing.T) {
	handler, private, now := newContactAPIHandler(t, contactAPITestAuthority())
	calls := 0
	handler.config.Authorize = func(context.Context) (string, error) { calls++; return strings.Repeat("A", 43), nil }
	response := contactAPIRequest(t, handler, private, now, http.MethodPost, "/contacts/api/v1/authorization", []byte(`{}`), nil)
	if response.Code != http.StatusOK || calls != 1 || !strings.Contains(response.Body.String(), `"authorization_required"`) {
		t.Fatal("authorization failed", response.Code, response.Body.String(), calls)
	}
	response = contactAPIRequest(t, handler, private, now, http.MethodPost, "/contacts/api/v1/authorization", []byte(`{}`), func(c *contactAssertionClaims) { c.OwnerDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb" })
	if response.Code != http.StatusUnauthorized || calls != 1 {
		t.Fatal("unbound assertion started consent", response.Code, calls)
	}
	response = contactAPIRequest(t, handler, private, now, http.MethodPost, "/contacts/api/v1/authorization", []byte(`{"actor":"foreign"}`), nil)
	if response.Code != http.StatusBadRequest || calls != 1 {
		t.Fatal("authorization accepted target input", response.Code, calls)
	}
}
