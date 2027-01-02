package atmospheremail

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/fileapi"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

const actor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

type stub struct {
	err  error
	call string
}

func (s *stub) did(format string, values ...any) error {
	s.call = fmt.Sprintf(format, values...)
	return s.err
}

func (s *stub) Joined(context.Context) (bool, error) { return true, s.did("status") }
func (s *stub) Start(context.Context) (string, error) {
	return "https://pds.example/allow", s.did("start")
}
func (s *stub) Finish(_ context.Context, values url.Values) error {
	return s.did("finish %s", values.Encode())
}
func (s *stub) Leave(context.Context) error { return s.did("leave") }
func (s *stub) Senders(_ context.Context, after string) ([]officialspaces.IncomingSender, string, error) {
	return []officialspaces.IncomingSender{{DID: ben}, {DID: actor, Removed: true}}, "next", s.did("senders %s", after)
}
func (s *stub) Deliveries(_ context.Context, sender, after string) ([]officialspaces.IncomingKey, bool, error) {
	return []officialspaces.IncomingKey{{Key: "trip", CID: "x"}}, true, s.did("deliveries %s %s", sender, after)
}
func (s *stub) Message(_ context.Context, sender string, key officialspaces.IncomingKey) ([]byte, error) {
	return []byte("Subject: Trip\r\n\r\n"), s.did("message %s %s %s", sender, key.Key, key.CID)
}
func (s *stub) Send(_ context.Context, d Delivery) error {
	return s.did("send %s %s %s %q", d.Recipient, d.Key, d.CreatedAt, d.Message)
}

func send(t *testing.T, h Handler, key ed25519.PrivateKey, route, body, audience string) *httptest.ResponseRecorder {
	t.Helper()
	return sendTo(t, h, key, Prefix, Epoch, route, body, audience)
}

func sendTo(t *testing.T, h Handler, key ed25519.PrivateKey, prefix, epoch, route, body, audience string) *httptest.ResponseRecorder {
	t.Helper()
	digest, now := sha256.Sum256([]byte(body)), time.Now()
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, fileapi.ActorClaims{SpaceURI: h.Config.SpaceURI, OwnerDID: actor, Epoch: epoch, ProfileID: "profile",
		Method: "POST", RequestTarget: prefix + route, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: h.Config.Issuer, Subject: actor,
			Audience: jwt.ClaimStrings{audience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(30 * time.Second)), ID: "synthetic-atmosphere-0001"}}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", prefix+route, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	return response
}

func newHandler(t *testing.T) (*stub, Handler, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mail := new(stub)
	return mail, Handler{Key: public, Mail: mail, Now: time.Now, Config: fileapi.HandlerConfig{Issuer: "https://inbox.example", ActorDID: actor, SpaceURI: incoming.SpaceURI(actor), ProfileID: "profile", Epoch: Epoch}}, key
}

func TestRoutes(t *testing.T) {
	mail, h, key := newHandler(t)
	largest := base64.StdEncoding.EncodeToString(make([]byte, mailbox.MaxRawMessageBytes))
	for _, test := range []struct {
		route, body, want, call string
		code                    int
	}{
		{"status", "{}", `{"joined":true}`, "status", 200},
		{"start", "{}", `{"authorizeUrl":"https://pds.example/allow"}`, "start", 200},
		{"finish", `{"query":"state=s&code=c&iss=i"}`, `{"joined":true}`, "finish code=c&iss=i&state=s", 200},
		{"leave", "{}", `{"joined":false}`, "leave", 200},
		{"senders", "{}", `{"senders":[{"did":"` + ben + `"},{"did":"` + actor + `","removed":true}],"next":"next"}`, "senders ", 200},
		{"senders", `{"after":"a"}`, `"next"`, "senders a", 200},
		{"deliveries", `{"sender":"` + ben + `","after":"k"}`, `{"deliveries":[{"key":"trip","cid":"x"}],"more":true}`, "deliveries " + ben + " k", 200},
		{"message", `{"sender":"` + ben + `","key":"trip","cid":"x"}`, "Subject: Trip\r\n\r\n", "message " + ben + " trip x", 200},
		{"send", `{"recipient":"` + ben + `","key":"trip","createdAt":"now","message":"aGk="}`, `{"sent":true}`, "send " + ben + ` trip now "hi"`, 200},
		{"finish", `{"query":"code=c"}`, "invalid_request", "", 400},
		{"finish", `{"query":"%zz"}`, "invalid_request", "", 400},
		{"status", `{"did":"` + ben + `"}`, "invalid_request", "", 400},
		{"senders", `{"after":"` + strings.Repeat("a", maxRequestBytes) + `"}`, "too_large", "", 413},
		{"send", `{"message":"` + largest + strings.Repeat("A", maxRequestBytes) + `"}`, "too_large", "", 413},
		{"other", "{}", "not_found", "", 404},
	} {
		mail.call = ""
		response := send(t, h, key, test.route, test.body, Audience)
		if response.Code != test.code || !strings.Contains(response.Body.String(), test.want) || mail.call != test.call || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s, called %q", test.route, response.Code, response.Body, mail.call)
		}
	}
	mail.call = ""
	if response := send(t, h, key, "send", `{"recipient":"`+ben+`","key":"k","createdAt":"now","message":"`+largest+`"}`, Audience); response.Code != 200 || mail.call == "" {
		t.Error("the largest email did not fit", response.Code)
	}
	mail.call = ""
	if response := send(t, h, key, "message", `{}`, "comail-space-host-settings"); response.Code != http.StatusUnauthorized || mail.call != "" {
		t.Error("a request for another service was served", response.Code)
	}
}

type letterStub struct{ *stub }

func (s letterStub) Letter(_ context.Context, sender string, key officialspaces.IncomingKey) (atmail.Letter, error) {
	return atmail.Letter{MessageID: "m", Sender: sender, EnvelopeCID: "e", To: []string{actor}, Cc: []string{}}, s.did("letter %s %s %s", sender, key.Key, key.CID)
}

func (s letterStub) SendLetter(_ context.Context, d LetterDelivery) error {
	return s.did("send letter %s %s %q", d.Recipient, d.Letter.MessageID, d.Letter.Files[0].Data)
}

func TestBridgeRoutesCarryLetters(t *testing.T) {
	mail, h, key := newHandler(t)
	h.Mail, h.Bridge = nil, letterStub{mail}
	h.Config.Epoch = BridgeEpoch
	ask := func(route, body, audience string) *httptest.ResponseRecorder {
		t.Helper()
		mail.call = ""
		return sendTo(t, h, key, BridgePrefix, BridgeEpoch, route, body, audience)
	}
	for _, test := range []struct{ route, body, want, call string }{
		{"status", "{}", `{"joined":true}`, "status"},
		{"finish", `{"query":"state=s"}`, `{"joined":true}`, "finish state=s"},
		{"message", `{"sender":"` + ben + `","key":"trip","cid":"x"}`, `{"messageId":"m","sender":"` + ben + `","envelopeCid":"e","to":["` + actor + `"],"cc":[]`, "letter " + ben + " trip x"},
		{"send", `{"recipient":"` + ben + `","createdAt":"2027-01-02T00:00:00Z","letter":{"messageId":"m","to":[],"cc":[],"subject":"","createdAt":"2027-01-02T00:00:00Z","markdown":"","files":[{"name":"a","mimeType":"b/c","data":"aGk="}]}}`, `{"sent":true}`, "send letter " + ben + ` m "hi"`},
	} {
		if response := ask(test.route, test.body, BridgeAudience); response.Code != 200 || !strings.Contains(response.Body.String(), test.want) || mail.call != test.call {
			t.Errorf("%s: %d %s, called %q", test.route, response.Code, response.Body, mail.call)
		}
	}
	if response := ask("status", "{}", Audience); response.Code != http.StatusUnauthorized || mail.call != "" {
		t.Error("a request for the other kind of mail was served", response.Code)
	}
	mail.err = fmt.Errorf("wrapped: %w", oauthclient.ErrOtherFlow)
	if response := ask("finish", `{"query":"state=s"}`, BridgeAudience); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"other_flow"`) {
		t.Error(response.Code, response.Body)
	}
}

func TestFailuresHaveOneCodeEach(t *testing.T) {
	mail, h, key := newHandler(t)
	for err, want := range map[error]string{
		ErrNotJoined: "409 authorization_required", ErrSignIn: "409 sign_in_required", ErrDeclined: "409 declined", ErrNoMailbox: "409 no_mailbox",
		officialspaces.ErrDeliveryConflict: "409 conflict", officialspaces.ErrSourceChanged: "409 conflict", officialspaces.ErrInvalidDelivery: "422 invalid_delivery",
		mailbox.ErrMessageTooLarge: "413 too_large", mailbox.ErrInvalidRecord: "400 invalid_request", ErrInvalid: "400 invalid_request",
		repository.ErrUnauthorized: "503 unavailable", errors.New("secret detail"): "503 unavailable",
		repository.NewRateLimitError(http.Header{"Retry-After": {"7"}}): "429 rate_limited",
	} {
		mail.err = fmt.Errorf("wrapped: %w", err)
		response := send(t, h, key, "message", `{"sender":"`+ben+`","key":"k","cid":"x"}`, Audience)
		status, code, _ := strings.Cut(want, " ")
		if fmt.Sprint(response.Code) != status || strings.TrimSpace(response.Body.String()) != `{"error":"`+code+`"}` {
			t.Errorf("%v: %d %s", err, response.Code, response.Body)
		}
		if response.Code == http.StatusTooManyRequests && response.Header().Get("Retry-After") != "7" {
			t.Error("the wait got lost", response.Header())
		}
	}
}
