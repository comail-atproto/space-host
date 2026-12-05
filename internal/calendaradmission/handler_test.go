package calendaradmission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarinvite"
)

const handlerOrigin = "https://calendar.example"
const ownerBearer = "synthetic-calendar-owner-bearer-000000000000"
const issuePath = "/calendar/owner/invitation"
const installPath = "/calendar/owner/admission"
const issuedToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type offerFake struct {
	issued, partial   bool
	creates, restores int
	denied            bool
}

func (o *offerFake) Offer() calendarinvite.Config {
	return calendarinvite.Config{SpaceURI: calendarSpace, MemberDID: memberDID, MemberOrigin: "https://member.example", Role: "viewer", PolicyID: "policy-one", ExpiresAt: time.Now().Add(time.Hour)}
}
func (o *offerFake) ExistingInvitation(context.Context) (calendarinvite.Invitation, error) {
	o.restores++
	if !o.issued {
		return calendarinvite.Invitation{}, calendarinvite.ErrNotIssued
	}
	if o.partial {
		return calendarinvite.Invitation{}, calendarinvite.ErrUnavailable
	}
	return calendarinvite.Invitation{Token: issuedToken}, nil
}
func (o *offerFake) CreateOnce(context.Context) (calendarinvite.Invitation, error) {
	o.creates++
	if o.denied {
		return calendarinvite.Invitation{}, calendarinvite.ErrExpired
	}
	o.issued, o.partial = true, false
	return calendarinvite.Invitation{Token: issuedToken}, nil
}

func handlerFixture(t *testing.T) (*Handler, *offerFake, *Installer, *consentFake, *ownerFake, *providerFake) {
	t.Helper()
	i, c, owner, provider := fixture(t)
	offer := &offerFake{}
	factory := func(inv calendarinvite.Invitation) (http.Handler, error) {
		if inv.Token != issuedToken {
			return nil, errors.New("foreign invitation")
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/calendar/invitations/"+issuedToken {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		}), nil
	}
	h, err := newHandler(HandlerConfig{Browser: calendarinvite.BrowserConfig{BrokerOrigin: handlerOrigin}, OwnerToken: ownerBearer}, offer, owner, i, factory)
	if err != nil {
		t.Fatal(err)
	}
	return h, offer, i, c, owner, provider
}
func ownerRequest(h http.Handler, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, handlerOrigin+path, strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer "+ownerBearer)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestOwnerIssueAndAdmissionRequireExplicitOwnerAndPersistedConsent(t *testing.T) {
	h, offer, installer, consent, owner, provider := handlerFixture(t)
	consent.denied = true
	if w := ownerRequest(h, installPath); w.Code != http.StatusConflict || provider.grants != 0 {
		t.Fatal("unissued invitation admitted")
	}
	w := ownerRequest(h, issuePath)
	var result struct {
		InvitationURL string `json:"invitationUrl"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.InvitationURL != handlerOrigin+"/calendar/invitations/"+issuedToken || owner.prepares != 1 || provider.grants != 0 || owner.commits != 0 {
		t.Fatal("offer issuance changed access or skipped owner policy")
	}
	if w := ownerRequest(h, installPath); w.Code != http.StatusBadRequest || provider.grants != 0 {
		t.Fatal("unaccepted invitation admitted")
	}
	consent.denied = false
	// The scripted installer fixture expects a different token; bind it to the
	// durable link before testing the HTTP handoff.
	installer.consent = &tokenConsent{consentFake: consent}
	if w := ownerRequest(h, installPath); w.Code != http.StatusOK || provider.grants != 1 || owner.commits != 1 {
		t.Fatal("accepted invitation not admitted")
	}
	if w := ownerRequest(h, installPath); w.Code != http.StatusOK || provider.grants != 1 || owner.commits != 1 {
		t.Fatal("HTTP retry duplicated access or policy")
	}
	if w := ownerRequest(h, issuePath); w.Code != http.StatusConflict || offer.creates != 1 {
		t.Fatal("issued membership generated another offer")
	}
	provider.present = false
	if w := ownerRequest(h, installPath); w.Code != http.StatusConflict || provider.grants != 1 {
		t.Fatal("removed ACL restored by HTTP retry")
	}
	body := ownerRequest(h, installPath).Body.String()
	for _, secret := range []string{issuedToken, ownerBearer, memberDID, calendarSpace} {
		if strings.Contains(body, secret) {
			t.Fatal("error leaks private data")
		}
	}
}

type tokenConsent struct{ *consentFake }

func (c *tokenConsent) WithAcceptedAuthorization(ctx context.Context, token string, action func(calendarinvite.Acceptance) error) error {
	if token != issuedToken {
		return calendarinvite.ErrAuthentication
	}
	return c.consentFake.WithAcceptedAuthorization(ctx, "private-token", action)
}
func TestOwnerEndpointRejectsTargetSelectionAndBrowserRequests(t *testing.T) {
	for _, mode := range []string{"missing bearer", "wrong bearer", "duplicate bearer", "browser origin", "foreign host", "forwarded host", "query", "encoded path", "target body", "duplicate JSON", "oversized body", "content type", "get"} {
		t.Run(mode, func(t *testing.T) {
			h, offer, _, _, owner, provider := handlerFixture(t)
			r := httptest.NewRequest(http.MethodPost, handlerOrigin+issuePath, strings.NewReader("{}"))
			r.Header.Set("Authorization", "Bearer "+ownerBearer)
			r.Header.Set("Content-Type", "application/json")
			switch mode {
			case "missing bearer":
				r.Header.Del("Authorization")
			case "wrong bearer":
				r.Header.Set("Authorization", "Bearer wrong")
			case "duplicate bearer":
				r.Header.Add("Authorization", "Bearer "+ownerBearer)
			case "browser origin":
				r.Header.Set("Origin", handlerOrigin)
			case "foreign host":
				r.Host = "foreign.example"
			case "forwarded host":
				r.Host = "foreign.example"
				r.Header.Set("X-Forwarded-Host", "calendar.example")
			case "query":
				r.URL.RawQuery = "space=foreign"
			case "encoded path":
				r.URL.RawPath = "/%63alendar/owner/invitation"
			case "target body":
				r = httptest.NewRequest(http.MethodPost, handlerOrigin+issuePath, strings.NewReader(`{"memberDid":"foreign"}`))
				r.Header.Set("Authorization", "Bearer "+ownerBearer)
				r.Header.Set("Content-Type", "application/json")
			case "duplicate JSON":
				r = httptest.NewRequest(http.MethodPost, handlerOrigin+issuePath, strings.NewReader("{}{}"))
				r.Header.Set("Authorization", "Bearer "+ownerBearer)
				r.Header.Set("Content-Type", "application/json")
			case "oversized body":
				r = httptest.NewRequest(http.MethodPost, handlerOrigin+issuePath, strings.NewReader(strings.Repeat(" ", 300)))
				r.Header.Set("Authorization", "Bearer "+ownerBearer)
				r.Header.Set("Content-Type", "application/json")
			case "content type":
				r.Header.Set("Content-Type", "text/plain")
			case "get":
				r.Method = http.MethodGet
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code < 400 || offer.creates != 0 || owner.prepares != 0 || provider.grants != 0 {
				t.Fatal("invalid owner request reached runtime")
			}
		})
	}
}

func TestOwnerIssueFailsClosedWhenCurrentPolicyOrOfferIsUnavailable(t *testing.T) {
	for _, mode := range []string{"owner read", "already committed", "expired offer"} {
		t.Run(mode, func(t *testing.T) {
			h, offer, _, _, owner, provider := handlerFixture(t)
			switch mode {
			case "owner read":
				owner.failPrepareAt = 1
			case "already committed":
				owner.committed = true
			case "expired offer":
				offer.denied = true
			}
			w := ownerRequest(h, issuePath)
			if w.Code < 400 || provider.grants != 0 || owner.commits != 0 || strings.Contains(w.Body.String(), "synthetic-private") {
				t.Fatal("failed offer acknowledged or changed access")
			}
			if mode != "expired offer" && offer.creates != 0 {
				t.Fatal("failed current owner policy issued a link")
			}
		})
	}
}
func TestOwnerHandlerRestoresIssuedBrowserWithoutIssuingOnGet(t *testing.T) {
	h, offer, installer, _, owner, _ := handlerFixture(t)
	path := "/calendar/invitations/" + issuedToken
	r := httptest.NewRequest(http.MethodGet, handlerOrigin+path, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound || offer.creates != 0 {
		t.Fatal("GET issued offer")
	}
	if w := ownerRequest(h, issuePath); w.Code != http.StatusOK {
		t.Fatal("issue failed")
	}
	restored, err := newHandler(h.config, offer, owner, installer, h.browserFactory)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	restored.ServeHTTP(w, r)
	if w.Code != http.StatusOK || offer.creates != 1 {
		t.Fatal("restart changed issued link")
	}
	if w := ownerRequest(restored, issuePath); w.Code != http.StatusOK || offer.creates != 2 {
		t.Fatal("lost owner response not retried")
	}
	offer.partial = true
	restored, err = newHandler(h.config, offer, owner, installer, h.browserFactory)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	restored.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("incomplete issue acknowledged")
	}
	if w := ownerRequest(restored, issuePath); w.Code != http.StatusOK || offer.partial {
		t.Fatal("owner retry did not complete partial issue")
	}
}
