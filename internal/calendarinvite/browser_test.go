package calendarinvite

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const brokerOrigin = "https://calendar.example"

const profileID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const metadataPath = "/oauth/calendar/client/" + profileID + "/metadata.json"
const callbackPath = "/oauth/calendar/callback/" + profileID

type browserOAuth struct {
	*scriptedOAuth
	metadata oauth.ClientMetadata
}

func (d *browserOAuth) ClientMetadata() oauth.ClientMetadata { return d.metadata }
func testBrowser(t *testing.T) (*BrowserHandler, *Coordinator, *scriptedOAuth, Invitation) {
	t.Helper()
	c, _, driver, _, _ := testCoordinator(t)
	c.oauth = &browserOAuth{scriptedOAuth: driver, metadata: oauth.ClientMetadata{ClientID: brokerOrigin + metadataPath, RedirectURIs: []string{brokerOrigin + callbackPath}, Scope: strings.Join(driver.scopes, " ")}}
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewBrowserHandler(BrowserConfig{BrokerOrigin: brokerOrigin}, c, invitation)
	if err != nil {
		t.Fatal(err)
	}
	return h, c, driver, invitation
}
func browserRequest(h http.Handler, method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, brokerOrigin+path, strings.NewReader(body))
	if method == http.MethodPost {
		r.Header.Set("Origin", brokerOrigin)
		r.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func browserEntry(t *testing.T, h http.Handler, invitation Invitation) (*http.Cookie, string, string) {
	t.Helper()
	path := "/calendar/invitations/" + invitation.Token
	w := browserRequest(h, http.MethodGet, path, "")
	if w.Code != http.StatusOK {
		t.Fatalf("entry status %d", w.Code)
	}
	var entry struct {
		Challenge string `json:"challenge"`
		SpaceURI  string `json:"spaceUri"`
		MemberDID string `json:"memberDid"`
		Role      string `json:"role"`
		PolicyID  string `json:"policyId"`
	}
	if json.Unmarshal(w.Body.Bytes(), &entry) != nil || entry.SpaceURI != space || entry.MemberDID != member || entry.Role != "editor" || entry.PolicyID != "policy-one" || len(entry.Challenge) != 64 {
		t.Fatal("entry does not describe exact offer")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("browser nonce cookie missing")
	}
	cookie := cookies[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" || !strings.HasPrefix(cookie.Name, "__Host-") || cookie.MaxAge > 900 {
		t.Fatal("unsafe browser cookie")
	}
	if strings.Contains(w.Body.String(), cookie.Value) || strings.Contains(w.Body.String(), invitation.Token) {
		t.Fatal("entry leaked bearer material")
	}
	return cookie, entry.Challenge, path
}
func TestBrowserConsentRequiresSameBrowserAndReturnsPersistedReceipt(t *testing.T) {
	h, c, driver, invitation := testBrowser(t)
	cookie, challenge, path := browserEntry(t, h, invitation)
	if driver.started != 0 {
		t.Fatal("GET started authorization")
	}
	body := `{"challenge":"` + challenge + `"}`
	w := browserRequest(h, http.MethodPost, path, body, cookie)
	var started struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	if json.Unmarshal(w.Body.Bytes(), &started) != nil || w.Code != http.StatusOK || started.AuthorizationURL != origin+"/authorize?request_uri=synthetic" || w.Header().Get("Location") != "" || driver.started != 1 {
		t.Fatal("confirmed browser did not reach authorization")
	}
	values := callback()
	w = browserRequest(h, http.MethodGet, callbackPath+"?"+values.Encode(), "", cookie)
	if w.Code != http.StatusOK || driver.finished != 1 {
		t.Fatalf("callback status %d", w.Code)
	}
	for _, secret := range []string{member, space, invitation.Token, cookie.Value, authState, "synthetic-code", "synthetic-oauth"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("callback exposes private data")
		}
	}
	// An HTTP retry keeps the cookie and returns the durable historical receipt.
	h, err := NewBrowserHandler(BrowserConfig{BrokerOrigin: brokerOrigin}, c, invitation)
	if err != nil {
		t.Fatal(err)
	}
	w = browserRequest(h, http.MethodGet, callbackPath+"?"+values.Encode(), "", cookie)
	if w.Code != http.StatusOK || driver.finished != 1 || len(w.Result().Cookies()) != 0 {
		t.Fatal("lost response retry repeated OAuth or discarded browser proof")
	}
}
func TestBrowserRejectsCSRFAndCallbackSubstitutionBeforeOAuth(t *testing.T) {
	for _, scenario := range []string{"missing cookie", "duplicate cookie", "wrong challenge", "duplicate JSON", "wrong origin", "missing origin", "bad query", "wrong issuer", "missing callback cookie", "other browser callback", "oversized callback", "encoded path", "forwarded host"} {
		t.Run(scenario, func(t *testing.T) {
			h, _, driver, invitation := testBrowser(t)
			cookie, challenge, path := browserEntry(t, h, invitation)
			body := `{"challenge":"` + challenge + `"}`
			if strings.Contains(scenario, "callback") || scenario == "bad query" || scenario == "wrong issuer" {
				if w := browserRequest(h, http.MethodPost, path, body, cookie); w.Code != http.StatusOK {
					t.Fatal("start failed")
				}
				values := callback()
				cookies := []*http.Cookie{cookie}
				switch scenario {
				case "missing callback cookie":
					cookies = nil
				case "other browser callback":
					another, _, _ := browserEntry(t, h, invitation)
					cookies = []*http.Cookie{another}
				case "bad query":
					values.Add("code", "other")
				case "wrong issuer":
					values.Set("iss", "https://foreign.example")
				case "oversized callback":
					values.Set("code", strings.Repeat("x", 10000))
				}
				w := browserRequest(h, http.MethodGet, callbackPath+"?"+values.Encode(), "", cookies...)
				if w.Code < 400 || driver.finished != 0 {
					t.Fatal("invalid browser callback reached OAuth")
				}
				return
			}
			r := httptest.NewRequest(http.MethodPost, brokerOrigin+path, strings.NewReader(body))
			r.Header.Set("Origin", brokerOrigin)
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(cookie)
			switch scenario {
			case "missing cookie":
				r.Header.Del("Cookie")
			case "duplicate cookie":
				r.AddCookie(cookie)
			case "wrong challenge":
				r.Body = io.NopCloser(strings.NewReader(`{"challenge":"` + strings.Repeat("0", 64) + `"}`))
			case "duplicate JSON":
				r = httptest.NewRequest(http.MethodPost, brokerOrigin+path, strings.NewReader(strings.TrimSuffix(body, "}")+`,"challenge":"`+challenge+`"}`))
				r.Header.Set("Origin", brokerOrigin)
				r.Header.Set("Content-Type", "application/json")
				r.AddCookie(cookie)
			case "wrong origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "missing origin":
				r.Header.Del("Origin")
			case "encoded path":
				r.URL.RawPath = strings.Replace(path, "/calendar/", "/%63alendar/", 1)
			case "forwarded host":
				r.Host = "foreign.example"
				r.Header.Set("X-Forwarded-Host", "calendar.example")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code < 400 || driver.started != 0 {
				t.Fatal("unconfirmed browser started OAuth")
			}
		})
	}
}
func TestBrowserServesOnlyExactOpaqueCalendarMetadata(t *testing.T) {
	h, c, _, invitation := testBrowser(t)
	w := browserRequest(h, http.MethodGet, metadataPath, "")
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("metadata unavailable or cacheable")
	}
	var metadata oauth.ClientMetadata
	if json.Unmarshal(w.Body.Bytes(), &metadata) != nil || metadata.ClientID != brokerOrigin+metadataPath || strings.Contains(metadata.Scope, "mailbox") {
		t.Fatal("wrong metadata profile")
	}
	for _, path := range []string{metadataPath + "?authority=" + owner, "/oauth/client/mailbox", "/oauth/calendar/client/unknown/metadata.json"} {
		if w := browserRequest(h, http.MethodGet, path, ""); w.Code != http.StatusNotFound {
			t.Fatal("unconfigured metadata served")
		}
	}
	runtime := c.oauth.(*browserOAuth)
	runtime.metadata.RedirectURIs = []string{"https://foreign.example/callback"}
	if _, err := NewBrowserHandler(BrowserConfig{BrokerOrigin: brokerOrigin}, c, invitation); err == nil {
		t.Fatal("cross-origin callback accepted")
	}
	runtime.metadata.RedirectURIs = []string{brokerOrigin + callbackPath}
	runtime.metadata.Scope = "atproto"
	if _, err := NewBrowserHandler(BrowserConfig{BrokerOrigin: brokerOrigin}, c, invitation); err == nil {
		t.Fatal("metadata changed the exact calendar grant")
	}
	runtime.metadata.Scope = strings.Join(runtime.scopes, " ")
	runtime.metadata.ClientID = brokerOrigin + "/oauth/calendar/client/" + member + "/metadata.json"
	if _, err := NewBrowserHandler(BrowserConfig{BrokerOrigin: brokerOrigin}, c, invitation); err == nil {
		t.Fatal("identity-derived metadata path accepted")
	}
}
func TestBrowserEntryRejectsUnknownOrExpiredInvitations(t *testing.T) {
	h, c, _, invitation := testBrowser(t)
	for _, path := range []string{"/calendar/invitations/" + nonce, "/calendar/invitations/" + invitation.Token + "?role=owner"} {
		w := browserRequest(h, http.MethodGet, path, "")
		if w.Code != http.StatusNotFound || bytes.Contains(w.Body.Bytes(), []byte(member)) || len(w.Result().Cookies()) != 0 {
			t.Fatal("unconfigured invitation exposed")
		}
	}
	c.now = func() time.Time { return c.config.ExpiresAt }
	w := browserRequest(h, http.MethodGet, "/calendar/invitations/"+invitation.Token, "")
	if w.Code != http.StatusGone || len(w.Result().Cookies()) != 0 {
		t.Fatal("expired invitation started browser flow")
	}
}

func TestBrowserCallbackPersistsRealCalendarOAuthAndRecoversAfterRestart(t *testing.T) {
	c, store, _, vault, key := testCoordinator(t)
	scopes, err := oauthclient.CalendarScopes(owner, "shared", false)
	if err != nil {
		t.Fatal(err)
	}
	tokenCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls++
		if r.URL.Path != "/oauth/token" || r.Header.Get("DPoP") == "" {
			t.Error("callback escaped token endpoint")
		}
		w.Header().Set("DPoP-Nonce", "synthetic-browser-nonce")
		json.NewEncoder(w).Encode(map[string]string{"sub": member, "scope": strings.Join(scopes, " "), "token_type": "DPoP", "access_token": "synthetic-browser-access", "refresh_token": "synthetic-browser-refresh"})
	}))
	defer server.Close()
	cfg := oauthclient.CalendarConfig{Config: oauthclient.Config{DID: member, Origin: server.URL, SpaceKey: "shared", ClientID: brokerOrigin + metadataPath, CallbackURL: brokerOrigin + callbackPath, AllowHTTP: true}, AuthorityDID: owner}
	manager, err := oauthclient.NewCalendar(cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	config := c.config
	config.MemberOrigin, config.AllowHTTP = server.URL, true
	c, err = New(config, store, manager)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow }
	// Seed only the initial authorization request; callback exchange and encrypted
	// session persistence use the real SDK. PAR and provider consent are untested.
	c.oauth = initialRequestRuntime{Manager: manager, store: store, origin: server.URL}
	invitation, err := c.Create(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewBrowserHandler(BrowserConfig{BrokerOrigin: brokerOrigin}, c, invitation)
	if err != nil {
		t.Fatal(err)
	}
	cookie, challenge, path := browserEntry(t, h, invitation)
	if w := browserRequest(h, http.MethodPost, path, `{"challenge":"`+challenge+`"}`, cookie); w.Code != http.StatusOK {
		t.Fatal("browser start failed")
	}
	values := url.Values{"state": {authState}, "iss": {server.URL}, "code": {"synthetic-code"}}
	failure := &failAcceptanceStore{recordStore: store, fail: true}
	c.store = failure
	if w := browserRequest(h, http.MethodGet, callbackPath+"?"+values.Encode(), "", cookie); w.Code != http.StatusServiceUnavailable {
		t.Fatal("receipt-write failure acknowledged")
	}
	if _, err := store.GetSession(t.Context(), syntax.DID(member), authState); err != nil {
		t.Fatal("callback session not persisted")
	}
	store.Close()
	reopened, err := authvault.Open(vault, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	manager, err = oauthclient.NewCalendar(cfg, reopened)
	if err != nil {
		t.Fatal(err)
	}
	c, err = New(config, reopened, manager)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow }
	h, err = NewBrowserHandler(BrowserConfig{BrokerOrigin: brokerOrigin}, c, invitation)
	if err != nil {
		t.Fatal(err)
	}
	if w := browserRequest(h, http.MethodGet, callbackPath+"?"+values.Encode(), "", cookie); w.Code != http.StatusOK || tokenCalls != 1 {
		t.Fatal("restart did not recover exact browser callback")
	}
}
