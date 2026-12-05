package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/golang-jwt/jwt/v5"
)

func opaqueContactsID(value byte) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string(value), 32)))
}

func configuredContacts() *contactsConfig {
	return &contactsConfig{Enabled: true, Epoch: contacts.PinnedEpoch, InboxIssuer: "https://inbox.example", InboxAssertionKeyFile: "/run/credentials/contacts-inbox-assertion-key", ActorDID: testAccountDID, PDSOrigin: "https://owner.example", SpaceKey: "personal", ProfileID: opaqueContactsID('d'), AddressBookID: "personal-address-book", VaultFile: "/var/lib/comail/contacts.enc", VaultKeyFile: "/var/lib/comail/contacts.key", SessionIDFile: "/run/credentials/contacts-session-ref"}
}

func TestContactsConfigIsAbsentByDefaultAndRejectsPartialOrReusedCredentials(t *testing.T) {
	c := validTestConfig()
	if c.Contacts != nil || validateConfig(c) != nil {
		t.Fatal("contacts must be absent and valid by default")
	}
	root := newRootHandler(http.NotFoundHandler(), nil, nil, nil, nil, nil)
	request := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/contacts/api/v1/book", nil)
	response := httptest.NewRecorder()
	root.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatal("contacts route mounted without optional config")
	}
	c.Contacts = configuredContacts()
	if err := validateConfig(c); err != nil {
		t.Fatal("valid contacts config rejected", err)
	}
	for _, mode := range []string{"disabled", "epoch", "foreign space", "mail vault", "mail key", "mail bearer", "duplicate path", "shared assertion key", "partial"} {
		t.Run(mode, func(t *testing.T) {
			c := validTestConfig()
			c.Contacts = configuredContacts()
			switch mode {
			case "disabled":
				c.Contacts.Enabled = false
			case "epoch":
				c.Contacts.Epoch = "wrong-epoch"
			case "foreign space":
				c.Contacts.SpaceKey = "*"
			case "mail vault":
				c.Contacts.VaultFile = c.VaultFile
			case "mail key":
				c.Contacts.VaultKeyFile = c.VaultKeyFile
			case "mail bearer":
				c.Contacts.SessionIDFile = c.RelayTokenFile
			case "duplicate path":
				c.Contacts.VaultKeyFile = c.Contacts.VaultFile
			case "shared assertion key":
				c.Contacts.InboxAssertionKeyFile = c.Contacts.SessionIDFile
			case "partial":
				c.Contacts.ProfileID = ""
			}
			if validateConfig(c) == nil {
				t.Fatal("unsafe contacts config accepted")
			}
		})
	}
}

func TestContactsRuntimeRejectsBadAssertionBeforeReadingVault(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "inbox-key")
	if err := os.WriteFile(keyFile, []byte(base64.RawURLEncoding.EncodeToString(public)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := configuredContacts()
	c.InboxAssertionKeyFile = keyFile
	builds := 0
	runtime := newContactsRuntime("https://spaces.comail.at", c, func(context.Context) (*contactapi.PersonalContacts, func(), error) {
		builds++
		return nil, nil, errors.New("synthetic authority unavailable")
	})
	metadataPath := "/oauth/contacts/client/" + c.ProfileID + "/metadata.json"
	metadataRequest := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at"+metadataPath, nil)
	metadataResponse := httptest.NewRecorder()
	runtime.ServeHTTP(metadataResponse, metadataRequest)
	var metadata struct {
		ClientID     string   `json:"client_id"`
		ClientName   string   `json:"client_name"`
		ClientURI    string   `json:"client_uri"`
		RedirectURIs []string `json:"redirect_uris"`
		Scope        string   `json:"scope"`
	}
	if metadataResponse.Code != http.StatusOK || builds != 0 || json.Unmarshal(metadataResponse.Body.Bytes(), &metadata) != nil || metadata.ClientID != "https://spaces.comail.at"+metadataPath || len(metadata.RedirectURIs) != 1 || metadata.RedirectURIs[0] != "https://spaces.comail.at/oauth/contacts/callback/"+c.ProfileID || oauthclient.ValidateContactsPersonalGrant(strings.Fields(metadata.Scope), c.ActorDID, c.SpaceKey) != nil {
		t.Fatal("configured contacts metadata was not served before runtime initialization")
	}
	if metadata.ClientName != "Comail Inbox" || metadata.ClientURI != "https://spaces.comail.at" {
		t.Fatal("contacts consent metadata does not use Inbox branding")
	}
	for _, target := range []string{"/contacts/api/v1/book?other=1", "/contacts/api/v1/unknown", "/contacts/api/v1/book"} {
		r := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at"+target, nil)
		if target == "/contacts/api/v1/book" {
			r.Header.Set("Authorization", "Bearer invalid")
		}
		w := httptest.NewRecorder()
		runtime.ServeHTTP(w, r)
		if w.Code < 400 || builds != 0 {
			t.Fatalf("invalid request initialized contacts: target=%s status=%d builds=%d", target, w.Code, builds)
		}
	}
	wrongTarget := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/contacts/api/v1/book", nil)
	wrongTarget.RequestURI = "/contacts/api/v1/book"
	wrongTarget.Header.Set("Authorization", "Bearer "+contactsToken(t, private, c, http.MethodGet, "/contacts/api/v1/apply", nil))
	wrongTargetResponse := httptest.NewRecorder()
	runtime.ServeHTTP(wrongTargetResponse, wrongTarget)
	if wrongTargetResponse.Code != http.StatusUnauthorized || builds != 0 {
		t.Fatal("request-bound assertion mismatch initialized contacts")
	}
	for _, mutate := range []func(*contactapi.ActorClaims){
		func(claims *contactapi.ActorClaims) { claims.OwnerDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb" },
		func(claims *contactapi.ActorClaims) { claims.ProfileID = opaqueContactsID('e') },
		func(claims *contactapi.ActorClaims) { claims.SpaceURI += "-other" },
		func(claims *contactapi.ActorClaims) { claims.AddressBookID = "other-book" },
		func(claims *contactapi.ActorClaims) { claims.Epoch = "other-epoch" },
	} {
		request := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/contacts/api/v1/book", nil)
		request.RequestURI = "/contacts/api/v1/book"
		request.Header.Set("Authorization", "Bearer "+contactsTokenMutated(t, private, c, http.MethodGet, request.RequestURI, nil, mutate))
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized || builds != 0 {
			t.Fatal("foreign actor, profile, Space, book, or epoch initialized contacts")
		}
	}
	for _, body := range []string{"{", strings.Repeat("x", contactapi.MaxRequestBody+1)} {
		request := httptest.NewRequest(http.MethodPost, "https://spaces.comail.at/contacts/api/v1/apply", strings.NewReader(body))
		request.RequestURI = "/contacts/api/v1/apply"
		request.Header.Set("Authorization", "Bearer invalid")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || builds != 0 {
			t.Fatal("malformed or oversized request initialized contacts")
		}
	}
	path := "/contacts/api/v1/book"
	r := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at"+path, nil)
	token := contactsToken(t, private, c, http.MethodGet, path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.RequestURI = path
	runtime.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || builds != 1 {
		t.Fatalf("valid signed request did not initialize runtime: status=%d builds=%d", w.Code, builds)
	}
	failing := newContactsRuntime("https://spaces.comail.at", c, func(context.Context) (*contactapi.PersonalContacts, func(), error) {
		return nil, nil, errors.New("synthetic-private-vault-detail")
	})
	root := newRootHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), nil, nil, nil, failing, nil)
	contactRequest := httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/contacts/api/v1/book", nil)
	contactRequest.RequestURI = "/contacts/api/v1/book"
	contactRequest.Header.Set("Authorization", "Bearer "+token)
	contactResponse := httptest.NewRecorder()
	root.ServeHTTP(contactResponse, contactRequest)
	mailResponse := httptest.NewRecorder()
	root.ServeHTTP(mailResponse, httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/mail", nil))
	if contactResponse.Code != http.StatusServiceUnavailable || strings.Contains(contactResponse.Body.String(), "synthetic-private") || mailResponse.Code != http.StatusNoContent {
		t.Fatal("contacts initialization failure leaked or blocked mail")
	}
}

func TestContactsBuilderValidatesPreProvisionedSessionBeforeNetwork(t *testing.T) {
	baseCalendar, _, calendarOptions, calls, _, _ := calendarBuildFixture(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	c := *configuredContacts()
	c.PDSOrigin = baseCalendar.OwnerPDSOrigin
	c.VaultFile = filepath.Join(root, "contacts.enc")
	c.VaultKeyFile = filepath.Join(root, "contacts.key")
	c.SessionIDFile = filepath.Join(root, "session-id")
	c.InboxAssertionKeyFile = filepath.Join(root, "assertion-key")
	id := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 16)))
	if err := os.WriteFile(c.SessionIDFile, []byte(id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	privateKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauthclient.ContactsPersonalScopes(c.ActorDID, c.SpaceKey)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(c.VaultFile, c.VaultKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	save := func(vault *authvault.Store, host string, grants []string) {
		t.Helper()
		if err := vault.SaveSession(t.Context(), oauth.ClientSessionData{AccountDID: syntax.DID(c.ActorDID), SessionID: id, HostURL: host, AuthServerURL: host, AuthServerTokenEndpoint: host + "/oauth/token", AuthServerRevocationEndpoint: host + "/oauth/revoke", AccessToken: "synthetic-contacts-access", RefreshToken: "synthetic-contacts-refresh", Scopes: grants, DPoPPrivateKeyMultibase: privateKey.Multibase()}); err != nil {
			t.Fatal(err)
		}
	}
	save(vault, c.PDSOrigin, scopes)
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}
	options := contactBuildOptions{allowHTTP: calendarOptions.allowHTTP, signingKeys: calendarOptions.signingKeys, repoKeys: calendarOptions.repoKeys}
	handler, cleanup, err := buildContactsAuthority(t.Context(), "https://spaces.comail.at", c, options)
	if err != nil || handler == nil || cleanup == nil || calls.Load() != 0 {
		t.Fatalf("contacts runtime did not build from exact pre-provisioned session: handler=%v calls=%d err=%v", handler != nil, calls.Load(), err)
	}
	cleanup()

	otherSpaceScopes, err := oauthclient.ContactsPersonalScopes(c.ActorDID, "other-space")
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct {
		name  string
		host  string
		grant []string
	}{{name: "foreign host", host: "https://foreign.example", grant: scopes}, {name: "foreign grant", host: c.PDSOrigin, grant: []string{"atproto"}}, {name: "foreign Space", host: c.PDSOrigin, grant: otherSpaceScopes}} {
		t.Run(invalid.name, func(t *testing.T) {
			vault, err := authvault.Open(c.VaultFile, c.VaultKeyFile)
			if err != nil {
				t.Fatal(err)
			}
			save(vault, invalid.host, invalid.grant)
			if err := vault.Close(); err != nil {
				t.Fatal(err)
			}
			if _, close, err := buildContactsAuthority(t.Context(), "https://spaces.comail.at", c, options); err == nil {
				if close != nil {
					close()
				}
				t.Fatal("foreign contacts session accepted")
			}
			if calls.Load() != 0 {
				t.Fatal("invalid contacts session reached provider")
			}
		})
	}
}

func contactsToken(t *testing.T, private ed25519.PrivateKey, c *contactsConfig, method, target string, body []byte) string {
	return contactsTokenMutated(t, private, c, method, target, body, nil)
}

func contactsTokenMutated(t *testing.T, private ed25519.PrivateKey, c *contactsConfig, method, target string, body []byte, mutate func(*contactapi.ActorClaims)) string {
	t.Helper()
	now := time.Now().UTC()
	digest := sha256.Sum256(body)
	claims := contactapi.ActorClaims{AddressBookID: c.AddressBookID, SpaceURI: "at://" + c.ActorDID + "/space/" + contacts.SpaceType + "/" + c.SpaceKey, OwnerDID: c.ActorDID, Epoch: c.Epoch, ProfileID: c.ProfileID, Method: method, RequestTarget: target, BodySHA256: hex.EncodeToString(digest[:]), RegisteredClaims: jwt.RegisteredClaims{Issuer: c.InboxIssuer, Subject: c.ActorDID, Audience: jwt.ClaimStrings{contactapi.ContactsAudience}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(45 * time.Second)), ID: "0123456789abcdef0123456789abcdef"}}
	if mutate != nil {
		mutate(&claims)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestContactsConsentCanStartWithoutProvisionedSession(t *testing.T) {
	base, _, options, calls, _, _ := calendarBuildFixture(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := configuredContacts()
	c.ReturnURL = "https://inbox.comail.at/en/contacts"
	c.SessionIDFile = ""
	c.PDSOrigin = base.OwnerPDSOrigin
	c.VaultFile = filepath.Join(dir, "contacts.enc")
	c.VaultKeyFile = filepath.Join(dir, "contacts.key")
	c.InboxAssertionKeyFile = filepath.Join(dir, "assertion")
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.InboxAssertionKeyFile, []byte(base64.RawURLEncoding.EncodeToString(public)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runtime := newContactsConsentRuntime("https://spaces.comail.at", c, contactBuildOptions{allowHTTP: options.allowHTTP, signingKeys: options.signingKeys, repoKeys: options.repoKeys})
	defer runtime.Close()
	request := httptest.NewRequest(http.MethodPost, "https://spaces.comail.at/contacts/api/v1/authorization", strings.NewReader(`{}`))
	request.RequestURI = "/contacts/api/v1/authorization"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer invalid")
	response := httptest.NewRecorder()
	runtime.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatal("bad assertion accepted", response.Code)
	}
	if _, err := os.Stat(c.VaultFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("bad assertion initialized vault", err)
	}
	request = httptest.NewRequest(http.MethodPost, "https://spaces.comail.at/contacts/api/v1/authorization", strings.NewReader(`{}`))
	request.RequestURI = "/contacts/api/v1/authorization"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+contactsToken(t, private, c, http.MethodPost, request.RequestURI, []byte(`{}`)))
	response = httptest.NewRecorder()
	runtime.ServeHTTP(response, request)
	var consent struct{ Status, Ticket string }
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &consent) != nil || consent.Status != "authorization_required" || len(consent.Ticket) != 43 || calls.Load() != 0 {
		t.Fatal("consent required an existing grant or contacted PDS", response.Code, response.Body.String(), calls.Load())
	}
	request = httptest.NewRequest(http.MethodGet, "https://spaces.comail.at/contacts/api/v1/book", nil)
	request.RequestURI = "/contacts/api/v1/book"
	request.Header.Set("Authorization", "Bearer "+contactsToken(t, private, c, http.MethodGet, request.RequestURI, nil))
	response = httptest.NewRecorder()
	runtime.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "authorization_required") || calls.Load() != 0 {
		t.Fatal("missing consent was not distinguished from access denial", response.Code, response.Body.String())
	}

}

func TestContactsBrowserConfigStillRequiresIsolatedCredentials(t *testing.T) {
	configured := validTestConfig()
	configured.Contacts = configuredContacts()
	configured.Contacts.ReturnURL = "https://inbox.comail.at/en/contacts"
	configured.Contacts.SessionIDFile = ""
	if err := validateConfig(configured); err != nil {
		t.Fatal("browser contacts config rejected", err)
	}
	for _, field := range []string{"vault", "key", "assertion", "return", "session"} {
		t.Run(field, func(t *testing.T) {
			c := validTestConfig()
			c.Contacts = configuredContacts()
			c.Contacts.ReturnURL = "https://inbox.comail.at/en/contacts"
			c.Contacts.SessionIDFile = ""
			switch field {
			case "vault":
				c.Contacts.VaultFile = ""
			case "key":
				c.Contacts.VaultKeyFile = ""
			case "assertion":
				c.Contacts.InboxAssertionKeyFile = ""
			case "return":
				c.Contacts.ReturnURL = "https://foreign.example/contacts"
			case "session":
				c.Contacts.SessionIDFile = "/run/credentials/old-grant"
			}
			if validateConfig(c) == nil {
				t.Fatal("unsafe browser contacts config accepted")
			}
		})
	}
}
