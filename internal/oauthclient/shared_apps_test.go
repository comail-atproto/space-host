package oauthclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
)

const (
	appPDS      = "https://pds.example"
	appOrigin   = "https://inbox.example"
	appSharedID = appOrigin + "/oauth-client-metadata.json"
)

type sharedAppCase struct {
	name, callback string
	changes        bool
	config         Config
	create         func(Config, *authvault.Store) (*Manager, error)
}

func (c sharedAppCase) start(ctx context.Context, m *Manager) (StartResult, error) {
	if c.changes {
		return m.StartWithDropbatChanges(ctx)
	}
	return m.StartDetailed(ctx)
}

func sharedAppCases() []sharedAppCase {
	personal := func(kind string) func(Config, *authvault.Store) (*Manager, error) {
		return func(cfg Config, vault *authvault.Store) (*Manager, error) {
			return NewPersonalAccount(cfg, kind, vault)
		}
	}
	dropbat := func(cfg Config, vault *authvault.Store) (*Manager, error) { return NewDropbat(cfg, vault) }
	cases := []sharedAppCase{
		{name: "calendar", callback: "/oauth/calendar/owner/callback/", config: Config{SpaceKey: "primary", CalendarNamespace: calendar.CanonicalSpaceType},
			create: func(cfg Config, vault *authvault.Store) (*Manager, error) { return NewCalendarAccount(cfg, vault) }},
		{name: "public calendar", callback: "/oauth/calendar/owner/callback/", config: Config{SpaceKey: "primary", CalendarNamespace: calendar.CanonicalSpaceType},
			create: func(cfg Config, vault *authvault.Store) (*Manager, error) { return NewCommunityCalendar(cfg, vault) }},
		{name: "contacts", callback: "/oauth/contacts/callback/", config: Config{SpaceKey: "personal"}, create: personal("contacts")},
		{name: "files", callback: "/oauth/files/callback/", config: Config{SpaceKey: "private"}, create: personal("files")},
		{name: "dropb.at read", callback: "/oauth/dropbat/callback/", create: dropbat},
		{name: "dropb.at change", callback: "/oauth/dropbat/callback/", changes: true, create: dropbat},
		{name: "AT Drive", callback: "/oauth/atdrive/callback/", create: func(cfg Config, vault *authvault.Store) (*Manager, error) { return NewAtdrive(cfg, vault) }},
	}
	for index := range cases {
		cfg := &cases[index].config
		cfg.DID, cfg.Origin, cfg.Resolver = testMemberDID, appPDS, fileTestResolver{}
		cfg.CallbackURL = appOrigin + cases[index].callback + strings.Repeat("m", 42) + "A"
		cfg.ClientID = appOrigin + strings.Replace(cases[index].callback, "/callback/", "/client/", 1) + strings.Repeat("m", 42) + "A/metadata.json"
	}
	return cases
}

// appProvider plays the PDS. Like the reference PDS, it repeats the scopes that
// the client asked for.
type appProvider struct {
	t         *testing.T
	refuse    string
	scope     string
	forms     []url.Values
	proofKeys []string
}

func (p *appProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, ""
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource":
		body = `{"authorization_servers":["` + appPDS + `"]}`
	case "/.well-known/oauth-authorization-server":
		body = strings.Replace(fixtureAuthServerMetadata, `"token_endpoint":`, `"revocation_endpoint":"`+appPDS+`/oauth/revoke","token_endpoint":`, 1)
	case "/oauth/par", "/oauth/token", "/oauth/revoke":
		data, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(data))
		p.forms = append(p.forms, form)
		var proof struct {
			JWK struct{ X string } `json:"jwk"`
		}
		header, _, _ := strings.Cut(r.Header.Get("DPoP"), ".")
		decoded, _ := base64.RawURLEncoding.DecodeString(header)
		_ = json.Unmarshal(decoded, &proof)
		p.proofKeys = append(p.proofKeys, proof.JWK.X)
		switch {
		case r.URL.Path == "/oauth/token":
			reply, _ := json.Marshal(map[string]any{"sub": testMemberDID, "token_type": "DPoP", "scope": p.scope,
				"access_token": "synthetic-access", "refresh_token": "synthetic-refresh", "expires_in": 3600})
			body = string(reply)
		case r.URL.Path == "/oauth/par" && p.refuse != "" && form.Get("client_id") == appSharedID:
			status, body = http.StatusBadRequest, `{"error":"`+p.refuse+`"}`
		case r.URL.Path == "/oauth/par":
			p.scope = form.Get("scope")
			status, body = http.StatusCreated, `{"request_uri":"urn:synthetic:request","expires_in":90}`
		}
	default:
		p.t.Errorf("unexpected provider request to %s", r.URL.Path)
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}, "Dpop-Nonce": {"synthetic-nonce"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (p *appProvider) last() url.Values { return p.forms[len(p.forms)-1] }

func (p *appProvider) serve(m *Manager) *Manager {
	m.app.Resolver.Client.Transport.(*metadataCacheTransport).base = p
	m.app.Client.Transport, m.client.Transport = p, p
	return m
}

func assertSharedAssertion(t *testing.T, form url.Values, key atcrypto.PrivateKey) {
	t.Helper()
	parts := strings.Split(form.Get("client_assertion"), ".")
	if form.Get("client_id") != appSharedID || len(parts) != 3 {
		t.Fatalf("request did not use the shared client: %q", form.Get("client_id"))
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	public, err := key.PublicKey()
	if err != nil || !strings.Contains(string(header), `"kid":"comail-1"`) || public.HashAndVerify([]byte(parts[0]+"."+parts[1]), signature) != nil {
		t.Fatal("request was not signed with the shared application key")
	}
}

func TestEveryAppStartsWithTheSharedClient(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := SharedInboxMetadata(appOrigin, key, false)
	if err != nil {
		t.Fatal(err)
	}
	declared := strings.Fields(metadata.Scope)
	if compact := slices.Compact(slices.Sorted(slices.Values(declared))); len(compact) != len(declared) || strings.Contains(metadata.Scope, "did:") {
		t.Fatal("shared metadata repeats a scope or names a member")
	}
	for _, c := range sharedAppCases() {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = vault.Close() })
			provider := &appProvider{t: t}
			create := func(shared bool) *Manager {
				t.Helper()
				cfg := c.config
				if shared {
					cfg.SharedInboxKey, cfg.StartWithSharedInbox = key, true
				}
				m, err := c.create(cfg, vault)
				if err != nil {
					t.Fatal(err)
				}
				return provider.serve(m)
			}
			finish := func(m *Manager, state string) (string, error) {
				session, err := m.Finish(t.Context(), url.Values{"state": {state}, "iss": {appPDS}, "code": {"synthetic-code"}})
				if err != nil {
					return "", err
				}
				defer ClearSessionSecrets(session)
				return session.Data.SessionID, nil
			}
			refresh := func(m *Manager, id string) {
				t.Helper()
				doer, err := m.AcquireDoer(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				defer doer.Close()
				if err := doer.refreshSteadySession(t.Context()); err != nil {
					t.Fatal(err)
				}
			}

			// A session from before this change.
			before := create(false)
			started, err := c.start(t.Context(), before)
			if err != nil || started.SharedApp {
				t.Fatal("old client start", err)
			}
			oldID, err := finish(before, started.State)
			if err != nil || oldID != started.State {
				t.Fatal("old client finish", err)
			}
			oldPending, err := c.start(t.Context(), before)
			if err != nil {
				t.Fatal(err)
			}

			m := create(true)
			own := m.ClientMetadata()
			if own.ClientID != c.config.ClientID || !slices.Equal(own.RedirectURIs, []string{c.config.CallbackURL}) {
				t.Fatal("the member's own client metadata changed")
			}
			provider.forms, provider.proofKeys = nil, nil
			started, err = c.start(t.Context(), m)
			if err != nil || !started.SharedApp || len(provider.forms) != 1 {
				t.Fatalf("start: %v shared=%t requests=%d", err, started.SharedApp, len(provider.forms))
			}
			asked := provider.last()
			assertSharedAssertion(t, asked, key)
			redirect, _ := url.Parse(started.AuthorizationURL)
			callback := appOrigin + c.callback + SharedCallbackID
			if redirect.Query().Get("client_id") != appOrigin+SharedInboxMetadataPath || asked.Get("redirect_uri") != callback || !slices.Contains(metadata.RedirectURIs, callback) {
				t.Fatalf("consent page got %s with callback %s", redirect, asked.Get("redirect_uri"))
			}
			for _, scope := range strings.Fields(asked.Get("scope")) {
				if !slices.Contains(declared, scope) {
					t.Fatalf("shared metadata does not declare %q", scope)
				}
			}
			second, err := c.start(t.Context(), m)
			if err != nil || provider.proofKeys[0] == "" || provider.proofKeys[0] == provider.proofKeys[1] {
				t.Fatal("two sign-ins share a DPoP key", err)
			}

			id, err := finish(m, started.State)
			if err != nil || id != SharedAppSessionID(started.State) {
				t.Fatalf("finish: %v id=%q", err, id)
			}
			assertSharedAssertion(t, provider.last(), key)
			requests := len(provider.forms)
			if _, err := finish(m, started.State); !errors.Is(err, ErrInvalidCallback) || len(provider.forms) != requests {
				t.Fatal("a callback state worked twice", err)
			}
			other := c.config
			other.DID, other.SharedInboxKey, other.StartWithSharedInbox = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", key, true
			stranger, err := c.create(other, vault)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := finish(provider.serve(stranger), second.State); !errors.Is(err, ErrInvalidCallback) || len(provider.forms) != requests {
				t.Fatal("a callback landed in another account", err)
			}

			// After a restart each session keeps the client that it started with.
			m = create(true)
			refresh(m, id)
			assertSharedAssertion(t, provider.last(), key)
			refresh(m, oldID)
			if form := provider.last(); form.Get("client_id") != c.config.ClientID || form.Get("client_assertion") != "" {
				t.Fatal("an old session refreshed with another client")
			}
			if finished, err := finish(m, oldPending.State); err != nil || finished != oldPending.State || provider.last().Get("client_id") != c.config.ClientID {
				t.Fatal("a sign-in that was open during the update did not finish", err)
			}
			if _, err := before.Resume(t.Context(), id); !errors.Is(err, ErrReauthorizationRequired) {
				t.Fatal("a shared session without the application key", err)
			}
			if err := m.RevokeAndDelete(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			assertSharedAssertion(t, provider.last(), key)
			if err := m.RevokeAndDelete(t.Context(), oldID); err != nil || provider.last().Get("client_id") != c.config.ClientID || provider.last().Get("client_assertion") != "" {
				t.Fatal("an old session ended with another client", err)
			}

			for _, code := range []string{"invalid_client", "invalid_client_metadata", "unauthorized_client", "invalid_scope", "invalid_request"} {
				provider.refuse, provider.forms = code, nil
				started, err := c.start(t.Context(), m)
				clients := make([]string, 0, len(provider.forms))
				for _, form := range provider.forms {
					clients = append(clients, form.Get("client_id"))
				}
				if err != nil || started.SharedApp || slices.Index(clients, c.config.ClientID) != len(clients)-1 || !strings.Contains(started.AuthorizationURL, url.QueryEscape(c.config.ClientID)) || provider.last().Get("redirect_uri") != c.config.CallbackURL {
					t.Fatalf("%s: %v clients=%v", code, err, clients)
				}
				if finished, err := finish(m, started.State); err != nil || finished != started.State || provider.last().Get("client_id") != c.config.ClientID {
					t.Fatal("fallback sign-in did not finish", err)
				}
			}
			provider.refuse, provider.forms = "temporarily_unavailable", nil
			if _, err := c.start(t.Context(), m); err == nil || len(provider.forms) != 1 {
				t.Fatal("a temporary failure changed the client", err)
			}
		})
	}
}

func TestSharedCallbackAddressFitsTheGatewayRoutes(t *testing.T) {
	// The gateway routes only this form.
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`).MatchString(SharedCallbackID) {
		t.Fatal("the gateway does not route the shared callback")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(SharedAppSessionID(strings.Repeat("A", 22)))
	if err != nil || len(raw) != 25 {
		t.Fatal("profile references refuse shared session IDs", err)
	}
}

func TestOnlyFixedAppTargetsUseTheSharedClient(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	cfg := sharedAppCases()[0].config
	cfg.SharedInboxKey, cfg.CalendarNamespace = key, ""
	if _, err := NewCalendarAccount(cfg, &testAuthStore{}); err == nil {
		t.Fatal("an older calendar used the shared client")
	}
}
