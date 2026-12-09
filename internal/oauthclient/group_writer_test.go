package oauthclient

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/oauthcompat"
)

func TestGroupWriterStartsWithAPublicClient(t *testing.T) {
	const origin = "https://group.example"
	const callback = "https://broker.example/oauth/steady/callback"
	cfg := Config{GroupMail: true, DID: testMemberDID, Origin: origin, Resolver: fileTestResolver{}, SpaceKey: "primary",
		ClientID: "https://broker.example/oauth/client/example/steady.json", CallbackURL: callback}
	manager, err := New(cfg, &startAndCallbackAuthStore{})
	if err != nil {
		t.Fatal(err)
	}
	transport := cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		headers := http.Header{"Content-Type": {"application/json"}}
		status := http.StatusOK
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			body = `{"authorization_servers":["https://group.example"]}`
		case "/.well-known/oauth-authorization-server":
			body = strings.ReplaceAll(fixtureAuthServerMetadata, "https://pds.example", origin)
		case "/oauth/token", "/oauth/par":
			data, err := io.ReadAll(r.Body)
			if err != nil || int64(len(data)) != r.ContentLength {
				t.Fatal("invalid form body length")
			}
			form, err := url.ParseQuery(string(data))
			if err != nil {
				t.Fatal(err)
			}
			if form.Has("client_assertion") || form.Has("client_assertion_type") {
				t.Fatal("public writer sent client assertion parameters")
			}
			if r.URL.Path == "/oauth/token" {
				if form.Get("code_verifier") == "" || r.Header.Get("DPoP") == "" {
					t.Fatal("missing callback proof")
				}
				headers.Set("DPoP-Nonce", "synthetic-nonce")
				body = `{"sub":"` + cfg.DID + `","scope":"` + strings.Join(manager.app.Config.Scopes, " ") + `","token_type":"DPoP","access_token":"synthetic-access","refresh_token":"synthetic-refresh"}`
				break
			}
			scopes, err := MailboxScopes(testMemberDID, cfg.SpaceKey)
			if err != nil || form.Get("scope") != strings.Join(scopes, " ") ||
				form.Get("client_id") != cfg.ClientID || form.Get("redirect_uri") != callback ||
				form.Get("code_challenge_method") != "S256" || form.Get("code_challenge") == "" ||
				r.Header.Get("DPoP") == "" || form.Get("state") == "" || form.Get("login_hint") != cfg.DID {
				t.Fatal("authorization lost the mailbox grant or its OAuth binding")
			}
			status, body = http.StatusCreated, `{"request_uri":"urn:synthetic:request","expires_in":90}`
		default:
			t.Fatalf("unexpected endpoint: %s", r.URL.Path)
		}
		return &http.Response{StatusCode: status, Header: headers, Request: r, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	compat := manager.app.Client.Transport.(oauthcompat.Transport)
	compat.Base = transport
	manager.app.Client.Transport = compat
	manager.app.Resolver.Client.Transport = transport
	started, err := manager.StartDetailed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	session, err := manager.Finish(t.Context(), url.Values{"state": {started.State}, "iss": {origin}, "code": {"synthetic-code"}})
	if err != nil {
		t.Fatal(err)
	}
	ClearSessionSecrets(session)
}
