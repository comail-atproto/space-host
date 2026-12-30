package oauthclient

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/authvault"
)

func TestSharedInboxScopesBindToTheAuthorizedAccount(t *testing.T) {
	scopes := SharedInboxLoginScopes()
	if len(scopes) != 3 || strings.Contains(strings.Join(scopes, " "), "did:") {
		t.Fatalf("shared metadata exposed an account or changed the number of scopes: %v", scopes)
	}
	if got, want := SharedInboxPreferredLoginScopes(), []string{"atproto", "blob:message/rfc822", PermissionMailboxScope}; !slices.Equal(got, want) {
		t.Fatalf("preferred scopes = %v, want %v", got, want)
	}
	for _, did := range []string{testMemberDID, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"} {
		materialized := slices.Clone(scopes)
		for index, scope := range materialized {
			if strings.HasPrefix(scope, "space:") {
				if !strings.Contains(scope, "authority=self&") || strings.Contains(scope, "skey=*") {
					t.Fatalf("a Space scope lacks an exact target: %q", scope)
				}
				materialized[index] = strings.Replace(scope, "authority=self&", "authority="+did+"&", 1)
			}
		}
		if err := ValidateInboxLoginGrant(materialized, did, "primary"); err != nil {
			t.Fatal("shared scopes changed the granted permissions", err)
		}
		if err := ValidateInboxLoginGrant(scopes, did, "primary"); err == nil {
			t.Fatal("an unresolved authority was accepted as a granted permission")
		}
		for _, changed := range [][]string{
			scopes[:len(scopes)-1],
			replaceScope(scopes, "skey=primary", "skey=*"),
			replaceScope(scopes, "authority=self", "authority=*"),
		} {
			if ValidateInboxLoginGrant(bindSharedInboxScopes(changed, did), did, "primary") == nil {
				t.Fatal("a changed shared grant was accepted")
			}
		}
	}
}

func TestSharedInboxStartsNewGrantsAndCompletesPendingOldCallbacks(t *testing.T) {
	const origin = "https://pds.example"
	const inboxOrigin = "https://broker.example"
	oldID := inboxOrigin + "/oauth/client/fullclient/steady.json"
	sharedID := inboxOrigin + SharedInboxMetadataPath
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })
	oldKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	sharedKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{DID: testMemberDID, Origin: origin, SpaceKey: "primary", Resolver: fileTestResolver{},
		ClientID: oldID, CallbackURL: inboxOrigin + sharedInboxCallbackPath,
		ClientAssertionKey: oldKey, ClientAssertionKeyID: "old-client", SharedInboxKey: sharedKey}
	manager, err := NewInboxLogin(cfg, vault)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := InboxLoginScopes(cfg.DID, cfg.SpaceKey)
	if err != nil {
		t.Fatal(err)
	}
	var parID, parScope, tokenID, sharedFailure string
	tokenScopes, refuseUploads, refuseSettings, settingsBroken := exact, false, false, false
	var parClients []string
	transport := cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		body, status := "", http.StatusOK
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			body = `{"authorization_servers":["https://pds.example"]}`
		case "/.well-known/oauth-authorization-server":
			body = fixtureAuthServerMetadata
		case "/oauth/par", "/oauth/token":
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			form, err := url.ParseQuery(string(data))
			if err != nil || form.Get("client_assertion") == "" || r.Header.Get("DPoP") == "" {
				t.Fatalf("OAuth request lacked its client assertion or session proof: %v", err)
			}
			if r.URL.Path == "/oauth/par" {
				parID, parScope = form.Get("client_id"), form.Get("scope")
				parClients = append(parClients, parID)
				body, status = `{"request_uri":"urn:synthetic:request","expires_in":90}`, http.StatusCreated
				if refuseUploads && strings.Contains(parScope, FileUploadScope) || refuseSettings && strings.Contains(parScope, SettingsScope) {
					status, body = http.StatusBadRequest, `{"error":"invalid_scope"}`
				}
				if settingsBroken && strings.Contains(parScope, SettingsScope) {
					status, body = http.StatusInternalServerError, `{"error":"server_error"}`
				}
				if parID == sharedID && sharedFailure != "" {
					status = http.StatusBadRequest
					body = `{"error":"` + sharedFailure + `"}`
				}
			} else {
				tokenID = form.Get("client_id")
				reply, _ := json.Marshal(map[string]any{"sub": cfg.DID, "token_type": "DPoP", "scope": strings.Join(tokenScopes, " "),
					"access_token": "synthetic-access", "refresh_token": "synthetic-refresh", "expires_in": 3600})
				body = string(reply)
			}
		default:
			t.Fatalf("unexpected provider request to %s", r.URL.Path)
		}
		headers := http.Header{"Content-Type": {"application/json"}, "Dpop-Nonce": {"synthetic-nonce"}}
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	manager.app.Resolver.Client.Transport.(*metadataCacheTransport).base = transport
	manager.app.Client.Transport = transport
	pendingOld, err := manager.StartDetailed(t.Context())
	if err != nil || parID != oldID || parScope != strings.Join(exact, " ") {
		t.Fatalf("old sign-in changed during preparation: %v", err)
	}
	manager.startWithShared = true
	preferredScopes := strings.Join(SharedInboxPreferredLoginScopes(), " ")
	pendingNew, err := manager.StartDetailed(t.Context())
	if err != nil || parID != sharedID || parScope != preferredScopes {
		t.Fatalf("new sign-in did not request the shared client and permission-set scopes: %v (%s)", err, parScope)
	}
	pendingPreferred, err := manager.StartDetailed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pendingSelf, err := manager.StartDetailed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pendingSplit, err := manager.StartDetailed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pendingCompiled, err := manager.StartDetailed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	uploadScopes := strings.Join(append(SharedInboxPreferredLoginScopes(), FileUploadScope), " ")
	if _, err := manager.StartWithOptions(t.Context(), LoginOptions{FileUploads: true}); err != nil || parScope != preferredScopes {
		t.Fatalf("a provider without blob writes was asked for file uploads: %v", err)
	}
	manager.fileUploads = true
	settingsBroken, parClients = true, nil
	if _, err := manager.StartWithOptions(t.Context(), LoginOptions{FileUploads: true, Settings: true}); err != nil || len(parClients) != 2 || parScope != strings.Join(SharedInboxLoginScopes(), " ") {
		t.Fatalf("a provider that breaks on the settings permission stopped the sign-in: %v", err)
	}
	settingsBroken = false
	pendingUploads, err := manager.StartWithOptions(t.Context(), LoginOptions{FileUploads: true})
	if err != nil || parID != sharedID || parScope != uploadScopes {
		t.Fatalf("sign-in did not ask for the optional upload permission: %v", err)
	}
	refuseUploads = true
	parClients = nil
	if _, err := manager.StartWithOptions(t.Context(), LoginOptions{FileUploads: true}); err != nil || !slices.Equal(parClients, []string{sharedID, sharedID}) || parScope != preferredScopes {
		t.Fatalf("a refused optional permission blocked sign-in: %v", err)
	}
	// Settings still go through when only the uploads are refused, and a provider
	// that knows neither gets a normal sign-in.
	both := LoginOptions{FileUploads: true, Settings: true}
	pendingSettings, err := manager.StartWithOptions(t.Context(), both)
	if err != nil || parScope != strings.Join(append(SharedInboxPreferredLoginScopes(), SettingsScope), " ") {
		t.Fatalf("a refused upload permission also dropped settings: %v", err)
	}
	refuseSettings = true
	if _, err := manager.StartWithOptions(t.Context(), both); err != nil || parScope != strings.Join(SharedInboxPreferredLoginScopes(), " ") {
		t.Fatalf("refused optional permissions blocked sign-in: %v", err)
	}
	refuseSettings = false
	refuseUploads = false
	parClients = nil
	sharedFailure = "invalid_scope"
	pendingFallback, err := manager.StartDetailed(t.Context())
	if err != nil || !slices.Equal(parClients, []string{sharedID, sharedID, oldID}) || parScope != strings.Join(exact, " ") {
		t.Fatalf("provider rejection did not retry the existing client with exact scopes: %v (%v)", err, parClients)
	}
	parClients = nil
	sharedFailure = "temporarily_unavailable"
	if _, err := manager.StartDetailed(t.Context()); err == nil || slices.Contains(parClients, oldID) {
		t.Fatalf("temporary provider failure should not change client identity: %v", err)
	}
	for _, item := range []struct {
		start  StartResult
		id     string
		scopes []string
	}{
		{pendingOld, oldID, exact},
		{pendingNew, sharedID, exact},
		{pendingFallback, oldID, exact},
		{pendingSelf, sharedID, SharedInboxLoginScopes()},
		{pendingPreferred, sharedID, SharedInboxPreferredLoginScopes()},
		{pendingSplit, sharedID, groupHostSharedGrant},
		{pendingCompiled, sharedID, append(slices.Clone(exact[:2]), compiledPermissionSet(t, "permissionMailbox")...)},
	} {
		tokenScopes = item.scopes
		session, err := manager.Finish(t.Context(), url.Values{"state": {item.start.State}, "iss": {origin}, "code": {"synthetic-code"}})
		if err != nil || tokenID != item.id || session.Config.ClientID != item.id {
			t.Fatalf("callback did not use the client that started it: %v", err)
		}
		sessionID := session.Data.SessionID
		ClearSessionSecrets(session)
		restarted, err := NewInboxLogin(cfg, vault)
		if err != nil {
			t.Fatal(err)
		}
		resumed, err := restarted.Resume(t.Context(), sessionID)
		if err != nil || resumed.Config.ClientID != item.id || ValidateInboxLoginGrant(resumed.Data.Scopes, cfg.DID, cfg.SpaceKey) != nil {
			t.Fatalf("restart lost the stored client identity or account permissions: %v", err)
		}
		ClearSessionSecrets(resumed)
	}
	tokenScopes = append(SharedInboxPreferredLoginScopes(), FileUploadScope)
	session, err := manager.Finish(t.Context(), url.Values{"state": {pendingUploads.State}, "iss": {origin}, "code": {"synthetic-code"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ClearSessionSecrets(session)
	if !manager.FileUploadsGranted(t.Context(), session.Data.SessionID) || manager.FileUploadsGranted(t.Context(), "missing") {
		t.Fatal("the stored sign-in lost its upload permission")
	}
	// The PDS answers a permission set with the exact Space grant.
	tokenScopes = append(slices.Clone(exact), "space:email.atmos.settings?authority="+cfg.DID+"&skey=self&collection=email.atmos.settingsDocument&action=read_self&action=create&action=update&action=delete&manage=create")
	settingsSession, err := manager.Finish(t.Context(), url.Values{"state": {pendingSettings.State}, "iss": {origin}, "code": {"synthetic-code"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ClearSessionSecrets(settingsSession)
	if _, granted := withoutOptions(settingsSession.Data.Scopes, cfg.DID); granted != (LoginOptions{Settings: true}) || manager.FileUploadsGranted(t.Context(), settingsSession.Data.SessionID) {
		t.Fatal("the stored sign-in lost its settings permission")
	}
}
