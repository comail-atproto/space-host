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
	"github.com/comail-atproto/space-host/internal/calendar"
)

func TestSharedInboxMetadataListsWhatASignInMayAskFor(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := SharedInboxMetadata("https://inbox.example", key, true)
	if err != nil {
		t.Fatal(err)
	}
	scopes := strings.Fields(metadata.Scope)
	// Each file that a member shares in dropb.at has a Space with its own key, and so
	// has each mailbox of Paul Frazee's proposal.
	anyKey := slices.IndexFunc(scopes, func(scope string) bool {
		return strings.Contains(scope, "skey=*") && !strings.HasPrefix(scope, "space:at.dropb.sharedFiles?authority=self&") && !slices.Contains(AtmailBridgeScopes(), scope)
	})
	for _, scope := range AtmailBridgeScopes() {
		if !slices.Contains(scopes, scope) {
			t.Errorf("shared metadata lacks %q", scope)
		}
	}
	if strings.Contains(metadata.Scope, "transition:") || anyKey >= 0 {
		t.Fatalf("shared metadata asks for more than Comail uses: %s", metadata.Scope)
	}
	// A provider refuses a scope that the client metadata does not list.
	for _, options := range []LoginOptions{{}, {FileUploads: true, Settings: true}, {Apps: true}, {Apps: true, FileUploads: true, Settings: true}} {
		for _, asked := range append(options.scopeSets(SharedInboxPreferredLoginScopes()), SharedInboxLoginScopes()) {
			for _, scope := range asked {
				if !slices.Contains(scopes, scope) {
					t.Fatalf("shared metadata lacks %q", scope)
				}
			}
		}
	}
	if !slices.Contains(scopes, AtmosphereMailScope) || !slices.Contains(metadata.RedirectURIs, "https://inbox.example"+AtmosphereMailCallbackPath) {
		t.Fatal("shared metadata cannot start joining Atmosphere Mail")
	}
	for _, options := range []LoginOptions{{}, {Apps: true, FileUploads: true, Settings: true}} {
		for _, asked := range options.scopeSets(SharedInboxPreferredLoginScopes()) {
			if slices.Contains(asked, AtmosphereMailScope) {
				t.Fatal("a sign-in asked for Atmosphere Mail")
			}
		}
	}
	// What the flows of Inbox ask for, letter for letter.
	for _, asked := range []string{
		"include:email.atmos.permissionDeclaration", "repo:email.atmos.declaration?action=create", "repo:email.atmos.declaration?action=delete",
		"repo:at.marque.dns?action=create&action=update",
		"space:at.marque.portfolio?authority=self&skey=self&collection=at.marque.dns&action=read&action=create&action=update",
		"space:at.marque.portfolio?authority=self&skey=self&collection=at.marque.domain&action=read_self",
		"space:org.atgrp.members?authority=self&skey=self&action=read",
		"space:email.atmos.mailbox?authority=self&skey=primary&action=read",
		"space:email.atmos.mailbox?authority=self&skey=primary&action=read&manage=create",
	} {
		if !slices.Contains(scopes, asked) {
			t.Fatalf("shared metadata lacks %q", asked)
		}
	}
	for _, callback := range []string{"/webmail/oauth/callback", "/inbox/signup/oauth/callback", "/inbox/waitlist/oauth/callback",
		"/account/findable/callback", "/account/marque-dns/callback", "/account/group-mail/callback", "/account/group-mail/setup-callback"} {
		if !slices.Contains(metadata.RedirectURIs, "https://inbox.example"+callback) {
			t.Fatalf("shared metadata lacks the callback %s", callback)
		}
	}
	for _, asked := range (LoginOptions{}).scopeSets(SharedInboxPreferredLoginScopes()) {
		if text := strings.Join(asked, " "); strings.Contains(text, "Calendar") || strings.Contains(text, "Contacts") || strings.Contains(text, "Files") {
			t.Fatalf("a normal sign-in asked for more than Mail: %s", text)
		}
	}
}

// A member reads the text of a permission set, but only the technical name of data
// that a sign-in asks for as it is. A PDS refuses every scope that the metadata does
// not list, so this covers all requests of the shared client.
func TestPermissionScreensUseTextInsteadOfRawNames(t *testing.T) {
	ours := func(scope string) bool {
		kind, name, _ := strings.Cut(scope, ":")
		return kind != "include" && (strings.HasPrefix(name, "email.atmos.") || strings.HasPrefix(name, "at.comail."))
	}
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := SharedInboxMetadata("https://inbox.example", key, true)
	if err != nil {
		t.Fatal(err)
	}
	// Add nothing here without a good reason. Publish a permission set instead.
	known := append(SharedInboxAllAppsScopes(), // only after a PDS refuses the sets
		"repo:email.atmos.declaration?action=create", "repo:email.atmos.declaration?action=delete", // the same, in Inbox
		// Group mail has no fitting permission set yet.
		"space:email.atmos.mailbox?authority=self&skey=primary&action=read",
		"space:email.atmos.mailbox?authority=self&skey=primary&action=read&manage=create")
	for _, scope := range strings.Fields(metadata.Scope) {
		if ours(scope) && !slices.Contains(known, scope) {
			t.Errorf("a permission screen would show the raw name in %q", scope)
		}
	}
	first := [][]string{atmosphereMail.requestScopes()}
	for _, options := range []LoginOptions{{}, {FileUploads: true, Settings: true}, {Apps: true}, {Apps: true, FileUploads: true, Settings: true}} {
		first = append(first, options.scopeSets(SharedInboxPreferredLoginScopes())[0])
	}
	for _, profile := range []grantProfile{grantCalendarAccount, grantContactsAccount, grantFilesAccount} {
		first = append(first, sharedAppScopeSets(profile, false)[0])
	}
	for _, asked := range first {
		if slices.ContainsFunc(asked, ours) {
			t.Errorf("asks for raw names before a PDS refused the permission set: %q", asked)
		}
	}
}

func TestIncrementalGroupwarePermissionSetsAndFallback(t *testing.T) {
	const origin = "https://pds.example"
	const broker = "https://spaces.example"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	cases := []struct {
		name         string
		includeScope string
		init         func(t *testing.T) *Manager
		validate     func([]string) error
	}{
		{
			name:         "calendar",
			includeScope: PermissionCalendarScope,
			init: func(t *testing.T) *Manager {
				if _, err := CalendarAccountMetadataScopes(testMemberDID, "primary", calendar.CanonicalSpaceType); err != nil {
					t.Fatal(err)
				}
				m, err := NewCalendarAccount(Config{
					DID: testMemberDID, Origin: origin, SpaceKey: "primary", CalendarNamespace: calendar.CanonicalSpaceType,
					Resolver: fileTestResolver{}, ClientID: broker + "/oauth/calendar/owner/client/c1/metadata.json",
					CallbackURL: broker + "/oauth/calendar/owner/callback/c1",
				}, vault)
				if err != nil {
					t.Fatal(err)
				}
				return m
			},
			validate: func(s []string) error {
				return ValidateCalendarAccountGrant(s, testMemberDID, "primary", calendar.CanonicalSpaceType)
			},
		},
		{
			name:         "contacts",
			includeScope: PermissionContactsScope,
			init: func(t *testing.T) *Manager {
				if _, err := PersonalAccountMetadataScopes("contacts", testMemberDID, "personal"); err != nil {
					t.Fatal(err)
				}
				m, err := NewPersonalAccount(Config{
					DID: testMemberDID, Origin: origin, SpaceKey: "personal",
					Resolver: fileTestResolver{}, ClientID: broker + "/oauth/contacts/client/p1/metadata.json",
					CallbackURL: broker + "/oauth/contacts/callback/p1",
				}, "contacts", vault)
				if err != nil {
					t.Fatal(err)
				}
				return m
			},
			validate: func(s []string) error {
				return ValidatePersonalAccountGrant(s, "contacts", testMemberDID, "personal")
			},
		},
		{
			name:         "files",
			includeScope: PermissionFilesScope,
			init: func(t *testing.T) *Manager {
				if _, err := PersonalAccountMetadataScopes("files", testMemberDID, "private"); err != nil {
					t.Fatal(err)
				}
				m, err := NewPersonalAccount(Config{
					DID: testMemberDID, Origin: origin, SpaceKey: "private",
					Resolver: fileTestResolver{}, ClientID: broker + "/oauth/files/client/f1/metadata.json",
					CallbackURL: broker + "/oauth/files/callback/f1",
				}, "files", vault)
				if err != nil {
					t.Fatal(err)
				}
				return m
			},
			validate: func(s []string) error {
				return ValidatePersonalAccountGrant(s, "files", testMemberDID, "private")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager := tc.init(t)
			metaScopes := strings.Fields(manager.ClientMetadata().Scope)
			if !slices.Contains(metaScopes, tc.includeScope) {
				t.Fatalf("metadata missing %s: %v", tc.includeScope, metaScopes)
			}
			rejectInclude := false
			var parScopes []string
			transport := cacheTestTransport(func(r *http.Request) (*http.Response, error) {
				body, status := "", http.StatusOK
				switch r.URL.Path {
				case "/.well-known/oauth-protected-resource":
					body = `{"authorization_servers":["https://pds.example"]}`
				case "/.well-known/oauth-authorization-server":
					body = fixtureAuthServerMetadata
				case "/oauth/par":
					data, _ := io.ReadAll(r.Body)
					form, _ := url.ParseQuery(string(data))
					scope := form.Get("scope")
					parScopes = append(parScopes, scope)
					if rejectInclude && strings.Contains(scope, "include:") {
						status, body = http.StatusBadRequest, `{"error":"invalid_scope"}`
					} else {
						status, body = http.StatusCreated, `{"request_uri":"urn:synthetic:req","expires_in":90}`
					}
				case "/oauth/token":
					reply, _ := json.Marshal(map[string]any{
						"sub": testMemberDID, "token_type": "DPoP", "scope": "atproto " + tc.includeScope,
						"access_token": "synthetic-access", "refresh_token": "synthetic-refresh", "expires_in": 3600,
					})
					body = string(reply)
				default:
					t.Fatalf("unexpected path %s", r.URL.Path)
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}, "Dpop-Nonce": {"n"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})
			manager.app.Resolver.Client.Transport.(*metadataCacheTransport).base = transport
			manager.app.Client.Transport = transport

			start, err := manager.StartDetailed(t.Context())
			if err != nil || parScopes[0] != "atproto "+tc.includeScope {
				t.Fatalf("include PAR = %v err=%v", parScopes, err)
			}
			session, err := manager.Finish(t.Context(), url.Values{"state": {start.State}, "iss": {origin}, "code": {"c"}})
			if err != nil || tc.validate(session.Data.Scopes) != nil {
				t.Fatalf("finish err=%v scopes=%v", err, session)
			}
			ClearSessionSecrets(session)

			rejectInclude = true
			parScopes = nil
			if _, err := manager.StartDetailed(t.Context()); err != nil || len(parScopes) != 2 || strings.Contains(parScopes[1], "include:") {
				t.Fatalf("fallback PAR = %v err=%v", parScopes, err)
			}
		})
	}
}
