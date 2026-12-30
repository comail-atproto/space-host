package oauthclient

import (
	"encoding/json"
	"errors"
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

var everyInboxApp = []InboxResource{InboxCalendar, InboxCalendarProperties, InboxCalendarSources, InboxContacts, InboxFiles}

func TestAppPermissionSetsAreExactlyWhatSpaceHostAccepts(t *testing.T) {
	var granted []string
	for _, name := range appPermissionSets {
		data, err := os.ReadFile("../../lexicons/email/atmos/" + strings.TrimPrefix(name, "include:email.atmos.") + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var set struct {
			ID   string
			Defs struct {
				Main struct {
					Type, Title, Detail string
					Permissions         []struct {
						Resource, SpaceType, Authority, Skey string
						Collection, Action, Manage           []string
					}
				}
			}
		}
		if err := json.Unmarshal(data, &set); err != nil {
			t.Fatal(err)
		}
		main := set.Defs.Main
		if "include:"+set.ID != name || main.Type != "permission-set" || main.Title == "" || main.Detail == "" {
			t.Fatalf("%+v", set)
		}
		for _, p := range main.Permissions {
			if p.Resource != "space" || p.Authority != "self" {
				t.Fatalf("%+v", p)
			}
			granted = append(granted, formatSpaceGrant(spaceGrant{spaceType: p.SpaceType, authority: testMemberDID, skey: p.Skey, collection: p.Collection, action: p.Action, manage: p.Manage}))
		}
	}
	mail, _ := InboxLoginScopes(testMemberDID, "primary")
	if validateAllAppsInboxGrant(append(mail, granted...), testMemberDID, "primary") != nil {
		t.Fatal(granted)
	}
}

func TestAppGrantsAreReadInEachProviderForm(t *testing.T) {
	apps := appGrants(testMemberDID)
	change := func(old, new string) []string {
		changed := slices.Clone(apps)
		for index := range changed {
			changed[index] = strings.Replace(changed[index], old, new, 1)
		}
		return changed
	}
	calendar := strings.Replace(apps[0], "space:email.atmos.calendar?", "space?type=email.atmos.calendar&", 1)
	for name, test := range map[string]struct {
		scopes []string
		want   bool
	}{
		"exact":            {apps, true},
		"other order":      {[]string{apps[3], apps[1], apps[0], apps[2]}, true},
		"self":             {change("authority="+testMemberDID, "authority=self"), true},
		"left out":         {change("authority="+testMemberDID+"&", ""), true},
		"in two parts":     {splitManagement(apps), true},
		"type as a field":  {append([]string{calendar}, apps[1:]...), true},
		"only the names":   {appPermissionSets, true},
		"none":             {nil, false},
		"two of the names": {appPermissionSets[:2], false},
		"one app missing":  {apps[:3], false},
		"one app twice":    {append(slices.Clone(apps), apps[0]), false},
		"less than asked":  {change("&action=create", ""), false},
		"no management":    {change("&manage=create", ""), false},
	} {
		settings := formatSpaceGrant(settingsGrant(testMemberDID))
		exact, _ := InboxLoginScopes(testMemberDID, "primary")
		for form, mail := range map[string][]string{"exact": exact, "self": SharedInboxLoginScopes(), "names": SharedInboxPreferredLoginScopes()} {
			granted := append(append(slices.Clone(mail), test.scopes...), settings, FileUploadScope)
			scopes := normalizeProfileGrant(bindSharedInboxScopes(granted, testMemberDID), grantInboxLogin, testMemberDID, "primary", "")
			// Mail must stay valid in every case.
			if err := validateInboxSessionGrant(scopes, testMemberDID, "primary"); err != nil {
				t.Fatal(name, form, err, scopes)
			}
			if hasAllAppsInboxGrant(scopes, testMemberDID, "primary") != test.want {
				t.Fatal(name, form, scopes)
			}
			if _, options := withoutOptions(scopes, testMemberDID); !options.Settings || !options.FileUploads {
				t.Fatal(name, form, "lost another permission", scopes)
			}
			if again := normalizeProfileGrant(bindSharedInboxScopes(scopes, testMemberDID), grantInboxLogin, testMemberDID, "primary", ""); !slices.Equal(again, scopes) {
				t.Fatal(name, form, "a saved sign-in changed", again)
			}
		}
	}
}

// A token that allows more than Comail asked for is refused, also when the
// sign-in did not ask for the apps.
func TestAppGrantsForMoreThanAskedAreRefused(t *testing.T) {
	apps := appGrants(testMemberDID)
	exact, _ := InboxLoginScopes(testMemberDID, "primary")
	for name, change := range map[string][2]string{
		"another action":     {"&action=create", "&action=create&action=delete"},
		"any key":            {"skey=personal", "skey=*"},
		"no key":             {"&skey=personal", ""},
		"another collection": {"&action=create", "&action=create&collection=email.atmos.other"},
		"another member":     {testMemberDID, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"},
		"more management":    {"&manage=create", "&manage=create&manage=delete"},
	} {
		changed := slices.Clone(apps)
		for index := range changed {
			changed[index] = strings.Replace(changed[index], change[0], change[1], 1)
		}
		if slices.Equal(changed, apps) {
			t.Fatal(name, "changed nothing", apps)
		}
		for _, granted := range [][]string{append(slices.Clone(exact), changed...), append(SharedInboxLoginScopes(), changed...)} {
			if scopes := normalizeProfileGrant(bindSharedInboxScopes(granted, testMemberDID), grantInboxLogin, testMemberDID, "primary", ""); validateInboxSessionGrant(scopes, testMemberDID, "primary") == nil {
				t.Fatal(name, "accepted", scopes)
			}
		}
	}
	for name, app := range map[string]string{"only the type": "space:email.atmos.calendar", "unknown form": "space?spaceType=email.atmos.filePersonal"} {
		if scopes := normalizeProfileGrant(append(slices.Clone(exact), app), grantInboxLogin, testMemberDID, "primary", ""); validateInboxSessionGrant(scopes, testMemberDID, "primary") == nil {
			t.Fatal(name, "accepted", scopes)
		}
	}
}

// One sign-in opens every app. A provider that knows less gives less, and never
// stops the sign-in.
func TestOneSignInOpensEveryApp(t *testing.T) {
	const pds = "https://pds.example"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault, err := authvault.Create(filepath.Join(dir, "oauth.vault"), filepath.Join(dir, "oauth.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	oldKey, _ := atcrypto.GeneratePrivateKeyP256()
	sharedKey, _ := atcrypto.GeneratePrivateKeyP256()
	manager, err := NewInboxLogin(Config{DID: testMemberDID, Origin: pds, SpaceKey: "primary", Resolver: fileTestResolver{}, StartWithSharedInbox: true,
		ClientID: "https://broker.example/oauth/client/fullclient/steady.json", CallbackURL: "https://broker.example" + sharedInboxCallbackPath,
		ClientAssertionKey: oldKey, ClientAssertionKeyID: "old-client", SharedInboxKey: sharedKey, OptionalFileUploads: true}, vault)
	if err != nil {
		t.Fatal(err)
	}
	mail, _ := InboxLoginScopes(testMemberDID, "primary")
	var refuses, breaksOn []string
	var asked string
	requests := 0
	transport := cacheTestTransport(func(r *http.Request) (*http.Response, error) {
		body, status := "{}", http.StatusOK
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource":
			body = `{"authorization_servers":["` + pds + `"]}`
		case "/.well-known/oauth-authorization-server":
			body = fixtureAuthServerMetadata
		case "/oauth/par":
			_ = r.ParseForm()
			requests++
			asked, body, status = r.Form.Get("scope"), `{"request_uri":"urn:synthetic:request","expires_in":90}`, http.StatusCreated
			names := func(unknown string) bool { return strings.Contains(asked, unknown) }
			if slices.ContainsFunc(refuses, names) {
				body, status = `{"error":"invalid_scope"}`, http.StatusBadRequest
			}
			if slices.ContainsFunc(breaksOn, names) {
				body, status = `{"error":"server_error"}`, http.StatusInternalServerError
			}
		case "/oauth/token":
			// The reference PDS answers permission sets with the exact grants.
			scopes := slices.Clone(mail)
			if strings.Contains(asked, PermissionCalendarScope) || strings.Contains(asked, "space:email.atmos.calendar?") {
				scopes = append(scopes, appGrants(testMemberDID)...)
			}
			if strings.Contains(asked, SettingsScope) {
				scopes = append(scopes, formatSpaceGrant(settingsGrant(testMemberDID)))
			}
			body = `{"sub":"` + testMemberDID + `","token_type":"DPoP","access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_in":3600,"scope":"` + strings.Join(scopes, " ") + `"}`
		default:
			t.Errorf("unexpected request to %s", r.URL)
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}, "Dpop-Nonce": {"synthetic-nonce"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	manager.app.Resolver.Client.Transport.(*metadataCacheTransport).base = transport
	manager.app.Client.Transport, manager.client.Transport = transport, transport

	sets := append(SharedInboxPreferredLoginScopes(), appPermissionSets...)
	for _, test := range []struct {
		name           string
		options        LoginOptions
		refuses        []string
		breaksOn       []string
		want           []string
		requests       int
		apps, settings bool
	}{
		{"knows every set", LoginOptions{Apps: true, Settings: true}, nil, nil, append(slices.Clone(sets), SettingsScope), 1, true, true},
		{"does not know settings", LoginOptions{Apps: true, Settings: true}, []string{SettingsScope}, nil, sets, 2, true, false},
		{"asks to keep uploads too", LoginOptions{Apps: true, Settings: true, FileUploads: true}, nil, nil, append(slices.Clone(sets), FileUploadScope, SettingsScope), 1, true, true},
		{"keeps uploads and settings without sets", LoginOptions{Apps: true, Settings: true, FileUploads: true}, []string{PermissionFilesScope}, nil, append(SharedInboxAllAppsScopes(), FileUploadScope, SettingsScope), 5, true, true},
		{"keeps the apps when uploads are refused", LoginOptions{Apps: true, Settings: true, FileUploads: true}, []string{FileUploadScope}, nil, append(slices.Clone(sets), SettingsScope), 3, true, true},
		{"keeps settings with Mail only", LoginOptions{Apps: true, Settings: true}, []string{"alendar"}, nil, append(SharedInboxPreferredLoginScopes(), SettingsScope), 5, false, true},
		{"does not know one app", LoginOptions{Apps: true}, []string{PermissionFilesScope}, nil, SharedInboxAllAppsScopes(), 2, true, false},
		{"knows no set", LoginOptions{Apps: true, Settings: true}, []string{"include:"}, nil, SharedInboxAllAppsScopes(), 4, true, false},
		{"takes Mail only", LoginOptions{Apps: true}, []string{"alendar"}, nil, SharedInboxPreferredLoginScopes(), 3, false, false},
		{"breaks on a set", LoginOptions{Apps: true, Settings: true}, nil, []string{"include:"}, SharedInboxLoginScopes(), 2, false, false},
		{"was not asked", LoginOptions{}, nil, nil, SharedInboxPreferredLoginScopes(), 1, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			refuses, breaksOn, requests = test.refuses, test.breaksOn, 0
			started, err := manager.StartWithOptions(t.Context(), test.options)
			if err != nil || asked != strings.Join(test.want, " ") || requests != test.requests || started.Apps != test.apps {
				t.Fatalf("requests=%d asked=%s err=%v", requests, asked, err)
			}
			session, err := manager.Finish(t.Context(), url.Values{"state": {started.State}, "iss": {pds}, "code": {"synthetic-code"}})
			if err != nil {
				t.Fatal(err)
			}
			id := session.Data.SessionID
			ClearSessionSecrets(session)
			opens := func(resource InboxResource, want bool) {
				t.Helper()
				doer, err := manager.AcquireInboxDoer(t.Context(), id, resource)
				if want && err != nil || !want && !errors.Is(err, ErrReauthorizationRequired) {
					t.Fatal(resource, err)
				}
				doer.Close()
			}
			if manager.AppsGranted(t.Context(), id) != test.apps {
				t.Fatal("wrong answer about the apps")
			}
			opens(InboxMail, true)
			opens(InboxSettings, test.settings)
			for _, resource := range everyInboxApp {
				opens(resource, test.apps)
			}
		})
	}
}
