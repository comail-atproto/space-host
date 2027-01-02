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
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/settings"
)

func settingsRequest(method, endpoint, query, body string) *http.Request {
	request, _ := http.NewRequest(method, "http://127.0.0.1:49152/xrpc/"+endpoint+query, strings.NewReader(body))
	if method == http.MethodGet {
		request.Body = http.NoBody
	}
	request.Header.Set("Content-Type", "application/json")
	return request
}

func TestSettingsPermissionReachesOnlyTheSettingsRecord(t *testing.T) {
	const space = "at:space/" + testMemberDID + "/email.atmos.settings/self"
	const target = `"space":"` + space + `","repo":"` + testMemberDID + `","collection":"email.atmos.settingsDocument","rkey":"webmail"`
	scopes, _ := allAppsInboxScopes(testMemberDID, "mail")
	manager, store := inboxTestManager(t, scopes, "http://127.0.0.1:49152")
	if _, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxSettings); !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatal("a sign-in without the permission opened settings", err)
	}
	granted := formatSpaceGrant(settingsGrant(testMemberDID))
	store.session.Scopes = append(slices.Clone(scopes), granted)
	query := "?" + url.Values{"space": {space}, "repo": {testMemberDID}, "collection": {"email.atmos.settingsDocument"}, "rkey": {"webmail"}}.Encode()
	const lookup = "com.atproto.space.getSpace"
	spaceQuery := "?" + url.Values{"space": {space}}.Encode()
	const get, put, remove, create = "com.atproto.space.getRecord", "com.atproto.space.putRecord", "com.atproto.space.deleteRecord", "com.atproto.space.createSpace"
	const newSpace = `{"spaceType":"email.atmos.settings","skey":"self","policy":{"$type":"com.atproto.personalspace.policy"}}`
	for _, resource := range []InboxResource{InboxMail, InboxCalendar, InboxContacts, InboxFiles, InboxSettings} {
		view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", resource)
		if err != nil {
			t.Fatal(resource, err)
		}
		for endpoint, request := range map[string]*http.Request{
			get: settingsRequest("GET", get, query, ""), put: settingsRequest("POST", put, "", `{`+target+`,"record":{}}`),
			remove: settingsRequest("POST", remove, "", `{`+target+`}`), create: settingsRequest("POST", create, "", newSpace),
			lookup: settingsRequest("GET", lookup, spaceQuery, ""),
		} {
			if view.validInboxRequest(request, endpoint) != (resource == InboxSettings) {
				t.Fatal("settings permission reached the wrong resource", resource, endpoint)
			}
		}
		if resource == InboxSettings {
			for endpoint, request := range map[string]*http.Request{
				get: settingsRequest("GET", get, strings.Replace(query, "webmail", "tasks", 1), ""), put: settingsRequest("POST", put, "", strings.Replace(`{`+target+`,"record":{}}`, "webmail", "tasks", 1)),
			} {
				if !view.validInboxRequest(request, endpoint) {
					t.Fatal("refused the member's task list", endpoint)
				}
			}
			for name, changed := range map[string]*http.Request{
				"another record":     settingsRequest("GET", get, strings.Replace(query, "webmail", "other", 1), ""),
				"another write":      settingsRequest("POST", put, "", strings.Replace(`{`+target+`,"record":{}}`, "webmail", "other", 1)),
				"another member":     settingsRequest("GET", get, strings.ReplaceAll(query, "rfwh", "bbbb"), ""),
				"mail":               settingsRequest("GET", get, strings.Replace(query, "email.atmos.settings%2F", "email.atmos.mailbox%2F", 1), ""),
				"another Space":      settingsRequest("GET", lookup, strings.Replace(spaceQuery, "email.atmos.settings", "email.atmos.mailbox", 1), ""),
				"lookup of a record": settingsRequest("GET", lookup, query, ""),
				"extra query":        settingsRequest("GET", get, query+"&x=1", ""),
				"public repository":  settingsRequest("POST", "com.atproto.repo.putRecord", "", `{`+target+`,"record":{}}`),
				"mail write":         settingsRequest("POST", put, "", strings.Replace(`{`+target+`,"record":{}}`, "email.atmos.settings/", "email.atmos.mailbox/", 1)),
				"duplicate field":    settingsRequest("POST", put, "", `{`+target+`,"record":{},"rkey":"webmail"}`),
				"shared Space":       settingsRequest("POST", create, "", strings.Replace(newSpace, "personalspace", "memberspace", 1)),
				"another Space type": settingsRequest("POST", create, "", strings.Replace(newSpace, "settings", "mailbox", 1)),
				"whole Space":        settingsRequest("POST", "com.atproto.space.deleteSpace", "", `{"space":"`+space+`"}`),
			} {
				if view.validInboxRequest(changed, strings.TrimPrefix(changed.URL.Path, "/xrpc/")) {
					t.Fatal("accepted a changed settings request:", name)
				}
			}
		}
		view.Close()
	}
	for name, changed := range map[string][]string{
		"twice":      {granted, granted},
		"any key":    {strings.Replace(granted, "skey=self", "skey=*", 1)},
		"whole read": {strings.Replace(granted, "read_self", "read", 1)},
		"other DID":  {strings.Replace(granted, testMemberDID, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", 1)},
	} {
		if !errors.Is(validateInboxSessionGrant(append(slices.Clone(scopes), changed...), testMemberDID, "mail"), repository.ErrUnauthorized) {
			t.Fatal("accepted a changed grant:", name)
		}
	}
}

func TestSettingsGrantIsReadInEachProviderForm(t *testing.T) {
	granted := formatSpaceGrant(settingsGrant(testMemberDID))
	base, _ := InboxLoginScopes(testMemberDID, "primary")
	records, management := strings.Replace(granted, "&manage=create", "", 1), "space:email.atmos.settings?authority="+testMemberDID+"&skey=self&manage=create"
	for name, test := range map[string]struct {
		scopes []string
		want   bool
	}{
		"exact":           {[]string{granted}, true},
		"twice":           {[]string{granted, granted}, true},
		"self":            {[]string{strings.Replace(granted, "authority="+testMemberDID, "authority=self", 1)}, true},
		"left out":        {[]string{strings.Replace(granted, "authority="+testMemberDID+"&", "", 1)}, true},
		"other order":     {[]string{strings.Replace(granted, "&action=read_self&action=create", "&action=create&action=read_self", 1)}, true},
		"in two parts":    {[]string{records, management}, true},
		"only the name":   {[]string{SettingsScope}, false},
		"only records":    {[]string{records}, false},
		"more than asked": {[]string{strings.Replace(granted, "&action=read_self", "&collection=email.atmos.other&action=read_self", 1)}, false},
		"type as a field": {[]string{strings.Replace(granted, "space:email.atmos.settings?", "space:?type=email.atmos.settings&", 1)}, true},
		"no colon":        {[]string{strings.Replace(granted, "space:email.atmos.settings?", "space?type=email.atmos.settings&", 1)}, true},
		"unknown form":    {[]string{strings.Replace(granted, "space:email.atmos.settings?", "space:?spaceType=email.atmos.settings&", 1)}, false},
		"only the type":   {[]string{"space:email.atmos.settings"}, false},
		"another member":  {[]string{strings.Replace(granted, testMemberDID, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", 1)}, false},
	} {
		// The rest of the sign-in must stay valid in every case.
		scopes := normalizeGranted(append(slices.Clone(base), test.scopes...), testMemberDID)
		if err := validateInboxSessionGrant(scopes, testMemberDID, "primary"); err != nil {
			t.Fatal(name, err)
		}
		if _, options := withoutOptions(scopes, testMemberDID); options.Settings != test.want {
			t.Fatal(name, scopes)
		}
		// A host that echoes the asked scopes writes the other grants with self too.
		shared := bindSharedInboxScopes(append(SharedInboxLoginScopes(), test.scopes...), testMemberDID)
		if err := validateInboxSessionGrant(shared, testMemberDID, "primary"); err != nil {
			t.Fatal(name, "shared", err)
		}
		names := bindSharedInboxScopes(append(SharedInboxPreferredLoginScopes(), test.scopes...), testMemberDID)
		if err := validateInboxSessionGrant(names, testMemberDID, "primary"); err != nil {
			t.Fatal(name, "names", err)
		}
		if _, options := withoutOptions(names, testMemberDID); options.Settings != (test.want || name == "only the name") {
			t.Fatal(name, "names", names)
		}
	}
}

func TestSettingsPermissionSetIsExactlyWhatSpaceHostAccepts(t *testing.T) {
	data, err := os.ReadFile("../../lexicons/email/atmos/permissionSettings.json")
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		ID   string
		Defs struct {
			Main struct {
				Type, Title, Detail string
				Permissions         []struct {
					Resource, SpaceType, Skey  string
					Collection, Action, Manage []string
				}
			}
		}
	}
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	main := set.Defs.Main
	if "include:"+set.ID != SettingsScope || main.Type != "permission-set" || main.Title == "" || main.Detail == "" || len(main.Permissions) != 1 {
		t.Fatalf("%+v", set)
	}
	granted := main.Permissions[0]
	scope := formatSpaceGrant(spaceGrant{spaceType: granted.SpaceType, authority: testMemberDID, skey: granted.Skey, collection: granted.Collection, action: granted.Action, manage: granted.Manage})
	if granted.Resource != "space" || !isSettingsGrant(scope, testMemberDID) {
		t.Fatal(scope)
	}
}

// Bluesky's hosts, for example, sign members in at bsky.social and not at their PDS.
func TestSettingsPermissionWorksWhereThePDSSignsInElsewhere(t *testing.T) {
	const pds, signIn = "https://pds.example", "https://sign-in.example"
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
		ClientAssertionKey: oldKey, ClientAssertionKeyID: "old-client", SharedInboxKey: sharedKey}, vault)
	if err != nil {
		t.Fatal(err)
	}
	exact, _ := InboxLoginScopes(testMemberDID, "primary")
	refuse, granted, saved := false, "", ""
	only := func(origin string) http.RoundTripper {
		return cacheTestTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme+"://"+r.URL.Host != origin {
				t.Errorf("%s went to the wrong server", r.URL)
			}
			body, status := "{}", http.StatusOK
			switch r.URL.Path {
			case "/.well-known/oauth-protected-resource":
				body = `{"authorization_servers":["` + signIn + `"]}`
			case "/.well-known/oauth-authorization-server":
				body = strings.ReplaceAll(fixtureAuthServerMetadata, pds, signIn)
			case "/oauth/par":
				_ = r.ParseForm()
				granted, body, status = r.Form.Get("scope"), `{"request_uri":"urn:synthetic:request","expires_in":90}`, http.StatusCreated
				if refuse && strings.Contains(granted, SettingsScope) {
					body, status = `{"error":"invalid_scope"}`, http.StatusBadRequest
				}
			case "/oauth/token":
				scopes := slices.Clone(exact)
				if strings.Contains(granted, SettingsScope) {
					scopes = append(scopes, formatSpaceGrant(settingsGrant(testMemberDID)))
				}
				body = `{"sub":"` + testMemberDID + `","token_type":"DPoP","access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_in":3600,"scope":"` + strings.Join(scopes, " ") + `"}`
			case "/xrpc/com.atproto.space.getSpace":
				body = `{"policy":{"$type":"` + settings.PersonalPolicy + `"}}`
			case "/xrpc/com.atproto.space.getRecord":
				body, status = `{"error":"RecordNotFound"}`, http.StatusBadRequest
			case "/xrpc/com.atproto.space.putRecord":
				data, _ := io.ReadAll(r.Body)
				saved, body = string(data), `{"cid":"v1"}`
			default:
				t.Errorf("unexpected request to %s", r.URL)
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}, "Dpop-Nonce": {"synthetic-nonce"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})
	}
	manager.app.Resolver.Client.Transport.(*metadataCacheTransport).base = only(pds)
	manager.app.Client.Transport, manager.client.Transport = only(pds), only(pds)
	manager.newIssuerClient = func(string) (*http.Client, error) { return &http.Client{Transport: only(signIn)}, nil }

	for _, refuse = range []bool{false, true} {
		started, err := manager.StartWithOptions(t.Context(), LoginOptions{Settings: true})
		if err != nil || started.Issuer != signIn || !strings.HasPrefix(started.AuthorizationURL, signIn+"/") {
			t.Fatal("sign-in did not start at the address that the PDS names", started, err)
		}
		session, err := manager.Finish(t.Context(), url.Values{"state": {started.State}, "iss": {signIn}, "code": {"synthetic-code"}})
		if err != nil {
			t.Fatal("refused:", refuse, err)
		}
		id := session.Data.SessionID
		ClearSessionSecrets(session)
		doer, err := manager.AcquireInboxDoer(t.Context(), id, InboxSettings)
		if refuse {
			if !errors.Is(err, ErrReauthorizationRequired) {
				t.Fatal("a refused permission opened settings", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if revision, err := (settings.Store{DID: testMemberDID, Origin: pds, Key: settings.Webmail}).Save(t.Context(), doer, `{"theme":"dark"}`, ""); err != nil || revision != "v1" || !strings.Contains(saved, "theme") {
			t.Fatal("the settings did not reach the PDS", revision, err)
		}
		doer.Close()
	}
}

// A host that knows the mailbox permission set writes the grant itself, and not
// every host writes it like Comail does.
func TestMailboxGrantIsReadInEachProviderForm(t *testing.T) {
	exact, err := InboxLoginScopes(testMemberDID, "primary")
	if err != nil {
		t.Fatal(err)
	}
	granted, own := exact[2], "authority="+testMemberDID
	replace := func(old, next string) []string { return []string{strings.Replace(granted, old, next, 1)} }
	collections := strings.Split(granted[strings.Index(granted, "&collection="):strings.Index(granted, "&action=")], "&")[1:]
	slices.Sort(collections)
	sorted := "space:email.atmos.mailbox?skey=primary&" + strings.Join(collections, "&") + "&action=read&action=create&manage=create"
	for name, test := range map[string]struct {
		grant []string
		want  bool
	}{
		"exact":             {[]string{granted}, true},
		"self":              {replace(own, "authority=self"), true},
		"left out":          {replace(own+"&", ""), true},
		"sorted, no member": {[]string{sorted}, true},
		"type as a field":   {replace("space:email.atmos.mailbox?", "space?type=email.atmos.mailbox&"), true},
		"in two parts":      {[]string{strings.Replace(sorted, "&manage=create", "", 1), "space:email.atmos.mailbox?skey=primary&action=read&manage=create"}, true},
		"self in two parts": {[]string{strings.Replace(strings.Replace(granted, own, "authority=self", 1), "&manage=create", "", 1), "space:email.atmos.mailbox?authority=self&skey=primary&action=read&manage=create"}, true},
		"any member":        {replace(own, "authority=*"), false},
		"another member":    {replace(testMemberDID, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"), false},
		"any key":           {[]string{strings.Replace(sorted, "skey=primary", "skey=*", 1)}, false},
		"no key":            {[]string{strings.Replace(sorted, "skey=primary&", "", 1)}, false},
		"more than asked":   {[]string{strings.Replace(sorted, "&action=create", "&action=create&action=update", 1)}, false},
		"all collections":   {[]string{sorted + "&collection=*"}, false},
		"no action":         {[]string{strings.Replace(sorted, "&action=read&action=create", "", 1)}, false},
		"other Space":       {[]string{strings.Replace(sorted, "space:email.atmos.mailbox?", "space:email.atmos.other?type=email.atmos.mailbox&", 1)}, false},
		"no creation":       {[]string{strings.Replace(sorted, "&manage=create", "", 1)}, false},
		"twice":             {[]string{granted, sorted}, false},
	} {
		scopes := append(slices.Clone(exact[:2]), test.grant...)
		bound := normalizeProfileGrant(scopes, grantInboxLogin, testMemberDID, "primary", "")
		if got := validateInboxSessionGrant(bound, testMemberDID, "primary") == nil; got != test.want {
			t.Errorf("%s: accepted=%v, want %v (%v)", name, got, test.want, bound)
		}
		if got := validateInboxSessionGrant(bindSharedInboxScopes(scopes, testMemberDID), testMemberDID, "primary") == nil; got != test.want {
			t.Errorf("%s with the shared client: accepted=%v, want %v", name, got, test.want)
		}
		// Settings, and all apps, come on top of the mailbox in the same form.
		more := append(slices.Clone(scopes), strings.Replace(formatSpaceGrant(settingsGrant(testMemberDID)), own+"&", "", 1))
		for _, app := range appGrants(testMemberDID) {
			more = append(more, strings.Replace(app, own+"&", "", 1))
		}
		full := bindSharedInboxScopes(more, testMemberDID)
		_, options := withoutOptions(full, testMemberDID)
		if got := validateInboxSessionGrant(full, testMemberDID, "primary") == nil; got != test.want || test.want && (!options.Settings || !hasAllAppsInboxGrant(full, testMemberDID, "primary")) {
			t.Errorf("%s with every app: accepted=%v, want %v (%v)", name, got, test.want, full)
		}
	}
}

func TestRejectedGrantFormHoldsOnlyKnownWords(t *testing.T) {
	for scope, want := range map[string]string{
		"space:email.atmos.mailbox?skey=primary&collection=email.atmos.message&action=read&action=create&manage=create": "email.atmos.mailbox,authority:none,skey:primary,collections:1,action:read+create,manage:create,unknown:0",
		"space:email.atmos.mailbox?authority=" + testMemberDID + "&skey=private-key&action=private-action&private=1":    "email.atmos.mailbox,authority:did,skey:other,collections:0,action:other,manage:,unknown:1",
		"space:?type=email.atmos.mailbox&authority=self&skey=*":                                                         "other,authority:self,skey:*,collections:0,action:,manage:,unknown:1",
		"space:private.type":   "other,authority:none,skey:,collections:0,action:,manage:,unknown:0",
		"space:private?%zz=%1": "unreadable",
	} {
		shape := newGrantShapeError([]string{scope}, nil)
		if len(shape.Forms) != 1 || shape.Forms[0] != want {
			t.Errorf("form of %q = %q, want %q", scope, shape.Forms, want)
		}
	}
}

// compiledPermissionSet writes a permission set of this repository the way
// Blacksky's host (rsky) puts it into a token: one scope for each permission,
// with every default left out.
func compiledPermissionSet(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile("../../lexicons/email/atmos/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Defs struct {
			Main struct {
				Permissions []struct {
					SpaceType, Authority, Skey string
					Collection, Action, Manage []string
				}
			}
		}
	}
	if err := json.Unmarshal(data, &set); err != nil || len(set.Defs.Main.Permissions) == 0 {
		t.Fatal(name, err)
	}
	var scopes []string
	for _, permission := range set.Defs.Main.Permissions {
		var fields []string
		if permission.Authority != "" && permission.Authority != "self" {
			fields = append(fields, "authority="+permission.Authority)
		}
		if permission.Skey != "" && permission.Skey != "*" {
			fields = append(fields, "skey="+permission.Skey)
		}
		for _, value := range permission.Collection {
			fields = append(fields, "collection="+value)
		}
		if !sameStringSet(permission.Action, []string{"read", "create", "update", "delete"}) {
			for _, value := range permission.Action {
				fields = append(fields, "action="+value)
			}
		}
		for _, value := range permission.Manage {
			fields = append(fields, "manage="+value)
		}
		scopes = append(scopes, "space:"+permission.SpaceType+"?"+strings.Join(fields, "&"))
	}
	return scopes
}

func TestEveryCompiledPermissionSetSignsIn(t *testing.T) {
	mail := append([]string{"atproto", "blob:message/rfc822"}, compiledPermissionSet(t, "permissionMailbox")...)
	calendars, contacts, files := compiledPermissionSet(t, "permissionCalendar"), compiledPermissionSet(t, "permissionContacts"), compiledPermissionSet(t, "permissionFiles")
	settings := compiledPermissionSet(t, "permissionSettings")
	for name, test := range map[string]struct {
		profile   grantProfile
		key       string
		namespace string
		scopes    []string
	}{
		"mail":              {grantInboxLogin, "primary", "", mail},
		"mail and settings": {grantInboxLogin, "primary", "", slices.Concat(mail, settings)},
		"every app":         {grantInboxLogin, "primary", "", slices.Concat(mail, calendars, contacts, files, settings)},
		"calendar":          {grantCalendarAccount, "primary", calendar.CanonicalSpaceType, append([]string{"atproto"}, calendars...)},
		"contacts":          {grantContactsAccount, "personal", "", append([]string{"atproto"}, contacts...)},
		"files":             {grantFilesAccount, "private", "", append([]string{"atproto"}, files...)},
	} {
		manager := &Manager{profile: test.profile, did: testMemberDID, spaceKey: test.key, calendarNamespace: test.namespace}
		check := func(scopes []string) error {
			return manager.validateGrant(normalizeProfileGrant(scopes, test.profile, testMemberDID, test.key, test.namespace))
		}
		if err := check(test.scopes); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
		if name == "every app" {
			got := bindSharedInboxScopes(test.scopes, testMemberDID)
			if _, options := withoutOptions(got, testMemberDID); !options.Settings || !hasAllAppsInboxGrant(got, testMemberDID, "primary") {
				t.Errorf("%s lost a permission: %v", name, got)
			}
		}
		for change, scope := range map[string]string{
			"another member": strings.Replace(test.scopes[len(test.scopes)-1], "?", "?authority=did:plc:bbbbbbbbbbbbbbbbbbbbbbbb&", 1),
			"any member":     strings.Replace(test.scopes[len(test.scopes)-1], "?", "?authority=*&", 1),
			"more actions":   test.scopes[len(test.scopes)-1] + "&action=update&manage=delete",
		} {
			changed := append(slices.Clone(test.scopes[:len(test.scopes)-1]), scope)
			_, options := withoutOptions(normalizeProfileGrant(changed, test.profile, testMemberDID, test.key, test.namespace), testMemberDID)
			// A changed settings permission is dropped, and the sign-in goes on without it.
			if hasSettings := strings.Contains(scope, "email.atmos.settings"); hasSettings && options.Settings || !hasSettings && check(changed) == nil {
				t.Errorf("%s: a grant for %s was accepted", name, change)
			}
		}
	}
}
