package oauthclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/settings"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// SettingsScope asks for the member's private settings Space. The published
// permission set gives the consent screen its words. A PDS answers with the
// exact Space grant.
const SettingsScope = "include:" + settings.PermissionSet

// LoginOptions names the optional permissions of an Inbox sign-in. Normal
// sign-in asks for none of them, and a grant without them stays valid.
type LoginOptions struct {
	FileUploads, Settings bool
	// Apps also asks for Calendar, Contacts and Files, so that no app asks again.
	Apps bool
}

// scopeSets lists what to ask for, most first. A provider can refuse an
// optional permission or hold older client metadata. Sign-in then goes on
// with less.
func (o LoginOptions) scopeSets(base []string) [][]string {
	with := func(extra ...string) []string { return append(slices.Clone(base), extra...) }
	if o.Apps {
		less := LoginOptions{FileUploads: o.FileUploads, Settings: o.Settings}
		optional := func(apps []string) (sets [][]string) {
			if o.FileUploads {
				uploads := append(slices.Clone(apps), FileUploadScope)
				if o.Settings {
					sets = append(sets, append(slices.Clone(uploads), SettingsScope))
				}
				sets = append(sets, uploads)
			}
			if o.Settings {
				sets = append(sets, append(slices.Clone(apps), SettingsScope))
			}
			return append(sets, apps)
		}
		// A provider that knows Mail but not another set can still take the exact
		// permissions of all apps.
		return slices.Concat(optional(with(appPermissionSets...)), optional(SharedInboxAllAppsScopes()), less.scopeSets(base))
	}
	switch {
	case o.FileUploads && o.Settings:
		return [][]string{with(FileUploadScope, SettingsScope), with(FileUploadScope), with(SettingsScope), base}
	case o.FileUploads:
		return [][]string{with(FileUploadScope), base}
	case o.Settings:
		return [][]string{with(SettingsScope), base}
	}
	return [][]string{base}
}

func settingsGrant(actor string) spaceGrant {
	return spaceGrant{spaceType: settings.SpaceType, authority: actor, skey: settings.SpaceKey, collection: []string{settings.Collection},
		action: []string{"read_self", "create", "update", "delete"}, manage: []string{"create"}}
}

func isSettingsGrant(scope, actor string) bool {
	grant, err := parseSpaceGrant(scope)
	want := settingsGrant(actor)
	return err == nil && grant.spaceType == want.spaceType && grant.authority == want.authority && grant.skey == want.skey &&
		sameStringSet(grant.collection, want.collection) && sameStringSet(grant.action, want.action) && sameStringSet(grant.manage, want.manage)
}

// normalizeGranted writes the granted scopes of a token in the form that the
// exact grant checks expect. A host can split a Space grant into several scopes.
// Some hosts write the member's own authority as self or leave it out, or put
// the Space type behind the question mark. A host that knows a permission set
// writes the grant itself, so that goes for every Comail Space. A host that only
// repeats the name of the permission set gave no Space grant. A settings grant
// that is not the exact one is not used. In both cases the sign-in stays valid
// without settings.
func normalizeGranted(scopes []string, actor string) []string {
	const settingsSpace = "space:" + settings.SpaceType + "?"
	types := append([]string{settings.SpaceType, mailbox.MailboxSpaceType}, appSpaceTypes(actor)...)
	bound := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		for _, spaceType := range types {
			if namesSpace(scope, spaceType) {
				scope = bindSpaceGrant(scope, spaceType, actor)
			}
		}
		if scope != SettingsScope {
			bound = append(bound, scope)
		}
	}
	found := false
	return slices.DeleteFunc(joinSplitSpaceGrants(bound, actor), func(scope string) bool {
		if !strings.HasPrefix(scope, settingsSpace) {
			return false
		}
		duplicate := found
		found = found || isSettingsGrant(scope, actor)
		return duplicate || !isSettingsGrant(scope, actor)
	})
}

// bindSpaceGrant writes the member as the authority of a grant for spaceType,
// and the Space type in front of the question mark. A grant for another Space
// type stays as it is.
func bindSpaceGrant(scope, spaceType, actor string) string {
	position, query, _ := strings.Cut(scope, "?")
	if position = strings.TrimPrefix(strings.TrimPrefix(position, "space"), ":"); position != "" && position != spaceType {
		return scope
	}
	fields := slices.DeleteFunc(strings.Split(query, "&"), func(field string) bool {
		return field == "type="+spaceType || field == "authority=self"
	})
	if !slices.ContainsFunc(fields, func(field string) bool { return strings.HasPrefix(field, "authority=") }) {
		fields = append([]string{"authority=" + actor}, fields...)
	}
	return "space:" + spaceType + "?" + strings.Join(fields, "&")
}

// namesSpace finds a grant for spaceType in any form, so that a form that Comail
// does not know never stops a sign-in.
func namesSpace(scope, spaceType string) bool {
	if !strings.HasPrefix(scope, "space:") && !strings.HasPrefix(scope, "space?") {
		return false
	}
	return slices.ContainsFunc(strings.FieldsFunc(scope, func(r rune) bool { return strings.ContainsRune(":?&=", r) }),
		func(part string) bool { return part == spaceType })
}

// withoutOptions removes each optional permission once. A second copy, or a
// changed one, stays in the result, so the exact grant checks reject it.
func withoutOptions(scopes []string, actor string) ([]string, LoginOptions) {
	var found LoginOptions
	base := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		switch {
		case scope == FileUploadScope && !found.FileUploads:
			found.FileUploads = true
		case !found.Settings && strings.HasPrefix(scope, "space:"+settings.SpaceType+"?") && isSettingsGrant(scope, actor):
			found.Settings = true
		default:
			base = append(base, scope)
		}
	}
	return base, found
}

// StartWithOptions starts sign-in and also asks for the optional permissions
// that this account offers.
func (m *Manager) StartWithOptions(ctx context.Context, options LoginOptions) (StartResult, error) {
	return m.start(ctx, options, false)
}

func (d *SessionDoer) options() LoginOptions {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.session == nil || d.session.Data == nil {
		return LoginOptions{}
	}
	_, granted := withoutOptions(d.session.Data.Scopes, d.did)
	return granted
}

// validSettingsRequest accepts only the settings documents of this member.
func validSettingsRequest(request *http.Request, endpoint, actor string) bool {
	if request.URL.RawPath != "" || request.URL.Fragment != "" || request.URL.Opaque != "" || request.URL.User != nil || request.URL.ForceQuery {
		return false
	}
	target := map[string]string{"space": spaceuri.Wire(settings.SpaceURI(actor)), "repo": actor, "collection": settings.Collection, "rkey": ""}
	if endpoint == "com.atproto.space.getRecord" || endpoint == "com.atproto.space.getSpace" {
		if endpoint == "com.atproto.space.getSpace" {
			target = map[string]string{"space": target["space"]}
		}
		query, err := url.ParseQuery(request.URL.RawQuery)
		if err != nil || request.Method != http.MethodGet || request.Body != nil && request.Body != http.NoBody || len(query) != len(target) {
			return false
		}
		for name, want := range target {
			if len(query[name]) != 1 || query.Get(name) != want && (name != "rkey" || !settings.ValidKey(query.Get(name))) {
				return false
			}
		}
		return true
	}
	if request.Method != http.MethodPost || request.URL.RawQuery != "" || request.Body == nil || request.Header.Get("Content-Type") != "application/json" {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(request.Body, 1<<20+1))
	_ = request.Body.Close()
	if err != nil || len(data) > 1<<20 {
		return false
	}
	// Send exactly the bytes that this check read.
	request.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	request.Body, _ = request.GetBody()
	request.ContentLength = int64(len(data))
	fields, ok := personalRequestFields(data)
	if !ok {
		return false
	}
	switch endpoint {
	case "com.atproto.space.createSpace":
		policy, ok := personalRequestFields(fields["policy"])
		return ok && len(fields) == 3 && len(policy) == 1 && personalStringField(policy, "$type", settings.PersonalPolicy) &&
			personalStringField(fields, "spaceType", settings.SpaceType) && personalStringField(fields, "skey", settings.SpaceKey)
	case "com.atproto.space.putRecord":
		if len(fields) != len(target)+1 || !json.Valid(fields["record"]) {
			return false
		}
	case "com.atproto.space.deleteRecord":
		if len(fields) != len(target) {
			return false
		}
	default:
		return false
	}
	var key string
	if json.Unmarshal(fields["rkey"], &key) != nil || !settings.ValidKey(key) {
		return false
	}
	target["rkey"] = key
	for name, want := range target {
		if !personalStringField(fields, name, want) {
			return false
		}
	}
	return true
}
