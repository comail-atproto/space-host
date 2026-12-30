package oauthclient

import (
	"context"
	"slices"
	"strings"
)

var appPermissionSets = []string{PermissionCalendarScope, PermissionContactsScope, PermissionFilesScope}

// SharedInboxAllAppsScopes asks for Mail, Calendar, Contacts and Files without
// permission sets, with the granting account as authority.
func SharedInboxAllAppsScopes() []string {
	const templateDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	scopes, err := allAppsInboxScopes(templateDID, "primary")
	if err != nil {
		return nil
	}
	return selfAuthority(scopes, templateDID)
}

func selfAuthority(scopes []string, did string) []string {
	for index, scope := range scopes {
		scopes[index] = strings.Replace(scope, "authority="+did+"&", "authority=self&", 1)
	}
	return scopes
}

// appGrants are the exact Calendar, Contacts and Files grants of a member.
func appGrants(actor string) []string {
	scopes, err := allAppsInboxScopes(actor, "primary")
	if err != nil {
		return nil
	}
	return scopes[3:]
}

func appSpaceTypes(actor string) []string {
	types := make([]string, 0, 4)
	for _, grant := range appGrants(actor) {
		position, _, _ := strings.Cut(strings.TrimPrefix(grant, "space:"), "?")
		types = append(types, position)
	}
	return types
}

// splitAppGrants separates the grants for the Calendar, Contacts and Files
// Spaces, and the names of their permission sets, from the rest of a sign-in.
func splitAppGrants(scopes []string, actor string) (rest, apps, sets []string) {
	types := appSpaceTypes(actor)
	for _, scope := range scopes {
		index := slices.IndexFunc(types, func(spaceType string) bool { return namesSpace(scope, spaceType) })
		switch {
		case slices.Contains(appPermissionSets, scope):
			sets = append(sets, scope)
		case index >= 0:
			apps = append(apps, bindSpaceGrant(scope, types[index], actor))
		default:
			rest = append(rest, scope)
		}
	}
	return rest, apps, sets
}

// bindAppGrants writes the Calendar, Contacts and Files grants of an Inbox
// sign-in in the exact form that each app checks. A host that only repeats the
// names of the permission sets granted them all. When one app is missing or got
// less, none of them is used: the sign-in stays valid for Mail, and each app asks
// when the member opens it. A grant for more than Comail asked for stays as it
// is, so that the exact check refuses the sign-in.
func bindAppGrants(scopes []string, actor string) []string {
	rest, apps, sets := splitAppGrants(scopes, actor)
	if len(apps) == 0 && len(sets) == 0 {
		return scopes
	}
	want := appGrants(actor)
	if len(apps) == 0 {
		if !sameStringSet(sets, appPermissionSets) {
			return rest
		}
		return append(rest, want...)
	}
	joined := joinSplitSpaceGrants(apps, actor)
	if slices.ContainsFunc(joined, func(got string) bool {
		return !slices.ContainsFunc(want, func(grant string) bool { return withinSpaceGrant(got, grant) })
	}) {
		return scopes
	}
	if len(joined) != len(want) || slices.ContainsFunc(want, func(grant string) bool {
		return !slices.ContainsFunc(joined, func(got string) bool { return sameSpaceGrant(got, grant) })
	}) {
		return rest
	}
	return append(rest, joined...)
}

// AppsGranted reports whether a stored sign-in opens every app.
func (m *Manager) AppsGranted(ctx context.Context, sessionID string) bool {
	if m == nil || m.profile != grantInboxLogin {
		return false
	}
	doer, err := m.AcquireInboxDoer(ctx, sessionID, InboxFiles)
	doer.Close()
	return err == nil
}

func asksForAllApps(scopes []string) bool {
	return !slices.ContainsFunc(appPermissionSets, func(set string) bool { return !slices.Contains(scopes, set) }) ||
		!slices.ContainsFunc(SharedInboxAllAppsScopes(), func(scope string) bool { return !slices.Contains(scopes, scope) })
}

// withinSpaceGrant says whether got allows nothing that want does not allow. A
// grant for records that names no action can mean every action.
func withinSpaceGrant(got, want string) bool {
	a, err := parseSpaceGrant(got)
	b, wantErr := parseSpaceGrant(want)
	within := func(got, want []string) bool {
		return !slices.ContainsFunc(got, func(value string) bool { return !slices.Contains(want, value) })
	}
	return err == nil && wantErr == nil && a.spaceType == b.spaceType && a.authority == b.authority && a.skey == b.skey &&
		(len(a.action) > 0 || len(a.collection) == 0 && len(a.manage) > 0) && within(a.collection, b.collection) && within(a.action, b.action) && within(a.manage, b.manage)
}

func sameSpaceGrant(got, want string) bool {
	a, err := parseSpaceGrant(got)
	b, wantErr := parseSpaceGrant(want)
	return err == nil && wantErr == nil && a.spaceType == b.spaceType && a.authority == b.authority && a.skey == b.skey &&
		sameStringSet(a.collection, b.collection) && sameStringSet(a.action, b.action) && sameStringSet(a.manage, b.manage)
}
