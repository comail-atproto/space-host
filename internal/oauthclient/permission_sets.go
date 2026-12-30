package oauthclient

import (
	"slices"

	"github.com/comail-atproto/space-host/internal/calendar"
)

const (
	PermissionMailboxScope  = "include:email.atmos.permissionMailbox"
	PermissionCalendarScope = "include:email.atmos.permissionCalendar"
	PermissionContactsScope = "include:email.atmos.permissionContacts"
	PermissionFilesScope    = "include:email.atmos.permissionFiles"
)

func metadataScopesWithFallback(preferred, fallback []string) []string {
	out := slices.Clone(preferred)
	for _, scope := range fallback {
		if !slices.Contains(out, scope) {
			out = append(out, scope)
		}
	}
	return out
}

func preferredIncludeScopes(profile grantProfile, did, spaceKey, calendarNamespace string) []string {
	switch profile {
	case grantCalendarAccount:
		if calendarNamespace == calendar.CanonicalSpaceType && spaceKey == "primary" {
			return []string{"atproto", PermissionCalendarScope}
		}
	case grantContactsAccount:
		if spaceKey == "personal" {
			return []string{"atproto", PermissionContactsScope}
		}
	case grantFilesAccount:
		if spaceKey == "private" {
			return []string{"atproto", PermissionFilesScope}
		}
	}
	return nil
}

// CalendarAccountMetadataScopes advertises both the permission-set include
// scope and its fallback explicit Space scope when targeting the canonical primary calendar.
func CalendarAccountMetadataScopes(authorityDID, spaceKey string, namespace ...string) ([]string, error) {
	base, err := CalendarAccountScopes(authorityDID, spaceKey, namespace...)
	if err != nil {
		return nil, err
	}
	ns, err := calendarNamespace(false, namespace...)
	if err != nil {
		return nil, err
	}
	if ns == calendar.CanonicalSpaceType && spaceKey == "primary" {
		return metadataScopesWithFallback([]string{"atproto", PermissionCalendarScope}, base), nil
	}
	return base, nil
}

// PersonalAccountMetadataScopes advertises both the permission-set include
// scope and its fallback explicit Space scope for Contacts and Files.
func PersonalAccountMetadataScopes(kind, actor, key string) ([]string, error) {
	base, err := PersonalAccountScopes(kind, actor, key)
	if err != nil {
		return nil, err
	}
	switch {
	case kind == "contacts" && key == "personal":
		return metadataScopesWithFallback([]string{"atproto", PermissionContactsScope}, base), nil
	case kind == "files" && key == "private":
		return metadataScopesWithFallback([]string{"atproto", PermissionFilesScope}, base), nil
	default:
		return base, nil
	}
}

// normalizeProfileGrant writes the scopes of a token in the exact form that the
// grant checks of this profile expect.
func normalizeProfileGrant(scopes []string, profile grantProfile, did, spaceKey, calendarNamespace string) []string {
	if profile == grantAtmosphereMail {
		return normalizeAtmosphereMailGrant(scopes, did)
	}
	scopes = normalizeGranted(scopes, did)
	if profile == grantInboxLogin {
		scopes = bindAppGrants(scopes, did)
	}
	return expandProfilePermissionSetScopes(scopes, profile, did, spaceKey, calendarNamespace)
}

func expandProfilePermissionSetScopes(scopes []string, profile grantProfile, did, spaceKey, calendarNamespace string) []string {
	expanded := make([]string, 0, len(scopes)+1)
	changed := false
	for _, scope := range scopes {
		switch {
		case profile == grantInboxLogin && scope == PermissionMailboxScope && spaceKey == "primary":
			if exact, err := InboxLoginScopes(did, "primary"); err == nil {
				expanded = append(expanded, exact[2])
				changed = true
				continue
			}
		case profile == grantCalendarAccount && scope == PermissionCalendarScope && calendarNamespace == calendar.CanonicalSpaceType && spaceKey == "primary":
			if exact, err := CalendarAccountScopes(did, "primary", calendarNamespace); err == nil {
				expanded = append(expanded, exact[1], formatSpaceGrant(inboxCalendarPersonalGrant(did)))
				changed = true
				continue
			}
		case profile == grantContactsAccount && scope == PermissionContactsScope && spaceKey == "personal":
			if exact, err := PersonalAccountScopes("contacts", did, "personal"); err == nil {
				expanded = append(expanded, exact[1])
				changed = true
				continue
			}
		case profile == grantFilesAccount && scope == PermissionFilesScope && spaceKey == "private":
			if exact, err := PersonalAccountScopes("files", did, "private"); err == nil {
				expanded = append(expanded, exact[1])
				changed = true
				continue
			}
		}
		expanded = append(expanded, scope)
	}
	if !changed {
		return scopes
	}
	return expanded
}
