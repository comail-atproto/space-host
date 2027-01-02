package oauthclient

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/calendar"
)

// Calendar, Contacts, Files, dropb.at and AT Drive also sign in with the client that Mail
// uses, so that a PDS shows one Comail address. Each app keeps its own vault,
// session and DPoP key.

// SharedCallbackID takes the place of a member's profile ID in the callback
// address of the shared client. It has the form of a profile ID, because the
// gateway routes only that form.
const SharedCallbackID = "shared-client-callback-for-every-member-acc"

// sharedAppSessionPrefix marks the sessions of the shared client. Its length
// keeps a stored ID valid base64url, as profile references require.
const sharedAppSessionPrefix = "shared-app-1"

// SharedAppSessionID is the ID of the session that an app sign-in with this
// state gets from the shared client.
func SharedAppSessionID(state string) string { return sharedAppSessionPrefix + state }

var sharedAppProfiles = []grantProfile{grantCalendarAccount, grantCommunityCalendar, grantContactsAccount, grantFilesAccount, grantDropbat, grantAtdrive}

func sharedAppCallbackPath(profile grantProfile) string {
	app := map[grantProfile]string{grantCalendarAccount: "calendar/owner", grantCommunityCalendar: "calendar/owner",
		grantContactsAccount: "contacts", grantFilesAccount: "files", grantDropbat: "dropbat", grantAtdrive: "atdrive"}[profile]
	if app == "" {
		return ""
	}
	return "/oauth/" + app + "/callback/" + SharedCallbackID
}

// sharedAppScopeSets lists what an app asks for with the shared client: its
// permission set, then the exact permissions with the member as authority.
func sharedAppScopeSets(profile grantProfile, dropbatChanges bool) [][]string {
	const templateDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	var exact []string
	var err error
	key := ""
	switch profile {
	case grantCalendarAccount:
		key = inboxCalendarKey
		exact, err = CalendarAccountScopes(templateDID, key, calendar.CanonicalSpaceType)
	case grantContactsAccount:
		key = inboxPersonalKey
		exact, err = PersonalAccountScopes("contacts", templateDID, key)
	case grantFilesAccount:
		key = inboxFilesKey
		exact, err = PersonalAccountScopes("files", templateDID, key)
	case grantDropbat:
		exact, err = dropbatStartScopes(templateDID, dropbatChanges)
	case grantAtdrive:
		exact, err = AtdriveScopes(templateDID)
	case grantCommunityCalendar:
		exact = CommunityCalendarScopes()
	}
	if err != nil || exact == nil {
		return nil
	}
	sets := [][]string{selfAuthority(exact, templateDID)}
	if preferred := preferredIncludeScopes(profile, templateDID, key, calendar.CanonicalSpaceType); len(preferred) > 0 {
		sets = append([][]string{preferred}, sets...)
	}
	return sets
}

// addSharedApps adds what the apps use to the metadata of the shared client.
func addSharedApps(metadata *oauth.ClientMetadata, origin string) {
	scopes := strings.Fields(metadata.Scope)
	for _, profile := range sharedAppProfiles {
		for _, changes := range []bool{false, true} {
			for _, set := range sharedAppScopeSets(profile, changes) {
				scopes = metadataScopesWithFallback(scopes, set)
			}
		}
		if callback := origin + sharedAppCallbackPath(profile); !slices.Contains(metadata.RedirectURIs, callback) {
			metadata.RedirectURIs = append(metadata.RedirectURIs, callback)
		}
	}
	metadata.Scope = strings.Join(scopes, " ")
}

func sharedAppConfig(cfg Config, profile grantProfile, key atcrypto.PrivateKey) (*oauth.ClientConfig, error) {
	path := sharedAppCallbackPath(profile)
	// Only these targets have a permission set or the same form for each member.
	target := profile == grantDropbat || profile == grantAtdrive || profile == grantCommunityCalendar ||
		len(preferredIncludeScopes(profile, cfg.DID, cfg.SpaceKey, cfg.CalendarNamespace)) > 0
	callback, err := url.Parse(cfg.CallbackURL)
	if err != nil || path == "" || !target {
		return nil, errors.New("oauthclient: this app cannot use the shared Comail client")
	}
	origin := callback.Scheme + "://" + callback.Host
	shared, err := sharedInboxConfig(origin, key)
	if err != nil {
		return nil, err
	}
	shared.CallbackURL = origin + path
	sets := sharedAppScopeSets(profile, false)
	shared.Scopes = sets[len(sets)-1]
	return shared, nil
}
