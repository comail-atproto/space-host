package oauthclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/settings"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	inboxCalendarKey = "primary"
	inboxPersonalKey = "personal"
	inboxFilesKey    = "private"
)

type InboxResource string

const (
	InboxMail               InboxResource = "mail"
	InboxCalendar           InboxResource = "calendar"
	InboxCalendarProperties InboxResource = "calendar-properties"
	InboxCalendarSources    InboxResource = "calendar-sources"
	InboxContacts           InboxResource = "contacts"
	InboxFiles              InboxResource = "files"
	// InboxSettings needs the optional settings permission.
	InboxSettings InboxResource = "settings"
	// InboxAtmail uses separate consent through AtmailScopes.
	InboxAtmail InboxResource = "atmail"
	// InboxMailRead only lists the member's own mailbox records and reads their
	// blobs. It exists to check a mailbox on a PDS the member has left.
	InboxMailRead      InboxResource = "mail-read"
	inboxPersonalSetup InboxResource = "calendar-personal-setup"
)

func NewInboxLogin(cfg Config, store oauth.ClientAuthStore) (*Manager, error) {
	if cfg.CalendarNamespace != "" && cfg.CalendarNamespace != calendar.CanonicalSpaceType {
		return nil, repository.ErrTarget
	}
	cfg.CalendarNamespace = calendar.CanonicalSpaceType
	if !cfg.AllowHTTP && cfg.ClientAssertionKey == nil {
		return nil, errors.New("oauthclient: Inbox login requires server authentication")
	}
	return newManager(cfg, store, grantInboxLogin)
}

func (m *Manager) EnsureInboxMailbox(ctx context.Context, sessionID string) error {
	if m == nil || m.profile != grantInboxLogin {
		return ErrReauthorizationRequired
	}
	session, err := m.AcquireInboxDoer(ctx, sessionID, InboxMail)
	if err != nil {
		return err
	}
	client, err := spaceprovision.New(spaceprovision.Config{Origin: m.origin, DID: m.did.String(), SpaceKey: m.spaceKey, SpaceType: mailbox.MailboxSpaceType, AllowHTTP: m.allowHTTP}, session)
	if err == nil {
		err = client.Verify(ctx)
		if errors.Is(err, spaceprovision.ErrSpaceNotFound) {
			_, err = client.Ensure(ctx)
		}
	}
	session.Close()
	return err
}

// AcquireInboxMailReader returns a read-only view of the member's mailbox.
// A session that fails validation is refused as it is: never revoked or deleted.
func (m *Manager) AcquireInboxMailReader(ctx context.Context, sessionID string) (*SessionDoer, error) {
	return m.AcquireInboxDoer(ctx, sessionID, InboxMailRead)
}

// AcquireInboxDoer retains one refresh lease while exposing only the selected
// resource. A mail-only grant cannot be used to acquire any of these views.
func (m *Manager) AcquireInboxDoer(ctx context.Context, sessionID string, resource InboxResource) (*SessionDoer, error) {
	if m == nil || m.profile != grantInboxLogin {
		return nil, ErrReauthorizationRequired
	}
	profile, key, ns := grantMailboxLogin, m.spaceKey, ""
	switch resource {
	case InboxMail, InboxMailRead:
	case InboxCalendar:
		profile, key, ns = grantCalendarAccount, inboxCalendarKey, calendar.CanonicalSpaceType
	case InboxCalendarProperties:
		profile, key, ns = grantCalendarPersonal, inboxPersonalKey, calendar.CanonicalPersonalSpaceType
	case InboxCalendarSources:
		profile, key, ns = grantCalendarPersonalSources, inboxPersonalKey, calendar.CanonicalPersonalSpaceType
	case InboxContacts:
		profile, key = grantContactsAccount, inboxPersonalKey
	case InboxFiles:
		profile, key = grantFilesAccount, inboxFilesKey
	case InboxSettings:
		profile, key = grantInboxLogin, settings.SpaceKey
	case InboxAtmail:
		profile, key = grantInboxLogin, inboxAtmailKey
	case inboxPersonalSetup:
		profile, key, ns = grantInboxLogin, inboxPersonalKey, calendar.CanonicalPersonalSpaceType
	default:
		return nil, repository.ErrTarget
	}
	doer, err := m.acquireDoer(ctx, sessionID, resource != InboxMailRead && resource != InboxAtmail)
	if err != nil {
		return nil, err
	}
	if doer.inboxMailboxKey == "" {
		doer.Close()
		return nil, ErrReauthorizationRequired
	}
	switch resource {
	case InboxMail, InboxMailRead:
	case InboxSettings:
		if !doer.options().Settings {
			doer.Close()
			return nil, ErrReauthorizationRequired
		}
	case InboxAtmail:
		_, extra := inboxAtmailScopes(doer.session.Data.Scopes)
		if ValidateAtmailGrant(extra, m.did.String(), inboxAtmailKey) != nil {
			doer.Close()
			return nil, ErrReauthorizationRequired
		}
	default:
		if !hasAllAppsInboxGrant(doer.session.Data.Scopes, m.did.String(), m.spaceKey) {
			doer.Close()
			return nil, ErrReauthorizationRequired
		}
	}
	doer.profile, doer.spaceKey, doer.calendarNamespace, doer.inboxResource = profile, key, ns, resource
	return doer, nil
}

func (d *SessionDoer) validInboxRequest(request *http.Request, endpoint string) bool {
	switch d.inboxResource {
	case InboxMailRead:
		return validMailboxReadRequest(request, endpoint, d.did, d.spaceKey)
	case InboxMail:
		if endpoint == "com.atproto.space.createSpace" {
			return validSpaceCreationRequest(request, mailbox.MailboxSpaceType, d.spaceKey)
		}
		if endpoint == "com.atproto.repo.uploadBlob" {
			return request.Method == http.MethodPost && request.URL.RawQuery == "" && request.URL.RawPath == "" &&
				request.URL.Fragment == "" && request.URL.Opaque == "" && request.URL.User == nil && !request.URL.ForceQuery &&
				request.Body != nil && request.Header.Get("Content-Type") == "message/rfc822"
		}
		return validSpaceRequest(request, endpoint, d.did, d.spaceKey, mailbox.MailboxSpaceType, d.mailboxCollections(), false, false)
	case InboxCalendar:
		return validInboxCalendarRequest(request, endpoint, d.did, d.spaceKey, d.calendarNamespace)
	case InboxCalendarProperties:
		return validCalendarPersonalRequest(request, endpoint, d.did, d.spaceKey, d.calendarNamespace)
	case InboxCalendarSources:
		return validCalendarPersonalSourcesRequest(request, endpoint, d.did, d.spaceKey, d.calendarNamespace)
	case InboxContacts:
		return validPersonalAccountRequest(request, endpoint, d.did, d.spaceKey, "contacts")
	case InboxFiles:
		if endpoint == "com.atproto.repo.uploadBlob" {
			return d.FileBlobUploadGranted() && validFileUploadRequest(request)
		}
		return validPersonalAccountRequest(request, endpoint, d.did, d.spaceKey, "files")
	case InboxSettings:
		return validSettingsRequest(request, endpoint, d.did)
	case InboxAtmail:
		return validAtmailInboxRequest(request, endpoint, d.did)
	case inboxPersonalSetup:
		if endpoint == "com.atproto.space.createSpace" {
			return validSpaceCreationRequest(request, calendar.CanonicalPersonalSpaceType, inboxPersonalKey)
		}
		return (endpoint == "com.atproto.space.getSpace" || endpoint == "com.atproto.memberspace.listMembers") &&
			validSpaceRequest(request, endpoint, d.did, d.spaceKey, calendar.CanonicalPersonalSpaceType, nil, false, false)
	default:
		return false
	}
}

func (d *SessionDoer) mailboxCollections() []string {
	if d.IMAPCollectionsGranted() {
		return appendOnlyMailboxCollections
	}
	if d.SubmissionCollectionsGranted() {
		return submissionMailboxCollections
	}
	return legacyMailboxCollections
}

// InboxLoginScopes covers only the account's own Inbox mailbox and mail blobs.
// Calendar, Contacts, and Files ask when they are opened, or a sign-in asks for
// them with LoginOptions.Apps.
func InboxLoginScopes(actor, mailboxKey string) ([]string, error) {
	return MailboxLoginScopes(actor, mailboxKey)
}

func ValidateInboxLoginGrant(scopes []string, actor, mailboxKey string) error {
	if mailboxKey == "primary" && sameStringSet(scopes, []string{"atproto", "blob:" + mailbox.MessageMIMEType, PermissionMailboxScope}) {
		return nil
	}
	if ValidateMailboxLoginGrant(scopes, actor, mailboxKey) == nil {
		return nil
	}
	return repository.ErrUnauthorized
}

// allAppsInboxScopes is a sign-in with LoginOptions.Apps, and also the form of
// every sign-in from before Mail had its own permission.
func allAppsInboxScopes(actor, mailboxKey string) ([]string, error) {
	scopes, err := MailboxLoginScopes(actor, mailboxKey)
	if err != nil {
		return nil, err
	}
	cal, err := CalendarAccountScopes(actor, inboxCalendarKey, calendar.CanonicalSpaceType)
	if err != nil {
		return nil, err
	}
	people, err := PersonalAccountScopes("contacts", actor, inboxPersonalKey)
	if err != nil {
		return nil, err
	}
	files, err := PersonalAccountScopes("files", actor, inboxFilesKey)
	if err != nil {
		return nil, err
	}
	personal := inboxCalendarPersonalGrant(actor)
	return append(scopes, cal[1], formatSpaceGrant(personal), people[1], files[1]), nil
}

func hasAllAppsInboxGrant(scopes []string, actor, mailboxKey string) bool {
	scopes, _ = withoutOptions(scopes, actor)
	base, _ := inboxAtmailScopes(scopes)
	return validateAllAppsInboxGrant(base, actor, mailboxKey) == nil
}

func validateAllAppsInboxGrant(scopes []string, actor, mailboxKey string) error {
	if len(scopes) != 7 {
		return repository.ErrUnauthorized
	}
	identity, blobs := 0, 0
	spaces := make(map[string]string, 5)
	for _, scope := range scopes {
		switch scope {
		case "atproto":
			identity++
		case "blob:message/rfc822":
			blobs++
		default:
			grant, err := parseSpaceGrant(scope)
			if err != nil || grant.authority != actor || spaces[grant.spaceType] != "" {
				return repository.ErrUnauthorized
			}
			spaces[grant.spaceType] = scope
		}
	}
	if identity != 1 || blobs != 1 || len(spaces) != 5 ||
		ValidateMailboxLoginGrant([]string{"atproto", "blob:message/rfc822", spaces[mailbox.MailboxSpaceType]}, actor, mailboxKey) != nil ||
		ValidateCalendarAccountGrant([]string{"atproto", spaces[calendar.CanonicalSpaceType]}, actor, inboxCalendarKey, calendar.CanonicalSpaceType) != nil ||
		ValidatePersonalAccountGrant([]string{"atproto", spaces[contacts.SpaceType]}, "contacts", actor, inboxPersonalKey) != nil ||
		ValidatePersonalAccountGrant([]string{"atproto", spaces[fileauthority.PersonalSpaceType]}, "files", actor, inboxFilesKey) != nil {
		return repository.ErrUnauthorized
	}
	personal, err := parseSpaceGrant(spaces[calendar.CanonicalPersonalSpaceType])
	want := inboxCalendarPersonalGrant(actor)
	if err != nil || personal.spaceType != want.spaceType || personal.authority != want.authority || personal.skey != want.skey ||
		!sameStringSet(personal.collection, want.collection) || !sameStringSet(personal.action, want.action) || !sameStringSet(personal.manage, want.manage) {
		return repository.ErrUnauthorized
	}
	return nil
}

func inboxCalendarPersonalGrant(actor string) spaceGrant {
	ns := calendar.CanonicalPersonalSpaceType
	return spaceGrant{spaceType: ns, authority: actor, skey: inboxPersonalKey,
		collection: []string{ns + ".properties", ns + ".sources"}, action: []string{"read", "create"}, manage: []string{"create"}}
}

// CheckSpacesSupport checks whether the provider can use the OAuth provisioning
// flow. Generic authentication replies defer to the authenticated checks.
func (m *Manager) CheckSpacesSupport(ctx context.Context) error {
	m.supportMu.Lock()
	available := m.now().Before(m.supportUntil)
	m.supportMu.Unlock()
	if available {
		return nil
	}
	target := m.origin + "/xrpc/com.atproto.space.getSpace?" + url.Values{"space": {spaceuri.Wire("at://" + m.did.String() + "/space/" + mailbox.MailboxSpaceType + "/" + m.spaceKey)}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := m.client.Do(request)
	if err != nil {
		return err
	}
	const probeBodyLimit = 64 << 10
	body := io.LimitReader(response.Body, probeBodyLimit)
	defer func() {
		_, _ = io.Copy(io.Discard, body)
		_ = response.Body.Close()
	}()
	if response.Request == nil || response.Request.URL == nil || !sameOriginString(response.Request.URL.String(), m.origin) {
		return repository.ErrTarget
	}
	if response.StatusCode == http.StatusBadRequest || response.StatusCode == http.StatusUnauthorized {
		data, err := io.ReadAll(body)
		if err != nil {
			return err
		}
		var reply struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if len(data) < probeBodyLimit && json.Unmarshal(data, &reply) == nil {
			switch {
			case reply.Error == "AuthenticationRequired" && reply.Message == "space credential required":
				// The mailbox does not exist yet, so it cannot issue a space credential.
				return spaceprovision.ErrUnsupported
			case reply.Error == "InvalidRequest" && (reply.Message == "Missing required atproto-proxy header" || strings.HasPrefix(reply.Message, "No service configured for ")):
				// Tranquil, and a reference PDS from before Spaces that has no app
				// view, do not know the method and have nowhere to pass it on to.
				return spaceprovision.ErrUnsupported
			case reply.Error == "AuthMissing":
				// A PDS with Spaces says this, and so does one from before Spaces that
				// passes unknown methods on to its app view.
				if err := m.checkSpaceMethods(ctx); err != nil {
					return err
				}
			}
		}
		response.Body = struct {
			io.Reader
			io.Closer
		}{bytes.NewReader(data), response.Body}
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusOK {
		m.supportMu.Lock()
		m.supportUntil = m.now().Add(2 * time.Minute)
		m.supportMu.Unlock()
		return nil
	}
	if spaceprovision.IsUnsupportedResponse(response) {
		return spaceprovision.ErrUnsupported
	}
	return fmt.Errorf("oauthclient: Spaces availability check returned HTTP %d", response.StatusCode)
}

// checkSpaceMethods sends an empty request to a Spaces method that needs no
// sign-in. A PDS with Spaces answers that the request is incomplete.
func (m *Manager) checkSpaceMethods(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, m.origin+"/xrpc/com.atproto.space.authorizeSpaceSync", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response, err := m.client.Do(request)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	_ = response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return spaceprovision.ErrUnsupported
	}
	return nil
}

// validMailboxReadRequest accepts only GET listRecords and getBlob for the
// member's own repo in their exact mailbox Space.
func validMailboxReadRequest(request *http.Request, endpoint, actor, key string) bool {
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || request.Method != http.MethodGet || (request.Body != nil && request.Body != http.NoBody) ||
		query.Get("space") != spaceuri.Wire("at://"+actor+"/space/"+mailbox.MailboxSpaceType+"/"+key) || query.Get("repo") != actor {
		return false
	}
	allowed := map[string][]string{
		"com.atproto.space.listRecords": {"space", "repo", "limit", "excludeValues", "collection", "cursor"},
		"com.atproto.space.getBlob":     {"space", "repo", "cid"},
	}[endpoint]
	for name, values := range query {
		if len(values) != 1 || !slices.Contains(allowed, name) {
			return false
		}
	}
	collection, listed := query["collection"]
	return !listed || slices.Contains(appendOnlyMailboxCollections, collection[0]) ||
		collection[0] == mailbox.FolderCollection || collection[0] == mailbox.MessageStateCollection
}

func validInboxCalendarRequest(req *http.Request, endpoint, did, key, namespace string) bool {
	ns, err := calendarNamespace(false, namespace)
	if err != nil {
		return false
	}
	if endpoint == "com.atproto.space.createSpace" {
		return validSpaceCreationRequest(req, ns, key)
	}
	return validSpaceRequest(req, endpoint, did, key, ns, calendarCollections(true, ns), false, false)
}
