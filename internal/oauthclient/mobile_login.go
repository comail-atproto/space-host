package oauthclient

import (
	"context"
	"net/http"
	"strings"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

type mobileGrantTarget struct{ mailboxKey, calendarKey string }

// MobileLoginScopes combines the existing exact mailbox and private calendar
// profiles. It grants no membership changes, deletion, or other account access.
func MobileLoginScopes(did, mailboxKey, calendarKey, namespace string) ([]string, error) {
	mail, err := MailboxLoginScopes(did, mailboxKey)
	if err != nil {
		return nil, err
	}
	cal, err := CalendarAccountScopes(did, calendarKey, namespace)
	if err != nil {
		return nil, err
	}
	return append(mail, cal[1]), nil
}

func ValidateMobileLoginGrant(scopes []string, did, mailboxKey, calendarKey, namespace string) error {
	if len(scopes) != 4 {
		return repository.ErrUnauthorized
	}
	ns, err := calendarNamespace(false, namespace)
	if err != nil {
		return err
	}
	mail := make([]string, 0, 3)
	cal := []string{"atproto"}
	for _, scope := range scopes {
		if strings.HasPrefix(scope, "space:"+ns+"?") {
			cal = append(cal, scope)
		} else {
			mail = append(mail, scope)
		}
	}
	if ValidateMailboxLoginGrant(mail, did, mailboxKey) != nil || ValidateCalendarAccountGrant(cal, did, calendarKey, ns) != nil {
		return repository.ErrUnauthorized
	}
	return nil
}

func NewMobileLogin(cfg Config, calendarKey string, store oauth.ClientAuthStore) (*Manager, error) {
	return newManagerForTargets(cfg, store, grantMobileLogin, cfg.DID, calendarKey)
}

// AcquireCalendarDoer borrows the same encrypted session and refresh lease as
// mail, while binding delegation and writes to the configured calendar target.
func (m *Manager) AcquireCalendarDoer(ctx context.Context, sessionID string) (*SessionDoer, error) {
	if m == nil || m.profile != grantMobileLogin {
		return nil, ErrReauthorizationRequired
	}
	doer, err := m.AcquireDoer(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if doer.mobile == nil {
		doer.Close()
		return nil, ErrReauthorizationRequired
	}
	doer.profile, doer.spaceKey = grantCalendarAccount, m.mobileCalendarKey
	return doer, nil
}

func (m *Manager) EnsureMobileCalendar(ctx context.Context, sessionID string) error {
	session, err := m.AcquireCalendarDoer(ctx, sessionID)
	if err != nil {
		return err
	}
	defer session.Close()
	client, err := spaceprovision.New(spaceprovision.Config{Origin: m.origin, DID: m.did.String(), SpaceKey: m.mobileCalendarKey, SpaceType: expectedCalendarNamespace(m.calendarNamespace), AllowHTTP: m.allowHTTP}, session)
	if err != nil {
		return err
	}
	_, err = client.Ensure(ctx)
	return err
}

func validMobileCalendarRequest(req *http.Request, endpoint, did, key, namespace string) bool {
	ns, err := calendarNamespace(false, namespace)
	if err != nil {
		return false
	}
	if endpoint == "com.atproto.space.createSpace" {
		return validSpaceCreationRequest(req, ns, key)
	}
	return validSpaceRequest(req, endpoint, did, key, ns, calendarCollections(true, ns), false, false)
}
