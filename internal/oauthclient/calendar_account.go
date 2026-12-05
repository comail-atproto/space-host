package oauthclient

import (
	"context"

	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

func (m *Manager) EnsureCalendar(ctx context.Context, sessionID string) error {
	if m == nil || m.profile != grantCalendarAccount {
		return repository.ErrUnauthorized
	}
	doer, err := m.AcquireDoer(ctx, sessionID)
	if err != nil {
		return err
	}
	defer doer.Close()
	ns, err := calendarNamespace(false, m.calendarNamespace)
	if err != nil {
		return err
	}
	client, err := spaceprovision.New(spaceprovision.Config{Origin: m.origin, DID: m.did.String(), SpaceKey: m.spaceKey, SpaceType: ns, AllowHTTP: m.allowHTTP}, doer)
	if err != nil {
		return err
	}
	_, err = client.Ensure(ctx)
	return err
}
