package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type mobileAccountGrant struct {
	account   onboardingbroker.Account
	clientID  string
	manager   *oauthclient.Manager
	namespace string
}

type mobileLoginRuntime struct {
	config   config
	vault    *authvault.Store
	dids     map[string]bool
	calendar *calendarAccountsRuntime
	mu       sync.Mutex
	grants   map[string]mobileAccountGrant
}

// The same per-DID mobile flag used by Inbox opts accounts into the combined
// login profile. An absent flag leaves all existing consent paths unchanged.
func newMobileLoginRuntime(configured config, mobileDIDs string, vault *authvault.Store) (*mobileLoginRuntime, error) {
	if mobileDIDs == "" {
		return nil, nil
	}
	if !configured.AuthorityEnabled || configured.Calendar == nil || !configured.Calendar.Enabled || !configured.Calendar.PerAccount || vault == nil {
		return nil, errors.New("mobile login requires account calendars and the encrypted mail vault")
	}
	values := strings.Split(mobileDIDs, ",")
	if len(values) > onboardingbroker.MaxExplicitAccounts {
		return nil, errors.New("mobile DID flag exceeds account bound")
	}
	dids := make(map[string]bool, len(values))
	for _, value := range values {
		did, err := syntax.ParseDID(value)
		if err != nil || did.String() != value || (did.Method() != "plc" && did.Method() != "web") || dids[value] {
			return nil, errors.New("mobile flag requires unique exact account DIDs")
		}
		dids[value] = true
	}
	return &mobileLoginRuntime{config: configured, vault: vault, dids: dids, grants: map[string]mobileAccountGrant{}}, nil
}

func (m *mobileLoginRuntime) attachCalendar(directory *onboardingbroker.AccountDirectory, baseline []onboardingbroker.Account, build func(context.Context, calendarConfig, *authvault.Store) (http.Handler, error)) {
	if m == nil {
		return
	}
	m.calendar = newCalendarAccountsRuntime(m.config.BrokerOrigin, *m.config.Calendar, directory, nil, build)
	m.calendar.baseline = nil
	for _, account := range baseline {
		m.calendar.baseline = append(m.calendar.baseline, calendarprofile.CalendarAccount{DID: account.DID, Origin: account.PDSOrigin})
	}
}

func (m *mobileLoginRuntime) Close() {
	if m != nil && m.calendar != nil {
		m.calendar.Close()
	}
}

func (m *mobileLoginRuntime) manager(ctx context.Context, account onboardingbroker.Account, cfg oauthclient.Config) (*oauthclient.Manager, error) {
	if m == nil || !m.dids[account.DID] {
		return nil, nil
	}
	if m.calendar == nil || cfg.DID != account.DID || cfg.Origin != account.PDSOrigin || cfg.SpaceKey != account.SpaceKey {
		return nil, repository.ErrTarget
	}
	selected, err := m.calendar.accountConfig(ctx, account)
	if err != nil {
		return nil, err
	}
	ns := officialspaces.CalendarSpaceTypeForEpoch(selected.Epoch)
	m.mu.Lock()
	defer m.mu.Unlock()
	if grant, ok := m.grants[account.DID]; ok {
		if grant.account.PDSOrigin != account.PDSOrigin || grant.account.SpaceKey != account.SpaceKey || grant.clientID != cfg.ClientID || grant.namespace != ns {
			return nil, repository.ErrTarget
		}
		return grant.manager, nil
	}
	cfg.CalendarNamespace = ns
	manager, err := oauthclient.NewMobileLogin(cfg, selected.SpaceKey, m.vault)
	if err != nil {
		return nil, err
	}
	m.grants[account.DID] = mobileAccountGrant{account: account, clientID: cfg.ClientID, manager: manager, namespace: ns}
	return manager, nil
}

func (m *mobileLoginRuntime) acquireCalendar(ctx context.Context, c calendarConfig) (calendarOwnerSession, bool, error) {
	if m == nil || !m.dids[c.OwnerDID] {
		return nil, false, nil
	}
	m.mu.Lock()
	grant, ok := m.grants[c.OwnerDID]
	m.mu.Unlock()
	if !ok {
		return nil, true, oauthclient.ErrReauthorizationRequired
	}
	if grant.account.PDSOrigin != c.OwnerPDSOrigin || c.SpaceKey != "primary" || grant.namespace != officialspaces.CalendarSpaceTypeForEpoch(c.Epoch) {
		return nil, true, repository.ErrTarget
	}
	id, err := onboardingbroker.ReadySessionID(ctx, m.vault, grant.account)
	if err != nil {
		return nil, true, err
	}
	session, err := grant.manager.AcquireCalendarDoer(ctx, id)
	return session, true, err
}
