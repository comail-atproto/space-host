package main

import (
	"context"
	"errors"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarapi"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendaroauth"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

func calendarPersonalOAuthConfig(origin string, c calendarConfig, owner bool) oauthclient.Config {
	did, pds, id, prefix := c.MemberDID, c.MemberPDSOrigin, c.Personal.MemberProfileID, "/oauth/calendar/"
	if owner {
		did, pds, id, prefix = c.OwnerDID, c.OwnerPDSOrigin, c.Personal.OwnerProfileID, "/oauth/calendar/owner/"
	}
	return oauthclient.Config{CalendarNamespace: officialspaces.CalendarSpaceTypeForEpoch(c.Personal.Epoch), DID: did, Origin: pds, SpaceKey: c.Personal.SpaceKey, ClientID: origin + prefix + "client/" + id + "/metadata.json", CallbackURL: origin + prefix + "callback/" + id}
}

func calendarPersonalSourcesOAuthConfig(origin string, c calendarConfig, owner bool) oauthclient.Config {
	did, pds, id, prefix := c.MemberDID, c.MemberPDSOrigin, c.Personal.MemberSourcesProfileID, "/oauth/calendar/"
	if owner {
		did, pds, id, prefix = c.OwnerDID, c.OwnerPDSOrigin, c.Personal.OwnerSourcesProfileID, "/oauth/calendar/owner/"
	}
	return oauthclient.Config{CalendarNamespace: officialspaces.CalendarSpaceTypeForEpoch(c.Personal.Epoch), DID: did, Origin: pds, SpaceKey: c.Personal.SpaceKey, ClientID: origin + prefix + "client/" + id + "/metadata.json", CallbackURL: origin + prefix + "callback/" + id}
}

// Validate references before AcquireDoer can retire a rejected grant. A swapped
// shared profile must remain intact when personal authorization is denied.
func validateCalendarPersonalSession(ctx context.Context, vault *authvault.Store, actor, origin, key, id string, namespace ...string) error {
	return validateCalendarActorSession(ctx, vault, actor, origin, key, id, oauthclient.ValidateCalendarPersonalGrant, namespace...)
}

func validateCalendarPersonalSourcesSession(ctx context.Context, vault *authvault.Store, actor, origin, key, id string, namespace ...string) error {
	return validateCalendarActorSession(ctx, vault, actor, origin, key, id, oauthclient.ValidateCalendarPersonalSourcesGrant, namespace...)
}

func validateCalendarActorSession(ctx context.Context, vault *authvault.Store, actor, origin, key, id string, validate func([]string, string, string, ...string) error, namespace ...string) error {
	data, err := vault.GetSession(ctx, syntax.DID(actor), id)
	if err != nil || data == nil {
		return errors.New("personal calendar authorization unavailable")
	}
	defer oauthclient.ClearSessionSecrets(&oauth.ClientSession{Data: data})
	if data.AccountDID.String() != actor || data.SessionID != id || data.HostURL != origin || data.AccessToken == "" || validate(data.Scopes, actor, key, namespace...) != nil {
		return errors.New("personal calendar authorization invalid")
	}
	return nil
}

type calendarPersonalActor struct {
	profile calendaroauth.Profile
	manager *oauthclient.Manager
	shared  calendarapi.Actor
}

type calendarPersonalAuthorization struct {
	owner, member             calendarPersonalActor
	sourceOwner, sourceMember *calendarPersonalActor
	config                    calendarPersonalConfig
	vault                     *authvault.Store
	allowHTTP                 bool
	verifyShared              func(context.Context, calendarapi.Actor) error
}

func buildCalendarPersonalAuthorization(origin string, c calendarConfig, vault *authvault.Store, options calendarBuildOptions, verifyShared func(context.Context, calendarapi.Actor) error) (*calendarPersonalAuthorization, error) {
	if c.Personal == nil {
		return nil, nil
	}
	if vault == nil || verifyShared == nil {
		return nil, calendarapi.ErrUnavailable
	}
	a := &calendarPersonalAuthorization{config: *c.Personal, vault: vault, allowHTTP: options.allowHTTP, verifyShared: verifyShared}
	for _, owner := range []bool{true, false} {
		cfg := calendarPersonalOAuthConfig(origin, c, owner)
		cfg.AllowHTTP, cfg.Resolver = options.allowHTTP, options.network
		manager, err := oauthclient.NewCalendarPersonal(cfg, vault)
		if err != nil {
			return nil, calendarapi.ErrUnavailable
		}
		id, sharedID := c.Personal.MemberProfileID, c.MemberProfileID
		if owner {
			id, sharedID = c.Personal.OwnerProfileID, c.OwnerProfileID
		}
		actor := calendarPersonalActor{profile: calendaroauth.Profile{ID: id, DID: cfg.DID, Origin: cfg.Origin, Manager: manager}, manager: manager,
			shared: calendarapi.Actor{DID: cfg.DID, ProfileID: sharedID, Owner: owner}}
		if owner {
			a.owner = actor
		} else {
			a.member = actor
		}
	}
	if c.Personal.OwnerSourcesProfileID != "" {
		for _, owner := range []bool{true, false} {
			cfg := calendarPersonalSourcesOAuthConfig(origin, c, owner)
			cfg.AllowHTTP, cfg.Resolver = options.allowHTTP, options.network
			manager, err := oauthclient.NewCalendarPersonalSources(cfg, vault)
			if err != nil {
				return nil, calendarapi.ErrUnavailable
			}
			id, sharedID := c.Personal.MemberSourcesProfileID, c.MemberProfileID
			if owner {
				id, sharedID = c.Personal.OwnerSourcesProfileID, c.OwnerProfileID
			}
			actor := calendarPersonalActor{profile: calendaroauth.Profile{ID: id, DID: cfg.DID, Origin: cfg.Origin, Manager: manager}, manager: manager,
				shared: calendarapi.Actor{DID: cfg.DID, ProfileID: sharedID, Owner: owner}}
			if owner {
				a.sourceOwner = &actor
			} else {
				a.sourceMember = &actor
			}
		}
	}
	return a, nil
}

func (a *calendarPersonalAuthorization) Validate(ctx context.Context, name, state string) error {
	if a == nil || a.vault == nil || a.verifyShared == nil {
		return calendarapi.ErrUnavailable
	}
	actor := a.owner
	switch name {
	case "owner-personal":
	case "member-personal":
		actor = a.member
	case "owner-source":
		if a.sourceOwner == nil {
			return calendarapi.ErrAccess
		}
		actor = *a.sourceOwner
	case "member-source":
		if a.sourceMember == nil {
			return calendarapi.ErrAccess
		}
		actor = *a.sourceMember
	default:
		return calendarapi.ErrAccess
	}
	if err := a.verifyShared(ctx, actor.shared); err != nil {
		return err
	}
	if err := a.CheckSession(ctx, name, state); err != nil {
		return calendarapi.ErrAccess
	}
	session, err := actor.manager.AcquireDoer(ctx, state)
	if err != nil {
		return calendarapi.ErrAccess
	}
	defer session.Close()
	space := "at://" + actor.profile.DID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(a.config.Epoch) + "/" + a.config.SpaceKey
	epoch := a.config.Epoch
	if name == "owner-source" || name == "member-source" {
		epoch = officialspaces.PersonalEpochForSpace(space, true)
	}
	inspector, err := calendarmembership.NewPersonal(calendarmembership.Config{Origin: actor.profile.Origin, SpaceURI: space, Epoch: epoch, AllowHTTP: a.allowHTTP}, actor.profile.DID, session)
	if err != nil || inspector.Verify(ctx) != nil {
		return calendarapi.ErrAccess
	}
	return nil
}

func (a *calendarPersonalAuthorization) CheckSession(ctx context.Context, name, state string) error {
	if a == nil || a.vault == nil {
		return calendarapi.ErrUnavailable
	}
	actor := a.owner
	switch name {
	case "owner-personal":
	case "member-personal":
		actor = a.member
	case "owner-source":
		if a.sourceOwner == nil {
			return calendarapi.ErrAccess
		}
		actor = *a.sourceOwner
	case "member-source":
		if a.sourceMember == nil {
			return calendarapi.ErrAccess
		}
		actor = *a.sourceMember
	default:
		return calendarapi.ErrAccess
	}
	validate := validateCalendarPersonalSession
	if name == "owner-source" || name == "member-source" {
		validate = validateCalendarPersonalSourcesSession
	}
	return validate(ctx, a.vault, actor.profile.DID, actor.profile.Origin, a.config.SpaceKey, state, officialspaces.CalendarSpaceTypeForEpoch(a.config.Epoch))
}

func (s calendarAuthorizationStarter) permitsPersonal(actor calendarapi.Actor, name string) bool {
	if s.config.Personal == nil {
		return false
	}
	if name == "owner-personal" {
		return actor.Owner && actor.DID == s.config.OwnerDID && actor.ProfileID == s.config.OwnerProfileID
	}
	return name == "member-personal" && !actor.Owner && actor.DID == s.config.MemberDID && actor.ProfileID == s.config.MemberProfileID
}

func (s calendarAuthorizationStarter) permitsSources(actor calendarapi.Actor, name string) bool {
	if s.config.Personal == nil || s.config.Personal.OwnerSourcesProfileID == "" || s.config.Personal.MemberSourcesProfileID == "" {
		return false
	}
	if name == "owner-source" {
		return actor.Owner && actor.DID == s.config.OwnerDID && actor.ProfileID == s.config.OwnerProfileID
	}
	return name == "member-source" && !actor.Owner && actor.DID == s.config.MemberDID && actor.ProfileID == s.config.MemberProfileID
}

func (a *calendarPersonalAuthorization) Calendar(space string, options calendarBuildOptions) (*calendarapi.PersonalCalendar, error) {
	configured := make([]calendarapi.PersonalActorConfig, 0, 2)
	for _, actor := range []calendarPersonalActor{a.owner, a.member} {
		acquire := func(ctx context.Context) (calendarOwnerSession, error) {
			id, err := calendarprofile.Resolve(ctx, a.vault, actor.profile.ID, "")
			if err != nil || validateCalendarPersonalSession(ctx, a.vault, actor.profile.DID, actor.profile.Origin, a.config.SpaceKey, id, officialspaces.CalendarSpaceTypeForEpoch(a.config.Epoch)) != nil {
				return nil, oauthclient.ErrReauthorizationRequired
			}
			return actor.manager.AcquireDoer(ctx, id)
		}
		privateSpace := "at://" + actor.profile.DID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(a.config.Epoch) + "/" + a.config.SpaceKey
		target := officialspaces.Target{Origin: actor.profile.Origin, SpaceURI: privateSpace, RepoDID: actor.profile.DID, Epoch: a.config.Epoch}
		exchanger, err := spacecredential.NewCalendarPersonal(spacecredential.CalendarConfig{Config: spacecredential.Config{SpaceURI: privateSpace, SpaceHostOrigin: target.Origin, SigningKeys: options.signingKeys, Resolver: options.network, AllowHTTP: options.allowHTTP, AppAccess: spacecredential.AppAccessOpen}, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: options.repoKeys})
		if err != nil {
			return nil, calendarapi.ErrUnavailable
		}
		source := &calendarOwnerSource{target: target, acquire: acquire, exchange: func(ctx context.Context, session spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
			return exchanger.Acquire(ctx, session)
		}}
		client, err := officialspaces.NewCalendarPersonal(officialspaces.Config{Origin: target.Origin, SpaceAuthorityDID: target.RepoDID, RepoDID: target.RepoDID, SpaceKey: a.config.SpaceKey, Epoch: target.Epoch, AllowHTTP: options.allowHTTP, RepoSigningKeys: options.repoKeys, ApplicationRecordValidator: calendarstate.ValidatePersonalCreate}, source, source)
		if err != nil {
			return nil, calendarapi.ErrUnavailable
		}
		acl, err := calendarmembership.NewPersonal(calendarmembership.Config{Origin: target.Origin, SpaceURI: privateSpace, Epoch: target.Epoch, AllowHTTP: options.allowHTTP}, target.RepoDID,
			calendarMembershipDoer{acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) { return acquire(ctx) }})
		if err != nil {
			return nil, calendarapi.ErrUnavailable
		}
		configured = append(configured, calendarapi.PersonalActorConfig{Client: client, ACL: acl})
	}
	return calendarapi.NewPersonalCalendar(space, a.owner.profile.DID, a.member.profile.DID, configured[0], configured[1])
}

func (a *calendarPersonalAuthorization) Sources(space string, options calendarBuildOptions) (*calendarapi.SourcePreferencesCalendar, error) {
	if a == nil || a.sourceOwner == nil || a.sourceMember == nil {
		return nil, calendarapi.ErrUnsupported
	}
	configured := make([]calendarapi.SourceActorConfig, 0, 2)
	for _, actor := range []*calendarPersonalActor{a.sourceOwner, a.sourceMember} {
		acquire := func(ctx context.Context) (calendarOwnerSession, error) {
			id, err := calendarprofile.Resolve(ctx, a.vault, actor.profile.ID, "")
			if err != nil || validateCalendarPersonalSourcesSession(ctx, a.vault, actor.profile.DID, actor.profile.Origin, a.config.SpaceKey, id, officialspaces.CalendarSpaceTypeForEpoch(a.config.Epoch)) != nil {
				return nil, oauthclient.ErrReauthorizationRequired
			}
			return actor.manager.AcquireDoer(ctx, id)
		}
		privateSpace := "at://" + actor.profile.DID + "/space/" + officialspaces.CalendarSpaceTypeForEpoch(a.config.Epoch) + "/" + a.config.SpaceKey
		target := officialspaces.Target{Origin: actor.profile.Origin, SpaceURI: privateSpace, RepoDID: actor.profile.DID, Epoch: officialspaces.PersonalEpochForSpace(privateSpace, true)}
		exchanger, err := spacecredential.NewCalendarPersonalSources(spacecredential.CalendarConfig{Config: spacecredential.Config{SpaceURI: privateSpace, SpaceHostOrigin: target.Origin, SigningKeys: options.signingKeys, Resolver: options.network, AllowHTTP: options.allowHTTP, AppAccess: spacecredential.AppAccessOpen}, RepoDID: target.RepoDID, RepoOrigin: target.Origin, RepoSigningKeys: options.repoKeys})
		if err != nil {
			return nil, calendarapi.ErrUnavailable
		}
		source := &calendarOwnerSource{target: target, acquire: acquire, exchange: func(ctx context.Context, session spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
			return exchanger.Acquire(ctx, session)
		}}
		client, err := officialspaces.NewCalendarPersonalSources(officialspaces.Config{Origin: target.Origin, SpaceAuthorityDID: target.RepoDID, RepoDID: target.RepoDID, SpaceKey: a.config.SpaceKey, Epoch: target.Epoch, AllowHTTP: options.allowHTTP, RepoSigningKeys: options.repoKeys, ApplicationRecordValidator: calendarstate.ValidateSourcePreferenceCreate}, source, source)
		if err != nil {
			return nil, calendarapi.ErrUnavailable
		}
		acl, err := calendarmembership.NewPersonal(calendarmembership.Config{Origin: target.Origin, SpaceURI: privateSpace, Epoch: target.Epoch, AllowHTTP: options.allowHTTP}, target.RepoDID,
			calendarMembershipDoer{acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) { return acquire(ctx) }})
		if err != nil {
			return nil, calendarapi.ErrUnavailable
		}
		configured = append(configured, calendarapi.SourceActorConfig{Client: client, ACL: acl})
	}
	return calendarapi.NewSourcePreferencesCalendar(space, a.sourceOwner.profile.DID, a.sourceMember.profile.DID, configured[0], configured[1])
}
