package calendarapi

import (
	"context"
	"errors"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type SourceActorConfig struct {
	Client *officialspaces.CalendarPersonalSourcesClient
	ACL    *calendarmembership.PersonalInspector
}

type SourcePreferencesCalendar struct {
	space, owner, member string
	actors               map[string]SourceActorConfig
}

type SourcePreference struct {
	ID            string   `json:"id"`
	Type          string   `json:"type"`
	ActorDID      string   `json:"actorDid"`
	IncludeHosted bool     `json:"includeHosted"`
	Statuses      []string `json:"statuses"`
	Enabled       bool     `json:"enabled"`
}

type SourcePreferencesResult struct {
	ActorDID string             `json:"actorDid"`
	State    string             `json:"state"`
	Sources  []SourcePreference `json:"sources"`
}

type SourcePreferenceRequest struct {
	RequestID string `json:"requestId"`
	BaseState string `json:"baseState"`
	Enabled   *bool  `json:"enabled"`
}

func validSourcePreferenceRequest(request SourcePreferenceRequest) bool {
	return validRequestID(request.RequestID) && calendarstate.ValidSourcePreferenceRevision(request.BaseState) && request.Enabled != nil
}

func NewSourcePreferencesCalendar(space, owner, member string, ownerConfig, memberConfig SourceActorConfig) (*SourcePreferencesCalendar, error) {
	authority, err := calendar.ParseSpaceURI(space)
	if err != nil || authority != owner || owner == member {
		return nil, ErrInvalid
	}
	actors := map[string]SourceActorConfig{owner: ownerConfig, member: memberConfig}
	for actor, configured := range actors {
		if configured.Client == nil || configured.ACL == nil {
			return nil, ErrInvalid
		}
		target := configured.Client.Target()
		targetOwner, err := calendar.ParsePersonalSpaceURI(target.SpaceURI)
		if err != nil || targetOwner != actor || target.RepoDID != actor || !officialspaces.ValidPersonalTarget(target) || target.Epoch != officialspaces.PersonalEpochForSpace(target.SpaceURI, true) || target != configured.ACL.Target() {
			return nil, ErrInvalid
		}
	}
	return &SourcePreferencesCalendar{space: space, owner: owner, member: member, actors: actors}, nil
}

func (p *SourcePreferencesCalendar) actor(actor Actor) (SourceActorConfig, string, error) {
	if p == nil || (actor.Owner && actor.DID != p.owner) || (!actor.Owner && actor.DID != p.member) {
		return SourceActorConfig{}, "", ErrAccess
	}
	configured, ok := p.actors[actor.DID]
	if !ok {
		return SourceActorConfig{}, "", ErrAccess
	}
	if actor.Owner {
		return configured, "owner-source", nil
	}
	return configured, "member-source", nil
}

func (p *SourcePreferencesCalendar) Read(ctx context.Context, actor Actor, shared *calendarstate.State) (SourcePreferencesResult, error) {
	configured, profile, err := p.actor(actor)
	if err != nil {
		return SourcePreferencesResult{}, err
	}
	state, err := readSourcePreferences(ctx, configured, actor.DID, profile, shared)
	if err != nil {
		return SourcePreferencesResult{}, err
	}
	return sourcePreferencesResult(actor.DID, state), nil
}

func (p *SourcePreferencesCalendar) Update(ctx context.Context, actor Actor, shared *calendarstate.State, request SourcePreferenceRequest) (SourcePreferencesResult, error) {
	configured, profile, err := p.actor(actor)
	if err != nil {
		return SourcePreferencesResult{}, err
	}
	if !validSourcePreferenceRequest(request) {
		return SourcePreferencesResult{}, ErrInvalid
	}
	state, _, err := readSourcePreferencesWithSource(ctx, configured, actor.DID, profile, shared)
	if err != nil {
		return SourcePreferencesResult{}, err
	}
	creates, err := state.PrepareSourcePreference(actor.DID, request.RequestID, request.BaseState, *request.Enabled, time.Now().UTC())
	if err != nil {
		return SourcePreferencesResult{}, mapStateError(err)
	}
	if len(creates) == 0 {
		return sourcePreferencesResult(actor.DID, state), nil
	}
	_, writeErr := configured.Client.CreateBatch(ctx, creates)
	if limited := repository.RateLimit(writeErr); limited != nil {
		return SourcePreferencesResult{}, limited
	}
	verified, source, err := readSourcePreferencesWithSource(ctx, configured, actor.DID, profile, shared)
	if err != nil {
		return SourcePreferencesResult{}, err
	}
	for _, create := range creates {
		if !hasSourceRecord(source, create.Collection, create.RKey, create.Value) {
			return SourcePreferencesResult{}, privateSourceProviderError(writeErr, profile)
		}
	}
	return sourcePreferencesResult(actor.DID, verified), nil
}

func sourcePreferencesResult(actor string, state *calendarstate.SourcePreferences) SourcePreferencesResult {
	return SourcePreferencesResult{ActorDID: actor, State: state.Revision(), Sources: []SourcePreference{{
		ID: "atmo", Type: "atproto-community-calendar", ActorDID: actor, IncludeHosted: true,
		Statuses: []string{"going", "interested"}, Enabled: state.Enabled(),
	}}}
}

func readSourcePreferences(ctx context.Context, configured SourceActorConfig, actor, profile string, shared *calendarstate.State) (*calendarstate.SourcePreferences, error) {
	state, _, err := readSourcePreferencesWithSource(ctx, configured, actor, profile, shared)
	return state, err
}

func readSourcePreferencesWithSource(ctx context.Context, configured SourceActorConfig, actor, profile string, shared *calendarstate.State) (*calendarstate.SourcePreferences, *officialspaces.SourceAuthenticatedRepository, error) {
	if err := configured.ACL.Verify(ctx); err != nil {
		return nil, nil, privateSourceProviderError(err, profile)
	}
	source, err := configured.Client.ReadSourceAuthenticatedRepository(ctx)
	var state *calendarstate.SourcePreferences
	if errors.Is(err, officialspaces.ErrUnwrittenRepository) {
		empty, emptyErr := configured.Client.ReadEmptySourcePreferences(ctx)
		if emptyErr != nil {
			return nil, nil, privateSourceProviderError(emptyErr, profile)
		}
		state, err = calendarstate.BeginSourcePreferences(empty, actor)
	} else if err == nil {
		state, err = calendarstate.RecoverSourcePreferences(source, actor, shared)
	} else {
		return nil, nil, privateSourceProviderError(err, profile)
	}
	if err != nil {
		return nil, nil, mapStateError(err)
	}
	if err := configured.ACL.Verify(ctx); err != nil {
		return nil, nil, privateSourceProviderError(err, profile)
	}
	return state, source, nil
}

func privateSourceProviderError(err error, profile string) error {
	if limited := repository.RateLimit(err); limited != nil {
		return limited
	}
	if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
		return RequireAuthorization(profile)
	}
	if errors.Is(err, repository.ErrUnauthorized) {
		return ErrAccess
	}
	if IsAuthorizationRequired(err) {
		return err
	}
	return ErrUnavailable
}
