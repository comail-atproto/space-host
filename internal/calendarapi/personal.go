package calendarapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type PersonalActorConfig struct {
	Client *officialspaces.CalendarPersonalClient
	ACL    *calendarmembership.PersonalInspector
}

// PersonalCalendar operates only inside an already-authorized shared-state
// action. Its own ACL checks do not establish shared consent or Groupware access.
type PersonalCalendar struct {
	space, owner, member string
	actors               map[string]PersonalActorConfig
}

func NewPersonalCalendar(space, owner, member string, ownerConfig, memberConfig PersonalActorConfig) (*PersonalCalendar, error) {
	authority, err := calendar.ParseSpaceURI(space)
	if err != nil || authority != owner || owner == member {
		return nil, ErrInvalid
	}
	actors := map[string]PersonalActorConfig{owner: ownerConfig, member: memberConfig}
	for actor, configured := range actors {
		if configured.Client == nil || configured.ACL == nil {
			return nil, ErrInvalid
		}
		target := configured.Client.Target()
		authority, err := calendar.ParsePersonalSpaceURI(target.SpaceURI)
		if err != nil || authority != actor || target.RepoDID != actor || !officialspaces.ValidPersonalTarget(target) || target.Epoch != officialspaces.PersonalEpochForSpace(target.SpaceURI, false) || target != configured.ACL.Target() {
			return nil, ErrInvalid
		}
	}
	return &PersonalCalendar{space: space, owner: owner, member: member, actors: actors}, nil
}

func (p *PersonalCalendar) actor(actor Actor, shared *calendarstate.State) (PersonalActorConfig, error) {
	if p == nil || shared == nil || shared.SpaceURI() != p.space || (actor.Owner && actor.DID != p.owner) || (!actor.Owner && actor.DID != p.member) {
		return PersonalActorConfig{}, ErrAccess
	}
	configured, ok := p.actors[actor.DID]
	if !ok {
		return PersonalActorConfig{}, ErrAccess
	}
	return configured, nil
}

func readPersonal(ctx context.Context, configured PersonalActorConfig, shared *calendarstate.State, actor string, profile string) (*calendarstate.PersonalState, *officialspaces.SourceAuthenticatedRepository, error) {
	if err := configured.ACL.Verify(ctx); err != nil {
		return nil, nil, privateProviderError(err, profile)
	}
	source, err := configured.Client.ReadSourceAuthenticatedRepository(ctx)
	var state *calendarstate.PersonalState
	if errors.Is(err, officialspaces.ErrUnwrittenRepository) {
		empty, emptyErr := configured.Client.ReadEmptyPersonalSource(ctx)
		if emptyErr != nil {
			return nil, nil, privateProviderError(emptyErr, profile)
		}
		state, err = calendarstate.BeginPersonal(empty, shared, actor)
	} else if err == nil {
		state, err = calendarstate.RecoverPersonal(source, shared, actor)
	} else {
		return nil, nil, privateProviderError(err, profile)
	}
	if err != nil {
		return nil, nil, mapStateError(err)
	}
	if err := configured.ACL.Verify(ctx); err != nil {
		return nil, nil, privateProviderError(err, profile)
	}
	return state, source, nil
}

func privateProviderError(err error, profile string) error {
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

func (p *PersonalCalendar) Read(ctx context.Context, shared *calendarstate.State, actor Actor) (*calendarstate.PersonalState, error) {
	configured, err := p.actor(actor, shared)
	if err != nil {
		return nil, err
	}
	state, _, err := readPersonal(ctx, configured, shared, actor.DID, personalProfile(actor))
	return state, err
}

func (p *PersonalCalendar) Project(ctx context.Context, shared *calendarstate.State, actor Actor) (Event, EventMetadata, error) {
	personal, err := p.Read(ctx, shared, actor)
	if err != nil {
		return Event{}, EventMetadata{}, err
	}
	event, err := eventFromState(shared, actor, p.owner, CalendarID(p.space))
	if err != nil {
		return Event{}, EventMetadata{}, err
	}
	metadata, err := projectPersonal(&event, shared, personal)
	return event, metadata, err
}

func (p *PersonalCalendar) Update(ctx context.Context, shared *calendarstate.State, actor Actor, eventID string, request PersonalUpdateRequest) (*calendarstate.PersonalState, error) {
	configured, err := p.actor(actor, shared)
	if err != nil {
		return nil, err
	}
	event, err := decodeObject(shared.Event())
	if err != nil {
		return nil, ErrUnavailable
	}
	if event["id"] != eventID {
		return nil, ErrNotFound
	}
	if request.BasePersonalRevision != "" && !calendarstate.ValidPersonalRevision(request.BasePersonalRevision) {
		return nil, ErrInvalid
	}
	if err := calendarstate.ValidatePersonalUpdate(request.RequestID, request.RecurrenceID, request.Patch, request.Inherit); err != nil {
		return nil, mapStateError(err)
	}
	state, source, err := readPersonal(ctx, configured, shared, actor.DID, personalProfile(actor))
	if err != nil {
		return nil, err
	}
	creates, err := calendarstate.PreparePersonal(state, shared, request.RequestID, request.RecurrenceID, request.Patch, request.Inherit, time.Now())
	if err != nil {
		return nil, mapStateError(err)
	}
	if hasPersonalCreates(source, creates) {
		return state, nil
	}
	if request.BasePersonalRevision != "" && request.BasePersonalRevision != state.Revision() {
		return nil, ErrConflict
	}
	// The result is decided by complete authenticated recovery, including a
	// lost response or concurrent exact retry. A write receipt is insufficient.
	_, writeErr := configured.Client.CreateBatch(ctx, creates)
	if limited := repository.RateLimit(writeErr); limited != nil {
		return nil, limited
	}
	verified, source, err := readPersonal(ctx, configured, shared, actor.DID, personalProfile(actor))
	if err != nil {
		return nil, err
	}
	accepted, err := calendarstate.PreparePersonal(verified, shared, request.RequestID, request.RecurrenceID, request.Patch, request.Inherit, time.Now())
	if err != nil {
		return nil, mapStateError(err)
	}
	if !hasPersonalCreates(source, accepted) {
		return nil, privateProviderError(writeErr, personalProfile(actor))
	}
	return verified, nil
}

func hasPersonalCreates(source *officialspaces.SourceAuthenticatedRepository, creates []officialspaces.Create) bool {
	if len(creates) != 2 {
		return false
	}
	for _, create := range creates {
		if !hasSourceRecord(source, create.Collection, create.RKey, create.Value) {
			return false
		}
	}
	return true
}

func projectPersonal(event *Event, state *calendarstate.State, personal *calendarstate.PersonalState) (EventMetadata, error) {
	// Deep-copy shared recurrence overrides before merging personal overrides
	// in place. Keep shared exceptions separate from private-only exceptions,
	// including explicit empty shared patches.
	encoded, err := json.Marshal(event.RecurrenceOverrides)
	var sharedOverrides map[string]any
	if err != nil || json.Unmarshal(encoded, &sharedOverrides) != nil {
		return EventMetadata{}, ErrUnavailable
	}
	event.SharedRecurrenceOverrides = &sharedOverrides
	properties, err := personal.Properties(state, "")
	if err != nil || json.Unmarshal(properties, &event.PersonalProperties) != nil {
		return EventMetadata{}, ErrUnavailable
	}
	var overrides map[string]map[string]any
	if json.Unmarshal(personal.Overrides(state), &overrides) != nil {
		return EventMetadata{}, ErrUnavailable
	}
	if len(overrides) > 0 && event.RecurrenceOverrides == nil {
		event.RecurrenceOverrides = map[string]any{}
	}
	for recurrence, properties := range overrides {
		override, _ := event.RecurrenceOverrides[recurrence].(map[string]any)
		if override == nil {
			override = map[string]any{}
		}
		for key, value := range properties {
			override[key] = value
		}
		event.RecurrenceOverrides[recurrence] = override
	}
	event.PersonalRevisionID = personal.Revision()
	metadata, err := personal.Metadata(state)
	if err != nil {
		return EventMetadata{}, ErrUnavailable
	}
	return EventMetadata{Created: metadata.CreatedAt, Updated: metadata.UpdatedAt, Sequence: metadata.Sequence}, nil
}

func personalProfile(actor Actor) string {
	if actor.Owner {
		return "owner-personal"
	}
	return "member-personal"
}

func personalEventState(event Event) string {
	encoded, _ := json.Marshal([]string{event.RevisionID, event.PersonalRevisionID})
	digest := sha256.Sum256(encoded)
	return "calendar-state-" + hex.EncodeToString(digest[:])
}

// AuthorizePersonalConsent checks shared admission without requiring the
// private profile that the consent callback is about to promote.
func (b *CanonicalBackend) AuthorizePersonalConsent(ctx context.Context, actor Actor) error {
	return b.withState(ctx, actor, func(operationCtx context.Context, shared *calendarstate.State, role string) error {
		if shared == nil || role == "" {
			return ErrAccess
		}
		_, err := b.currentMembers(operationCtx, shared, actor, role)
		return err
	})
}

func (b *CanonicalBackend) UpdatePrivate(ctx context.Context, actor Actor, eventID string, request PersonalUpdateRequest) (Event, error) {
	if b == nil || b.personal == nil {
		return Event{}, ErrUnsupported
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	var result Event
	err := b.withState(ctx, actor, func(operationCtx context.Context, shared *calendarstate.State, _ string) error {
		if shared == nil {
			return ErrNotFound
		}
		personal, err := b.personal.Update(operationCtx, shared, actor, eventID, request)
		if err != nil {
			return err
		}
		result, err = eventFromState(shared, actor, b.ownerDID, b.calendarID)
		if err != nil {
			return err
		}
		_, err = projectPersonal(&result, shared, personal)
		return err
	})
	return result, err
}

func (b *CanonicalBackend) projectEvent(ctx context.Context, shared *calendarstate.State, actor Actor) (Event, EventMetadata, error) {
	if b.personal != nil {
		return b.personal.Project(ctx, shared, actor)
	}
	event, err := eventFromState(shared, actor, b.ownerDID, b.calendarID)
	if err != nil {
		return Event{}, EventMetadata{}, err
	}
	metadata := shared.EventMetadata()
	return event, EventMetadata{Created: metadata.CreatedAt, Updated: metadata.UpdatedAt, Sequence: metadata.Sequence, PublicSource: shared.PublicSource()}, nil
}
