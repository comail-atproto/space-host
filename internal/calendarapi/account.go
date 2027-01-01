package calendarapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/communitycalendar"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type accountEventKey struct{}

type AccountBackend struct {
	*CanonicalBackend
	public *communitycalendar.Client
}

func (b *AccountBackend) states(ctx context.Context, actor Actor) ([]*calendarstate.State, error) {
	if !actor.Owner || actor.DID != b.ownerDID {
		return nil, ErrAccess
	}
	source, err := b.owner.ReadSourceAuthenticatedRepository(ctx)
	if limited := repository.RateLimit(err); limited != nil {
		return nil, limited
	}
	if errors.Is(err, officialspaces.ErrUnwrittenRepository) {
		return []*calendarstate.State{}, nil
	}
	if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
		return nil, RequireAuthorization("owner-data")
	}
	if err != nil || source == nil || source.Target() != b.owner.Target() {
		return nil, ErrUnavailable
	}
	states, err := calendarstate.RecoverAccount(source)
	if err != nil {
		return nil, ErrUnavailable
	}
	return states, nil
}

func accountRevision(states []*calendarstate.State) *string {
	if len(states) == 0 {
		return nil
	}
	manifests := make([]string, 0, len(states))
	for _, state := range states {
		manifests = append(manifests, state.Manifest())
	}
	encoded, _ := json.Marshal(manifests)
	digest := sha256.Sum256(encoded)
	return revisionPointer("calendar-state-" + hex.EncodeToString(digest[:]))
}

func (b *AccountBackend) calendar(revision *string) Calendar {
	mayShare := false
	result := Calendar{ID: b.calendarID, Name: "My calendar", Source: "atproto-space", MyRole: "owner", Initialized: revision != nil, RevisionID: revision, Members: []CalendarMember{}, MayShare: &mayShare}
	if revision != nil {
		result.PolicyID = *revision
	}
	return result
}

func (b *AccountBackend) Calendars(ctx context.Context, actor Actor) (CalendarList, error) {
	states, err := b.states(ctx, actor)
	if err != nil {
		return CalendarList{}, err
	}
	return CalendarList{ActorDID: actor.DID, OwnerDID: b.ownerDID, Calendars: []Calendar{b.calendar(accountRevision(states))}}, nil
}

func (b *AccountBackend) Events(ctx context.Context, actor Actor, after, before time.Time) (EventList, error) {
	states, err := b.states(ctx, actor)
	if err != nil {
		return EventList{}, err
	}
	result := EventList{ActorDID: actor.DID, OwnerDID: b.ownerDID, Initialized: len(states) > 0, RevisionID: accountRevision(states), Events: []Event{}}
	for _, state := range states {
		if !eventInRange(state.Event(), after, before) {
			continue
		}
		event, metadata, err := b.projectEvent(ctx, state, actor)
		if err != nil {
			return EventList{}, err
		}
		result.Events = append(result.Events, event)
		if result.Metadata == nil {
			result.Metadata = map[string]EventMetadata{}
		}
		result.Metadata[event.ID] = metadata
	}
	return result, nil
}

func (b *AccountBackend) CreateEvent(ctx context.Context, actor Actor, request CreateRequest) (Event, error) {
	creates, err := calendarstate.Initialize(b.owner.Target(), b.ownerDID, request.RequestID, request.Event)
	if err != nil {
		return Event{}, ErrInvalid
	}
	var record struct {
		Payload struct {
			Event struct {
				ID string `json:"id"`
			} `json:"event"`
		} `json:"payload"`
	}
	if json.Unmarshal(creates[1].Value, &record) != nil || record.Payload.Event.ID == "" {
		return Event{}, ErrInvalid
	}
	return b.CanonicalBackend.CreateEvent(context.WithValue(ctx, accountEventKey{}, record.Payload.Event.ID), actor, request)
}

func (b *AccountBackend) Subscribe(ctx context.Context, actor Actor, request PublicSubscriptionRequest) (Event, error) {
	if b == nil || b.public == nil || !actor.Owner || actor.DID != b.ownerDID || !validRequestID(request.RequestID) || !request.Source.Valid() {
		return Event{}, ErrAccess
	}
	verified, err := b.public.Event(ctx, request.Source.URI, request.Source.CID)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return Event{}, limited
		}
		if errors.Is(err, communitycalendar.ErrUnavailable) {
			return Event{}, ErrUnavailable
		}
		return Event{}, ErrInvalid
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	states, err := b.states(ctx, actor)
	if err != nil {
		return Event{}, err
	}
	for _, state := range states {
		source := state.PublicSource()
		if source == nil || source.URI != request.Source.URI {
			continue
		}
		if source.CID == request.Source.CID {
			result, _, err := b.projectEvent(ctx, state, actor)
			return result, err
		}
		create, prepareErr := calendarstate.PrepareLinkedRefresh(state, actor.DID, request.RequestID, verified.Private, time.Now())
		if prepareErr != nil {
			return Event{}, mapStateError(prepareErr)
		}
		if err := state.Room().Check(state, create); err != nil {
			return Event{}, mapStateError(err)
		}
		_, writeErr := b.owner.CreateBatch(ctx, []officialspaces.Create{create})
		if limited := repository.RateLimit(writeErr); limited != nil {
			return Event{}, limited
		}
		refreshed, readErr := b.states(ctx, actor)
		if readErr != nil {
			return Event{}, readErr
		}
		for _, candidate := range refreshed {
			current := candidate.PublicSource()
			if current != nil && current.URI == request.Source.URI && current.CID == request.Source.CID {
				result, _, projectErr := b.projectEvent(ctx, candidate, actor)
				return result, projectErr
			}
		}
		if writeErr != nil {
			return Event{}, ErrUnavailable
		}
		return Event{}, ErrUnavailable
	}
	creates, err := calendarstate.InitializeLinkedAt(b.owner.Target(), b.ownerDID, request.RequestID, verified.Private, time.Now())
	if err != nil {
		return Event{}, mapStateError(err)
	}
	var room calendarstate.Room
	if len(states) > 0 {
		room = states[0].Room()
	}
	if err := room.Check(nil, creates...); err != nil {
		return Event{}, mapStateError(err)
	}
	_, writeErr := b.owner.CreateBatch(ctx, creates)
	if limited := repository.RateLimit(writeErr); limited != nil {
		return Event{}, limited
	}
	states, readErr := b.states(ctx, actor)
	if readErr != nil {
		return Event{}, readErr
	}
	for _, state := range states {
		source := state.PublicSource()
		if source != nil && source.URI == request.Source.URI && source.CID == request.Source.CID {
			result, _, projectErr := b.projectEvent(ctx, state, actor)
			return result, projectErr
		}
	}
	if writeErr != nil {
		return Event{}, ErrUnavailable
	}
	return Event{}, ErrUnavailable
}

func (b *AccountBackend) PublicRSVP(ctx context.Context, actor Actor, request PublicRSVPRequest) (communitycalendar.WriteResult, error) {
	if b == nil || b.public == nil || !actor.Owner || actor.DID != b.ownerDID {
		return communitycalendar.WriteResult{}, ErrAccess
	}
	if !request.ExpectedRSVPCID.Set {
		return communitycalendar.WriteResult{}, ErrInvalid
	}
	result, err := b.public.RSVP(ctx, request.RequestID, request.EventURI, request.EventCID, request.ExpectedRSVPCID.CID, request.Status)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return communitycalendar.WriteResult{}, limited
		}
		if errors.Is(err, communitycalendar.ErrAuthorizationRequired) {
			return communitycalendar.WriteResult{}, RequireAuthorization("owner-public")
		}
		if errors.Is(err, communitycalendar.ErrUnavailable) {
			return communitycalendar.WriteResult{}, ErrUnavailable
		}
		if errors.Is(err, communitycalendar.ErrConflict) {
			return communitycalendar.WriteResult{}, ErrConflict
		}
		return communitycalendar.WriteResult{}, ErrInvalid
	}
	return result, nil
}

func (b *AccountBackend) PublishPublic(ctx context.Context, actor Actor, request PublicPublishRequest) (communitycalendar.WriteResult, error) {
	if b == nil || b.public == nil || !actor.Owner || actor.DID != b.ownerDID {
		return communitycalendar.WriteResult{}, ErrAccess
	}
	result, err := b.public.Publish(ctx, publicPublishInput(request))
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return communitycalendar.WriteResult{}, limited
		}
		if errors.Is(err, communitycalendar.ErrAuthorizationRequired) {
			return communitycalendar.WriteResult{}, RequireAuthorization("owner-public")
		}
		if errors.Is(err, communitycalendar.ErrUnavailable) {
			return communitycalendar.WriteResult{}, ErrUnavailable
		}
		return communitycalendar.WriteResult{}, ErrInvalid
	}
	return result, nil
}

func publicPublishInput(request PublicPublishRequest) communitycalendar.PublishInput {
	return communitycalendar.PublishInput{RequestID: request.RequestID, Name: request.Name, Description: request.Description, StartsAt: request.StartsAt, EndsAt: request.EndsAt, Location: request.Location}
}

func (b *AccountBackend) Update(ctx context.Context, actor Actor, id string, request UpdateRequest) (Event, error) {
	return b.CanonicalBackend.Update(context.WithValue(ctx, accountEventKey{}, id), actor, id, request)
}
func (b *AccountBackend) RSVP(ctx context.Context, actor Actor, id string, request RSVPRequest) (Event, error) {
	return b.CanonicalBackend.RSVP(context.WithValue(ctx, accountEventKey{}, id), actor, id, request)
}
func (b *AccountBackend) Cancel(ctx context.Context, actor Actor, id string, request CancelRequest) (Event, error) {
	return b.CanonicalBackend.Cancel(context.WithValue(ctx, accountEventKey{}, id), actor, id, request)
}
func (b *AccountBackend) Rebuild(ctx context.Context, actor Actor) (RebuildResult, error) {
	list, err := b.Events(ctx, actor, time.Time{}, time.Time{})
	if err != nil {
		return RebuildResult{}, err
	}
	calendar := b.calendar(list.RevisionID)
	return RebuildResult{ActorDID: actor.DID, OwnerDID: b.ownerDID, Calendar: calendar, Initialized: list.Initialized, Events: list.Events, RevisionID: list.RevisionID}, nil
}
