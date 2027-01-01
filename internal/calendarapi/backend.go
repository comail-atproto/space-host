package calendarapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/communitycalendar"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type memberSessionKey struct{}

// WithMemberSession binds a live OAuth lease to the request context only for
// the synchronous action that owns it.
func WithMemberSession(ctx context.Context, session *oauthclient.SessionDoer) context.Context {
	return context.WithValue(ctx, memberSessionKey{}, session)
}

// MemberSource lends the accepted member's already-held OAuth session to one
// exact calendar repository operation. Close releases only the borrowed view;
// the authorization callback closes the actual session after the operation.
type memberCredentialExchanger func(context.Context, spacecredential.DelegationSource) (officialspaces.ScopedDoer, error)

func (x memberCredentialExchanger) Acquire(ctx context.Context, source spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
	return x(ctx, source)
}

type MemberSource struct {
	target    officialspaces.Target
	exchanger memberCredentialExchanger
	cache     spacecredential.ReaderCache
}

func NewMemberSource(target officialspaces.Target, exchanger memberCredentialExchanger) (*MemberSource, error) {
	owner, err := calendar.ParseSpaceURI(target.SpaceURI)
	if err != nil || !officialspaces.ValidCalendarTarget(target) || target.RepoDID == owner || target.Origin == "" || exchanger == nil {
		return nil, ErrInvalid
	}
	return &MemberSource{target: target, exchanger: exchanger}, nil
}

// SnapshotReaderDID is safe because every read requires current member authorization.
func (s *MemberSource) SnapshotReaderDID() string { return s.target.RepoDID }

func (s *MemberSource) AcquireWriter(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	session, err := s.session(ctx, target)
	if err != nil {
		return nil, err
	}
	return borrowedSessionDoer{session: session}, nil
}

func (s *MemberSource) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	session, err := s.session(ctx, target)
	if err != nil {
		return nil, err
	}
	return s.cache.Acquire(ctx, session.CredentialBinding(), func(ctx context.Context) (spacecredential.Reader, error) { return s.exchanger.Acquire(ctx, session) })
}

func (s *MemberSource) session(ctx context.Context, target officialspaces.Target) (*oauthclient.SessionDoer, error) {
	if s == nil || target != s.target {
		return nil, ErrAccess
	}
	session, ok := ctx.Value(memberSessionKey{}).(*oauthclient.SessionDoer)
	if !ok || session == nil {
		return nil, ErrAccess
	}
	return session, nil
}

type borrowedSessionDoer struct{ session *oauthclient.SessionDoer }

func (d borrowedSessionDoer) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	if d.session == nil {
		return nil, ErrAccess
	}
	return d.session.Do(ctx, request, endpoint)
}
func (borrowedSessionDoer) Close() {}

type ongoingMemberAuthorizer interface {
	WithOngoingMemberAuthorization(context.Context, string, string, func(calendarinvite.Acceptance, *oauthclient.SessionDoer) error) error
	ExistingInvitationForPolicy(context.Context, string) (calendarinvite.Invitation, error)
	ExistingAcceptedInvitation(context.Context) (calendarinvite.Invitation, error)
	ExistingAcceptedConsent(context.Context) (calendarinvite.Invitation, calendarinvite.Acceptance, error)
	HasPendingConsentForPolicy(context.Context, string, string) bool
	PromoteAcceptedSession(context.Context, string, string) error
	RetireExpiredInvitations(context.Context) error
	RetireExpiredInvitationsWithoutMembership(context.Context) error
}

type CalendarBackendConfig struct {
	OwnerDID, MemberDID, MemberOrigin, SpaceURI, CalendarID string
	OfferRole                                               string
	TimestampedWrites                                       bool
	Owner, Member                                           *officialspaces.CalendarClient
	Membership                                              *calendarmembership.Client
	Consent                                                 ongoingMemberAuthorizer
	CreateInvitation                                        func(context.Context, string) (calendarinvite.Invitation, error)
	InstallMember                                           func(context.Context, string) (string, error)
	OwnerLock                                               *sync.Mutex
	RetireMemberSessions                                    func(context.Context) error
	Personal                                                *PersonalCalendar
	Sources                                                 *SourcePreferencesCalendar
}

type CanonicalBackend struct {
	ownerDID, memberDID, memberOrigin, spaceURI, calendarID, offerRole string
	owner                                                              *officialspaces.CalendarClient
	member                                                             *officialspaces.CalendarClient
	membership                                                         *calendarmembership.Client
	consent                                                            ongoingMemberAuthorizer
	createInvitation                                                   func(context.Context, string) (calendarinvite.Invitation, error)
	installMember                                                      func(context.Context, string) (string, error)
	ownerLock                                                          *sync.Mutex
	retireMemberSessions                                               func(context.Context) error
	timestampedWrites                                                  bool
	personal                                                           *PersonalCalendar
	sources                                                            *SourcePreferencesCalendar
}

// NewAccountBackend uses the same canonical writer for a private, unshared
// calendar. Sharing operations remain unavailable in this backend.
func NewAccountBackend(owner *officialspaces.CalendarClient, timestampedWrites bool, public *communitycalendar.Client) (*AccountBackend, error) {
	if owner == nil {
		return nil, ErrInvalid
	}
	target := owner.Target()
	authority, err := calendar.ParseSpaceURI(target.SpaceURI)
	if err != nil || authority != target.RepoDID || !officialspaces.ValidCalendarTarget(target) {
		return nil, ErrInvalid
	}
	return &AccountBackend{CanonicalBackend: &CanonicalBackend{ownerDID: authority, spaceURI: target.SpaceURI, calendarID: CalendarID(target.SpaceURI), owner: owner, ownerLock: new(sync.Mutex), timestampedWrites: timestampedWrites}, public: public}, nil
}

func NewCanonicalBackend(config CalendarBackendConfig) (*CanonicalBackend, error) {
	owner, err := calendar.ParseSpaceURI(config.SpaceURI)
	if err != nil || owner != config.OwnerDID || (config.OfferRole != "editor" && config.OfferRole != "viewer") || config.Owner == nil || config.Member == nil || config.Membership == nil || config.Consent == nil || config.CreateInvitation == nil || config.InstallMember == nil || config.RetireMemberSessions == nil || config.CalendarID != CalendarID(config.SpaceURI) || config.Owner.Target().RepoDID != config.OwnerDID || config.Owner.Target().SpaceURI != config.SpaceURI || !officialspaces.ValidCalendarTarget(config.Owner.Target()) || config.Member.Target().RepoDID != config.MemberDID || config.Member.Target().SpaceURI != config.SpaceURI || !officialspaces.ValidCalendarTarget(config.Member.Target()) || config.Member.Target().Origin != config.MemberOrigin || config.Membership.Target().SpaceURI != config.SpaceURI || !officialspaces.ValidCalendarTarget(config.Membership.Target()) {
		return nil, ErrInvalid
	}
	if config.Personal != nil && (config.Personal.space != config.SpaceURI || config.Personal.owner != config.OwnerDID || config.Personal.member != config.MemberDID) {
		return nil, ErrInvalid
	}
	if config.Sources != nil && (config.Sources.space != config.SpaceURI || config.Sources.owner != config.OwnerDID || config.Sources.member != config.MemberDID) {
		return nil, ErrInvalid
	}
	lock := config.OwnerLock
	if lock == nil {
		lock = new(sync.Mutex)
	}
	return &CanonicalBackend{
		ownerDID: config.OwnerDID, memberDID: config.MemberDID, memberOrigin: config.MemberOrigin, offerRole: config.OfferRole,
		spaceURI: config.SpaceURI, calendarID: config.CalendarID,
		owner: config.Owner, member: config.Member, membership: config.Membership, consent: config.Consent, ownerLock: lock,
		createInvitation: config.CreateInvitation, installMember: config.InstallMember, retireMemberSessions: config.RetireMemberSessions,
		timestampedWrites: config.TimestampedWrites,
		personal:          config.Personal,
		sources:           config.Sources,
	}, nil
}

func (b *CanonicalBackend) Sources(ctx context.Context, actor Actor) (SourcePreferencesResult, error) {
	if b == nil || b.sources == nil {
		return SourcePreferencesResult{}, ErrNotFound
	}
	var result SourcePreferencesResult
	err := b.withState(ctx, actor, func(operationCtx context.Context, shared *calendarstate.State, _ string) error {
		var err error
		result, err = b.sources.Read(operationCtx, actor, shared)
		return err
	})
	return result, err
}

func (b *CanonicalBackend) UpdateSources(ctx context.Context, actor Actor, request SourcePreferenceRequest) (SourcePreferencesResult, error) {
	if b == nil || b.sources == nil || b.ownerLock == nil {
		return SourcePreferencesResult{}, ErrUnsupported
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	var result SourcePreferencesResult
	err := b.withState(ctx, actor, func(operationCtx context.Context, shared *calendarstate.State, _ string) error {
		var err error
		result, err = b.sources.Update(operationCtx, actor, shared, request)
		return err
	})
	return result, err
}

// CalendarID is a stable opaque identifier for the one configured Space.
func CalendarID(spaceURI string) string {
	digest := sha256.Sum256([]byte(spaceURI))
	return "cal_" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func (b *CanonicalBackend) RetireExpiredConsent(ctx context.Context) error {
	if b.consent == nil {
		return nil
	}
	if !b.ownerLock.TryLock() {
		return b.consent.RetireExpiredInvitations(ctx)
	}
	defer b.ownerLock.Unlock()
	state, err := b.readOwnerState(ctx)
	if err != nil || state == nil {
		return b.consent.RetireExpiredInvitations(ctx)
	}
	members, err := b.membership.Inspect(ctx)
	if err != nil || !memberAbsentFromPolicyAndACL(b.memberDID, state.Members(), members) {
		return b.consent.RetireExpiredInvitations(ctx)
	}
	return b.consent.RetireExpiredInvitationsWithoutMembership(ctx)
}

func memberAbsentFromPolicyAndACL(did string, policy []calendarstate.Member, acl []calendarmembership.Member) bool {
	if did == "" || len(policy) == 0 || acl == nil {
		return false
	}
	for _, member := range policy {
		if member.DID == did {
			return false
		}
	}
	for _, member := range acl {
		if member.DID == did {
			return false
		}
	}
	return true
}

func (b *CanonicalBackend) Calendars(ctx context.Context, actor Actor) (CalendarList, error) {
	var result CalendarList
	err := b.withState(ctx, actor, func(operationCtx context.Context, state *calendarstate.State, role string) error {
		calendarDTO := Calendar{ID: b.calendarID, Name: b.calendarName(), Source: "atproto-space", MyRole: role, Members: []CalendarMember{}}
		calendarDTO.OfferRole = b.ownerOfferRole(actor)
		if state != nil {
			calendarDTO.Initialized = true
			calendarDTO.RevisionID = revisionPointer(state.Revision())
			calendarDTO.PolicyID = state.PolicyID()
			members, err := b.currentMembers(operationCtx, state, actor, role)
			if err != nil {
				return err
			}
			calendarDTO.Members = members
			if b.personal != nil {
				if _, err := b.personal.Read(operationCtx, state, actor); err != nil {
					return err
				}
				calendarDTO.MayUpdatePrivate = true
			}
		}
		result = CalendarList{ActorDID: actor.DID, OwnerDID: b.ownerDID, Calendars: []Calendar{calendarDTO}}
		return nil
	})
	return result, err
}

func (b *CanonicalBackend) Events(ctx context.Context, actor Actor, after, before time.Time) (EventList, error) {
	var result EventList
	err := b.withState(ctx, actor, func(operationCtx context.Context, state *calendarstate.State, _ string) error {
		result = EventList{ActorDID: actor.DID, OwnerDID: b.ownerDID, Events: []Event{}}
		if state != nil {
			result.Initialized = true
			result.RevisionID = revisionPointer(state.Revision())
			event, metadata, err := b.projectEvent(operationCtx, state, actor)
			if err != nil {
				return err
			}
			if eventInRange(state.Event(), after, before) {
				result.Events = append(result.Events, event)
				result.Metadata = map[string]EventMetadata{event.ID: metadata}
			}
			if event.PersonalRevisionID != "" {
				result.State = personalEventState(event)
			}
		}
		return nil
	})
	return result, err
}

func (b *CanonicalBackend) Update(ctx context.Context, actor Actor, eventID string, request UpdateRequest) (Event, error) {
	patch, err := canonicalOverridePatch(request.Patch)
	if err != nil {
		return Event{}, err
	}
	return b.mutate(ctx, actor, eventID, request.RequestID, request.BaseRevision, patch, nil)
}

func (b *CanonicalBackend) CreateEvent(ctx context.Context, actor Actor, request CreateRequest) (Event, error) {
	if b == nil || b.owner == nil || b.ownerLock == nil || !actor.Owner || actor.DID != b.ownerDID || !validRequestID(request.RequestID) || len(request.Event) == 0 {
		return Event{}, ErrAccess
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	creates, err := calendarstate.Initialize(b.owner.Target(), b.ownerDID, request.RequestID, request.Event)
	if err != nil {
		return Event{}, ErrInvalid
	}
	state, room, err := b.readOwner(ctx)
	if err != nil {
		return Event{}, err
	}
	// A create replay must use the recorded root time, even after later edits.
	// Legacy roots retain their original identity without inventing a date.
	if state == nil && b.timestampedWrites {
		creates, err = calendarstate.InitializeAt(b.owner.Target(), b.ownerDID, request.RequestID, request.Event, time.Now())
	} else if state != nil && state.EventMetadata().CreatedAt != "" {
		created := state.EventMetadata().CreatedAt
		var committedAt time.Time
		committedAt, err = time.Parse(time.RFC3339, created)
		if err == nil {
			creates, err = calendarstate.InitializeAt(b.owner.Target(), b.ownerDID, request.RequestID, request.Event, committedAt)
		}
	}
	if err != nil {
		return Event{}, ErrInvalid
	}
	if state != nil {
		if createdRequestMatches(state, creates) {
			result, _, err := b.projectEvent(ctx, state, actor)
			return result, err
		}
		return Event{}, ErrConflict
	}
	if err := room.Check(nil, creates...); err != nil {
		return Event{}, mapStateError(err)
	}
	if _, err := b.owner.CreateBatch(ctx, creates); err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return Event{}, limited
		}
		verified, readErr := b.readOwnerState(ctx)
		if limited := repository.RateLimit(readErr); limited != nil {
			return Event{}, limited
		}
		if readErr != nil || verified == nil || !createdRequestMatches(verified, creates) {
			return Event{}, ErrUnavailable
		}
		result, _, err := b.projectEvent(ctx, verified, actor)
		return result, err
	}
	verified, err := b.readOwnerState(ctx)
	if limited := repository.RateLimit(err); limited != nil {
		return Event{}, limited
	}
	if err != nil || verified == nil || !createdRequestMatches(verified, creates) {
		return Event{}, ErrUnavailable
	}
	result, _, err := b.projectEvent(ctx, verified, actor)
	return result, err
}

func createdRequestMatches(state *calendarstate.State, creates []officialspaces.Create) bool {
	if state == nil || len(creates) != 2 || creates[0].Collection != calendar.PolicyCollectionFor(state.SpaceURI()) || creates[1].Collection != calendar.RevisionCollectionFor(state.SpaceURI()) || creates[1].RKey == "" {
		return false
	}
	return state.InitialRevision() == creates[1].RKey
}

func (b *CanonicalBackend) Share(ctx context.Context, actor Actor, request ShareRequest) (ShareResult, error) {
	if b != nil && b.memberDID == "" {
		return ShareResult{}, ErrUnsupported
	}
	if b == nil || !actor.Owner || actor.DID != b.ownerDID || !validRequestID(request.RequestID) {
		return ShareResult{}, ErrAccess
	}
	if request.Role != b.offerRole {
		return ShareResult{}, ErrUnsupported
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	state, err := b.readOwnerState(ctx)
	if err != nil {
		return ShareResult{}, err
	}
	if state == nil {
		return ShareResult{}, ErrConflict
	}
	invitation, err := b.consent.ExistingInvitationForPolicy(ctx, state.PolicyID())
	if errors.Is(err, calendarinvite.ErrNotIssued) {
		invitation, err = b.createInvitation(ctx, state.PolicyID())
	}
	if err != nil {
		if errors.Is(err, calendarinvite.ErrExpired) {
			return ShareResult{}, ErrConflict
		}
		return ShareResult{}, ErrUnavailable
	}
	policyID, err := b.installMember(ctx, invitation.Token)
	if errors.Is(err, calendarinvite.ErrAuthentication) {
		return ShareResult{Status: "consent_required", Member: CalendarMember{DID: b.memberDID, Role: request.Role}}, nil
	}
	if errors.Is(err, calendarinvite.ErrExpired) {
		return ShareResult{}, ErrConflict
	}
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return ShareResult{}, limited
		}
		if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
			return ShareResult{}, RequireAuthorization("owner-membership")
		}
		return ShareResult{}, ErrUnavailable
	}
	verified, err := b.readOwnerState(ctx)
	if limited := repository.RateLimit(err); limited != nil {
		return ShareResult{}, limited
	}
	if err != nil || verified == nil || verified.PolicyID() != policyID {
		return ShareResult{}, ErrUnavailable
	}
	members, err := b.currentMembers(ctx, verified, actor, "owner")
	if err != nil {
		return ShareResult{}, err
	}
	for _, member := range members {
		if member.DID == b.memberDID && member.Role == request.Role {
			return ShareResult{Status: "shared", Member: member, PolicyID: policyID}, nil
		}
	}
	return ShareResult{}, ErrUnavailable
}

// MemberAuthorization returns the invitation token, policy ID, and flow mode
// for pending consent (before the member is in the owner policy) or for
// reauthorization (while the member remains in both the owner policy and
// the provider ACL).
func (b *CanonicalBackend) MemberAuthorization(ctx context.Context, actor Actor) (string, string, string, error) {
	if b == nil || actor.Owner || actor.DID != b.memberDID {
		return "", "", "", ErrAccess
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	state, err := b.readOwnerState(ctx)
	if err != nil || state == nil {
		return "", "", "", ErrAccess
	}
	if stateRole(state, actor.DID) == "" {
		invitation, err := b.consent.ExistingInvitationForPolicy(ctx, state.PolicyID())
		if err != nil || !b.consent.HasPendingConsentForPolicy(ctx, invitation.Token, state.PolicyID()) {
			return "", "", "", ErrAccess
		}
		return invitation.Token, state.PolicyID(), "consent", nil
	}
	invitation, acceptance, err := b.consent.ExistingAcceptedConsent(ctx)
	if err != nil || acceptance.SpaceURI != b.spaceURI || acceptance.MemberDID != actor.DID || intersectRole(acceptance.Role, stateRole(state, actor.DID)) == "" {
		return "", "", "", ErrAccess
	}
	if err := b.memberACLAllows(ctx, actor.DID, intersectRole(acceptance.Role, stateRole(state, actor.DID))); err != nil {
		return "", "", "", err
	}
	return invitation.Token, acceptance.PolicyID, "reauthorize", nil
}

// PromoteMemberReauthorization serializes callback promotion with owner ACL
// changes and rejects a member removed while OAuth was in progress.
func (b *CanonicalBackend) PromoteMemberReauthorization(ctx context.Context, token, sessionID string) error {
	if b == nil || token == "" || sessionID == "" {
		return ErrAccess
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	if err := b.validateMemberReauthorization(ctx, token); err != nil {
		return err
	}
	return b.consent.PromoteAcceptedSession(ctx, token, sessionID)
}

func (b *CanonicalBackend) validateMemberReauthorization(ctx context.Context, token string) error {
	state, err := b.readOwnerState(ctx)
	if err != nil || state == nil || stateRole(state, b.memberDID) == "" {
		return ErrAccess
	}
	invitation, acceptance, err := b.consent.ExistingAcceptedConsent(ctx)
	if err != nil || invitation.Token != token || acceptance.MemberDID != b.memberDID || acceptance.SpaceURI != b.spaceURI || intersectRole(acceptance.Role, stateRole(state, b.memberDID)) == "" {
		return ErrAccess
	}
	return b.memberACLAllows(ctx, b.memberDID, intersectRole(acceptance.Role, stateRole(state, b.memberDID)))
}

func (b *CanonicalBackend) memberACLAllows(ctx context.Context, did, role string) error {
	members, err := b.membership.Inspect(ctx)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
			return RequireAuthorization("owner-membership")
		}
		return ErrUnavailable
	}
	for _, member := range members {
		if member.DID == did && aclAllows(role, member.Read, member.Write) {
			return nil
		}
	}
	return ErrAccess
}

func (b *CanonicalBackend) Revoke(ctx context.Context, actor Actor, request RevokeRequest) (ShareResult, error) {
	if b != nil && b.memberDID == "" {
		return ShareResult{}, ErrUnsupported
	}
	if b == nil || !actor.Owner || actor.DID != b.ownerDID || !validRequestID(request.RequestID) || !validRecordID(request.BaseRevision) {
		return ShareResult{}, ErrAccess
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	state, err := b.readOwnerState(ctx)
	if err != nil {
		return ShareResult{}, err
	}
	if state == nil {
		return ShareResult{}, ErrConflict
	}
	if stateRole(state, b.memberDID) == "" {
		if request.BaseRevision != state.PolicyID() {
			_, committed, err := calendarstate.PrepareRemoval(state, request.BaseRevision, b.memberDID)
			if err != nil || !committed {
				return ShareResult{}, ErrConflict
			}
		}
		if err := b.removeMemberACL(ctx); err != nil {
			return ShareResult{}, err
		}
		if err := b.retireMemberSessions(ctx); err != nil {
			return ShareResult{}, ErrUnavailable
		}
		return ShareResult{Status: "revoked", Member: CalendarMember{DID: b.memberDID}, PolicyID: state.PolicyID(), RevisionID: state.Revision()}, nil
	}
	create, committed, err := calendarstate.PrepareRemoval(state, request.BaseRevision, b.memberDID)
	if err != nil {
		return ShareResult{}, mapStateError(err)
	}
	if err := b.removeMemberACL(ctx); err != nil {
		return ShareResult{}, err
	}
	if !committed {
		if _, err := b.owner.CreateBatch(ctx, []officialspaces.Create{create}); err != nil {
			if limited := repository.RateLimit(err); limited != nil {
				return ShareResult{}, limited
			}
			verified, readErr := b.readOwnerState(ctx)
			if limited := repository.RateLimit(readErr); limited != nil {
				return ShareResult{}, limited
			}
			if readErr != nil || verified == nil || verified.PolicyID() != create.RKey || stateRole(verified, b.memberDID) != "" {
				return ShareResult{}, ErrUnavailable
			}
		}
	}
	verified, err := b.readOwnerState(ctx)
	if limited := repository.RateLimit(err); limited != nil {
		return ShareResult{}, limited
	}
	if err != nil || verified == nil || verified.PolicyID() != create.RKey || stateRole(verified, b.memberDID) != "" {
		return ShareResult{}, ErrUnavailable
	}
	if err := b.retireMemberSessions(ctx); err != nil {
		return ShareResult{}, ErrUnavailable
	}
	return ShareResult{Status: "revoked", Member: CalendarMember{DID: b.memberDID}, PolicyID: verified.PolicyID(), RevisionID: verified.Revision()}, nil
}

func (b *CanonicalBackend) removeMemberACL(ctx context.Context) error {
	if err := b.membership.Remove(ctx, b.memberDID); err == nil {
		return nil
	} else if limited := repository.RateLimit(err); limited != nil {
		return limited
	}
	members, err := b.membership.Inspect(ctx)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
			return RequireAuthorization("owner-membership")
		}
		return ErrUnavailable
	}
	for _, member := range members {
		if member.DID == b.memberDID && (member.Read || member.Write) {
			return ErrUnavailable
		}
	}
	return nil
}

func (b *CanonicalBackend) RSVP(ctx context.Context, actor Actor, eventID string, request RSVPRequest) (Event, error) {
	if request.Status != "accepted" && request.Status != "declined" && request.Status != "tentative" {
		return Event{}, ErrInvalid
	}
	patch := map[string]any{"participants": []any{map[string]any{"did": actor.DID, "status": request.Status}}}
	return b.mutate(ctx, actor, eventID, request.RequestID, request.BaseRevision, patch, request.RecurrenceID)
}

func (b *CanonicalBackend) Cancel(ctx context.Context, actor Actor, eventID string, request CancelRequest) (Event, error) {
	if !actor.Owner {
		return Event{}, ErrAccess
	}
	return b.mutate(ctx, actor, eventID, request.RequestID, request.BaseRevision, map[string]any{"status": "cancelled"}, nil)
}

func (b *CanonicalBackend) Rebuild(ctx context.Context, actor Actor) (RebuildResult, error) {
	var result RebuildResult
	err := b.withState(ctx, actor, func(operationCtx context.Context, state *calendarstate.State, role string) error {
		calendarDTO := Calendar{ID: b.calendarID, Name: b.calendarName(), Source: "atproto-space", MyRole: role, Members: []CalendarMember{}}
		calendarDTO.OfferRole = b.ownerOfferRole(actor)
		result = RebuildResult{ActorDID: actor.DID, OwnerDID: b.ownerDID, Calendar: calendarDTO, Events: []Event{}}
		if state != nil {
			calendarDTO.Initialized = true
			calendarDTO.RevisionID = revisionPointer(state.Revision())
			calendarDTO.PolicyID = state.PolicyID()
			members, err := b.currentMembers(operationCtx, state, actor, role)
			if err != nil {
				return err
			}
			calendarDTO.Members = members
			event, _, err := b.projectEvent(operationCtx, state, actor)
			if err != nil {
				return err
			}
			result.Events = []Event{event}
			result.RevisionID = revisionPointer(state.Revision())
			result.Initialized = true
			calendarDTO.MayUpdatePrivate = event.PersonalRevisionID != ""
			if event.PersonalRevisionID != "" {
				result.State = personalEventState(event)
			}
		}
		result.Calendar = calendarDTO
		return nil
	})
	return result, err
}

func (b *CanonicalBackend) ownerOfferRole(actor Actor) string {
	if actor.Owner && actor.DID == b.ownerDID {
		return b.offerRole
	}
	return ""
}

func (b *CanonicalBackend) calendarName() string {
	if b.memberDID == "" {
		return "My calendar"
	}
	return "Shared calendar"
}

func revisionPointer(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (b *CanonicalBackend) mutate(ctx context.Context, actor Actor, eventID, requestID, baseRevision string, patch map[string]any, recurrenceID *string) (Event, error) {
	if b == nil || b.ownerLock == nil || !validRequestID(requestID) || !validRecordID(baseRevision) || len(patch) == 0 {
		return Event{}, ErrInvalid
	}
	b.ownerLock.Lock()
	defer b.ownerLock.Unlock()
	var result Event
	err := b.withState(ctx, actor, func(operationCtx context.Context, state *calendarstate.State, role string) error {
		if state == nil {
			return ErrNotFound
		}
		currentEvent, err := decodeObject(state.Event())
		if err != nil {
			return ErrUnavailable
		}
		if currentEvent["id"] != eventID {
			return ErrNotFound
		}
		if !roleCanMutate(role) {
			return ErrAccess
		}
		// Ordinary edits never change a public source.
		_, changesSource := patch["publicSource"]
		if changesSource || state.PublicSource() != nil && !(actor.Owner && len(patch) == 1 && patch["status"] == "cancelled") {
			return ErrAccess
		}
		proposalID := proposalID(b.spaceURI, actor.DID, requestID)
		proposal := map[string]any{
			"id": proposalID, "eventId": eventID, "base": baseRevision,
			"policy": state.PolicyID(), "patch": patch, "author": actor.DID,
		}
		if recurrenceID != nil {
			proposal["recurrenceId"] = *recurrenceID
		}
		value, err := json.Marshal(map[string]any{"$type": calendar.ProposalCollectionFor(b.spaceURI), "payload": proposal})
		if err != nil || calendarstate.ValidateCreate(actor.DID, calendar.ProposalCollectionFor(b.spaceURI), proposalID, value) != nil {
			return ErrInvalid
		}
		accepted, ok := state.AcceptedProposal(proposalID)
		if ok {
			if !sameProposalRequest(accepted, proposal) {
				return ErrConflict
			}
			result, _, err = b.projectEvent(operationCtx, state, actor)
			return err
		}
		if !b.timestampedWrites && strings.HasPrefix(state.Revision(), "revision-v2-") {
			return ErrUnsupported
		}
		// Refuse a change that cannot be accepted, or that has no room, before
		// its proposal takes up space.
		preview, err := calendarstate.Preview(state, value, time.Now(), b.timestampedWrites)
		if err != nil {
			return mapStateError(err)
		}
		proposed := officialspaces.Create{Collection: calendar.ProposalCollectionFor(b.spaceURI), RKey: proposalID, Value: value}
		actorClient, ownerCreates := b.owner, []officialspaces.Create{proposed, preview}
		if !actor.Owner {
			actorClient, ownerCreates = b.member, []officialspaces.Create{preview}
		}
		if err := state.Room().Check(state, ownerCreates...); err != nil {
			return mapStateError(err)
		}
		proposalSource, err := actorClient.ReadSourceAuthenticatedRepository(operationCtx)
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		if err != nil && !errors.Is(err, officialspaces.ErrUnwrittenRepository) {
			return ErrUnavailable
		}
		if proposalSource != nil {
			existing, found, sourceErr := sourceRecord(proposalSource, calendar.ProposalCollectionFor(b.spaceURI), proposalID)
			if sourceErr != nil {
				return ErrUnavailable
			}
			if found && !bytes.Equal(existing, value) {
				return ErrConflict
			}
			if !found {
				if !actor.Owner {
					room, roomErr := calendarstate.RoomOf(proposalSource)
					if roomErr != nil {
						return ErrUnavailable
					}
					if err := room.Check(nil, proposed); err != nil {
						return mapStateError(err)
					}
				}
				proposalSource = nil
			}
		}
		if proposalSource == nil {
			if _, err := actorClient.CreateBatch(operationCtx, []officialspaces.Create{proposed}); err != nil {
				if limited := repository.RateLimit(err); limited != nil {
					return limited
				}
				proposalSource, err = actorClient.ReadSourceAuthenticatedRepository(operationCtx)
				if limited := repository.RateLimit(err); limited != nil {
					return limited
				}
				if err != nil {
					return ErrUnavailable
				}
				existing, found, sourceErr := sourceRecord(proposalSource, calendar.ProposalCollectionFor(b.spaceURI), proposalID)
				if sourceErr != nil || !found || !bytes.Equal(existing, value) {
					return ErrUnavailable
				}
			}
		}
		if proposalSource == nil || !hasSourceRecord(proposalSource, calendar.ProposalCollectionFor(b.spaceURI), proposalID, value) {
			proposalSource, err = actorClient.ReadSourceAuthenticatedRepository(operationCtx)
			if limited := repository.RateLimit(err); limited != nil {
				return limited
			}
			if err != nil || !hasSourceRecord(proposalSource, calendar.ProposalCollectionFor(b.spaceURI), proposalID, value) {
				return ErrUnavailable
			}
		}
		var revision officialspaces.Create
		if b.timestampedWrites {
			revision, err = calendarstate.AcceptAt(state, proposalSource, proposalID, time.Now())
		} else {
			revision, err = calendarstate.Accept(state, proposalSource, proposalID)
		}
		if err != nil {
			return mapStateError(err)
		}
		if _, err := b.owner.CreateBatch(operationCtx, []officialspaces.Create{revision}); err != nil {
			if limited := repository.RateLimit(err); limited != nil {
				return limited
			}
			verified, readErr := b.readOwnerState(operationCtx)
			if limited := repository.RateLimit(readErr); limited != nil {
				return limited
			}
			if readErr != nil {
				return ErrUnavailable
			}
			accepted, ok := verified.AcceptedProposal(proposalID)
			if !ok || !sameProposalRequest(accepted, proposal) {
				return ErrUnavailable
			}
			result, _, err = b.projectEvent(operationCtx, verified, actor)
			return err
		}
		verified, err := b.readOwnerState(operationCtx)
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		if err != nil {
			return ErrUnavailable
		}
		accepted, ok = verified.AcceptedProposal(proposalID)
		if !ok || !sameProposalRequest(accepted, proposal) {
			return ErrUnavailable
		}
		result, _, err = b.projectEvent(operationCtx, verified, actor)
		return err
	})
	return result, err
}

func (b *CanonicalBackend) withState(ctx context.Context, actor Actor, action func(context.Context, *calendarstate.State, string) error) error {
	if b == nil || action == nil || actor.DID == "" {
		return ErrInvalid
	}
	if actor.Owner {
		if actor.DID != b.ownerDID {
			return ErrAccess
		}
		state, err := b.readOwnerState(ctx)
		if err != nil {
			return err
		}
		return action(ctx, state, "owner")
	}
	if actor.DID != b.memberDID {
		return ErrAccess
	}
	state, err := b.readOwnerState(ctx)
	if err != nil {
		return err
	}
	if state == nil {
		return ErrAccess
	}
	if stateRole(state, actor.DID) == "" {
		invitation, err := b.consent.ExistingInvitationForPolicy(ctx, state.PolicyID())
		if err != nil {
			return ErrAccess
		}
		token := invitation.Token
		if b.consent.HasPendingConsentForPolicy(ctx, token, state.PolicyID()) {
			return RequireMemberCalendar(PendingCalendar{ID: b.calendarID, Name: "Shared calendar", Source: "atproto-space", PendingConsent: true})
		}
		return ErrAccess
	}
	invitation, err := b.consent.ExistingAcceptedInvitation(ctx)
	if err != nil {
		return ErrAccess
	}
	token := invitation.Token
	var actionErr error
	err = b.consent.WithOngoingMemberAuthorization(ctx, token, actor.DID, func(receipt calendarinvite.Acceptance, session *oauthclient.SessionDoer) error {
		if receipt.SpaceURI != b.spaceURI || receipt.MemberDID != actor.DID || (receipt.Role != "editor" && receipt.Role != "viewer") || session == nil {
			actionErr = ErrAccess
			return actionErr
		}
		operationCtx := WithMemberSession(ctx, session)
		state, err := b.readOwnerState(operationCtx)
		if err != nil {
			actionErr = err
			return actionErr
		}
		if state == nil {
			actionErr = ErrAccess
			return actionErr
		}
		currentRole := stateRole(state, actor.DID)
		role := intersectRole(receipt.Role, currentRole)
		if role == "" {
			actionErr = ErrAccess
			return actionErr
		}
		members, err := b.membership.Inspect(operationCtx)
		if err != nil {
			if limited := repository.RateLimit(err); limited != nil {
				actionErr = limited
				return actionErr
			}
			if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
				actionErr = RequireAuthorization("owner-membership")
			} else {
				actionErr = ErrUnavailable
			}
			return actionErr
		}
		active := false
		for _, member := range members {
			if member.DID == actor.DID && aclAllows(role, member.Read, member.Write) {
				active = true
			}
		}
		if !active {
			actionErr = ErrAccess
			return actionErr
		}
		if _, err := b.member.ReadSourceAuthenticatedRepository(operationCtx); err != nil && !errors.Is(err, officialspaces.ErrUnwrittenRepository) {
			if limited := repository.RateLimit(err); limited != nil {
				actionErr = limited
				return actionErr
			}
			if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
				actionErr = RequireAuthorization("member-calendar")
			} else {
				actionErr = ErrUnavailable
			}
			return actionErr
		}
		actionErr = action(operationCtx, state, role)
		return actionErr
	})
	if actionErr != nil {
		return actionErr
	}
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return limited
		}
		if errors.Is(err, calendarinvite.ErrAuthentication) {
			return RequireAuthorization("member-calendar")
		}
		if errors.Is(err, calendarinvite.ErrExpired) {
			return ErrAccess
		}
		if errors.Is(err, calendarinvite.ErrUnavailable) {
			return ErrUnavailable
		}
		return ErrAccess
	}
	return nil
}

func (b *CanonicalBackend) readOwnerState(ctx context.Context) (*calendarstate.State, error) {
	state, _, err := b.readOwner(ctx)
	return state, err
}

// readOwner also returns the room in the owner's repository, which a new event
// needs before it has a state of its own.
func (b *CanonicalBackend) readOwner(ctx context.Context) (*calendarstate.State, calendarstate.Room, error) {
	source, err := b.owner.ReadSourceAuthenticatedRepository(ctx)
	if limited := repository.RateLimit(err); limited != nil {
		return nil, calendarstate.Room{}, limited
	}
	if errors.Is(err, officialspaces.ErrUnwrittenRepository) {
		return nil, calendarstate.Room{}, nil
	}
	if err != nil {
		if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
			return nil, calendarstate.Room{}, RequireAuthorization("owner-data")
		}
		return nil, calendarstate.Room{}, ErrUnavailable
	}
	if source == nil || source.Target() != b.owner.Target() {
		return nil, calendarstate.Room{}, ErrUnavailable
	}
	records, err := source.LexRecords()
	if err != nil {
		return nil, calendarstate.Room{}, ErrUnavailable
	}
	if len(records) == 0 {
		return nil, calendarstate.Room{}, nil
	}
	if b.memberDID == "" {
		states, err := calendarstate.RecoverAccount(source)
		if err != nil {
			return nil, calendarstate.Room{}, ErrUnavailable
		}
		selected, _ := ctx.Value(accountEventKey{}).(string)
		for _, state := range states {
			event, err := decodeObject(state.Event())
			if err != nil {
				return nil, calendarstate.Room{}, ErrUnavailable
			}
			if event["id"] == selected {
				return state, state.Room(), nil
			}
		}
		if len(states) == 0 {
			return nil, calendarstate.Room{}, nil
		}
		return nil, states[0].Room(), nil
	}
	state, err := calendarstate.Recover(source)
	if err != nil {
		return nil, calendarstate.Room{}, ErrUnavailable
	}
	return state, state.Room(), nil
}

func stateRole(state *calendarstate.State, did string) string {
	for _, member := range state.Members() {
		if member.DID == did {
			return member.Role
		}
	}
	return ""
}

func intersectRole(consented, current string) string {
	if consented != "editor" && consented != "viewer" || current != "editor" && current != "viewer" {
		return ""
	}
	if consented == "viewer" || current == "viewer" {
		return "viewer"
	}
	return "editor"
}

func roleCanMutate(role string) bool {
	return role == "owner" || role == "editor"
}

func aclAllows(role string, read, write bool) bool {
	if role == "editor" {
		return read && write
	}
	return role == "viewer" && read
}

func (b *CanonicalBackend) currentMembers(ctx context.Context, state *calendarstate.State, actor Actor, role string) ([]CalendarMember, error) {
	if actor.DID == b.memberDID {
		if role == "editor" || role == "viewer" {
			return []CalendarMember{{DID: b.memberDID, Role: role, IsCurrentUser: true}}, nil
		}
		return []CalendarMember{}, nil
	}
	if state == nil || stateRole(state, b.memberDID) == "" {
		return []CalendarMember{}, nil
	}
	invitation, err := b.consent.ExistingAcceptedInvitation(ctx)
	if errors.Is(err, calendarinvite.ErrNotIssued) {
		return []CalendarMember{}, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	token := invitation.Token
	var acceptance calendarinvite.Acceptance
	err = b.consent.WithOngoingMemberAuthorization(ctx, token, b.memberDID, func(receipt calendarinvite.Acceptance, _ *oauthclient.SessionDoer) error {
		acceptance = receipt
		return nil
	})
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return nil, limited
		}
		if errors.Is(err, calendarinvite.ErrUnavailable) {
			return nil, ErrUnavailable
		}
		return []CalendarMember{}, nil
	}
	if acceptance.SpaceURI != b.spaceURI || acceptance.MemberDID != b.memberDID {
		return []CalendarMember{}, nil
	}
	role = intersectRole(acceptance.Role, stateRole(state, b.memberDID))
	if role == "" {
		return []CalendarMember{}, nil
	}
	members, err := b.membership.Inspect(ctx)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return nil, limited
		}
		if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
			return nil, RequireAuthorization("owner-membership")
		}
		return nil, ErrUnavailable
	}
	for _, member := range members {
		if member.DID == b.memberDID && aclAllows(role, member.Read, member.Write) {
			return []CalendarMember{{DID: b.memberDID, Role: role, IsCurrentUser: actor.DID == b.memberDID}}, nil
		}
	}
	return []CalendarMember{}, nil
}

func proposalID(spaceURI, author, requestID string) string {
	value := sha256.Sum256([]byte(spaceURI + "\x00" + author + "\x00" + requestID))
	return "proposal-" + hex.EncodeToString(value[:])
}

func validRequestID(value string) bool {
	if len(value) < 16 || len(value) > 256 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func validRecordID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || i > 0 && strings.ContainsRune("._~-", r)) {
			return false
		}
	}
	return true
}

func sameProposalRequest(raw json.RawMessage, expected map[string]any) bool {
	got, err := decodeObject(raw)
	if err != nil {
		return false
	}
	for _, key := range []string{"id", "eventId", "base", "author", "patch", "recurrenceId"} {
		if !equalJSON(got[key], expected[key]) {
			return false
		}
	}
	return true
}

func equalJSON(a, b any) bool {
	left, errLeft := json.Marshal(a)
	right, errRight := json.Marshal(b)
	return errLeft == nil && errRight == nil && bytes.Equal(left, right)
}

func sourceRecord(source *officialspaces.SourceAuthenticatedRepository, collection, rkey string) (json.RawMessage, bool, error) {
	if source == nil || source.ValidateSeal() != nil {
		return nil, false, ErrUnavailable
	}
	records, err := source.LexRecords()
	if err != nil {
		return nil, false, ErrUnavailable
	}
	for _, record := range records {
		if record.Collection == collection && record.RKey == rkey {
			return append(json.RawMessage(nil), record.Value...), true, nil
		}
	}
	return nil, false, nil
}

func hasSourceRecord(source *officialspaces.SourceAuthenticatedRepository, collection, rkey string, expected []byte) bool {
	got, found, err := sourceRecord(source, collection, rkey)
	return err == nil && found && bytes.Equal(got, expected)
}

func mapStateError(err error) error {
	switch {
	case errors.Is(err, calendarstate.ErrAccess):
		return ErrAccess
	case errors.Is(err, calendarstate.ErrConflict), errors.Is(err, calendarstate.ErrCancelled), errors.Is(err, calendarstate.ErrIdentity):
		return ErrConflict
	case errors.Is(err, calendarstate.ErrFull):
		return ErrFull
	case errors.Is(err, calendarstate.ErrInvalid):
		return ErrInvalid
	default:
		return ErrUnavailable
	}
}

func decodeObject(value json.RawMessage) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var result map[string]any
	if err := decoder.Decode(&result); err != nil || result == nil {
		return nil, ErrInvalid
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	return result, nil
}

func eventFromState(state *calendarstate.State, actor Actor, owner, calendarID string) (Event, error) {
	return eventFromRecord(state.Event(), state.Revision(), actor, owner, calendarID)
}

func eventFromRecord(record json.RawMessage, revision string, actor Actor, owner, calendarID string) (Event, error) {
	value, err := decodeObject(record)
	if err != nil {
		return Event{}, ErrUnavailable
	}
	participants, err := apiParticipants(value, actor)
	if err != nil {
		return Event{}, err
	}
	result := Event{
		ActorDID: actor.DID, OwnerDID: owner, ID: stringField(value, "id"), CalendarID: calendarID,
		UID: stringField(value, "uid"), Title: stringField(value, "title"), Description: stringField(value, "description"),
		Start: stringField(value, "start"), Duration: stringField(value, "duration"),
		Status: stringField(value, "status"), Participants: participants, RevisionID: revision,
	}
	if zone, ok := value["timeZone"].(string); ok {
		result.TimeZone = &zone
	}
	result.ShowWithoutTime, _ = value["showWithoutTime"].(bool)
	if stored, exists := value["location"]; exists {
		location, err := calendar.ParseLocation(stored)
		if err != nil {
			return Event{}, ErrUnavailable
		}
		result.Location = &location
	}
	if rules, ok := value["recurrenceRules"].([]any); ok {
		result.RecurrenceRules = make([]map[string]any, 0, len(rules))
		for _, rule := range rules {
			mapped, ok := rule.(map[string]any)
			if !ok {
				return Event{}, ErrUnavailable
			}
			result.RecurrenceRules = append(result.RecurrenceRules, mapped)
		}
	}
	if overrides, ok := value["recurrenceOverrides"].(map[string]any); ok {
		result.RecurrenceOverrides, err = apiOverrides(overrides, actor)
		if err != nil {
			return Event{}, err
		}
	}
	if result.ID == "" || result.CalendarID == "" || result.RevisionID == "" {
		return Event{}, ErrUnavailable
	}
	return result, nil
}

func stringField(value map[string]any, key string) string {
	result, _ := value[key].(string)
	return result
}

func eventInRange(raw json.RawMessage, after, before time.Time) bool {
	if after.IsZero() && before.IsZero() {
		return true
	}
	value, err := decodeObject(raw)
	if err != nil {
		return false
	}
	if rules, ok := value["recurrenceRules"].([]any); ok && len(rules) > 0 {
		return true
	}
	if overrides, ok := value["recurrenceOverrides"].(map[string]any); ok && len(overrides) > 0 {
		return true
	}
	start := stringField(value, "start")
	location := time.UTC
	if zone, ok := value["timeZone"].(string); ok {
		location, err = time.LoadLocation(zone)
		if err != nil {
			return false
		}
	} else {
		// The range is in UTC and a floating event follows the viewer's zone.
		if !after.IsZero() {
			after = after.Add(-14 * time.Hour)
		}
		if !before.IsZero() {
			before = before.Add(14 * time.Hour)
		}
	}
	const layout = "2006-01-02T15:04:05"
	wall, err := time.Parse(layout, start)
	if err != nil {
		return false
	}
	days, elapsed, ok := eventDuration(stringField(value, "duration"))
	if !ok {
		return false
	}
	startAt := calendarWallTime(wall, location)
	endAt := calendarWallTime(wall.AddDate(0, 0, days), location).Add(elapsed)
	if endAt.Equal(startAt) {
		return (after.IsZero() || !startAt.Before(after)) && (before.IsZero() || startAt.Before(before))
	}
	return (after.IsZero() || endAt.After(after)) && (before.IsZero() || startAt.Before(before))
}

// A skipped or repeated wall time uses the offset before the transition.
func calendarWallTime(wall time.Time, location *time.Location) time.Time {
	instant := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), 0, location)
	start, end := instant.ZoneBounds()
	for _, transition := range []time.Time{start, end} {
		if transition.IsZero() {
			continue
		}
		_, before := transition.Add(-time.Second).In(location).Zone()
		_, after := transition.In(location).Zone()
		lower := transition.UTC().Add(time.Duration(before) * time.Second)
		upper := transition.UTC().Add(time.Duration(after) * time.Second)
		if lower.After(upper) {
			lower, upper = upper, lower
		}
		if !wall.Before(lower) && wall.Before(upper) {
			return wall.Add(-time.Duration(before) * time.Second).In(location)
		}
	}
	return instant
}

var eventDurationPattern = regexp.MustCompile(`^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)

func eventDuration(value string) (int, time.Duration, bool) {
	parts := eventDurationPattern.FindStringSubmatch(value)
	if parts == nil || value == "P" || strings.HasSuffix(value, "T") {
		return 0, 0, false
	}
	var days, seconds int64
	for i, multiplier := range []int64{86400, 3600, 60, 1} {
		if parts[i+1] == "" {
			continue
		}
		n, err := strconv.ParseInt(parts[i+1], 10, 64)
		if err != nil || n > 366*86400/multiplier {
			return 0, 0, false
		}
		if i == 0 {
			days = n
		} else {
			seconds += n * multiplier
		}
	}
	return int(days), time.Duration(seconds) * time.Second, days*86400+seconds <= 366*86400
}

var _ Backend = (*CanonicalBackend)(nil)

func (b *CanonicalBackend) String() string {
	if b == nil {
		return "calendarapi.CanonicalBackend(nil)"
	}
	return fmt.Sprintf("calendarapi.CanonicalBackend(%s)", b.calendarID)
}
