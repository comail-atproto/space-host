// Package calendaradmission connects persisted consent, provider ACLs, and the
// canonical owner policy. HTTP handlers require explicit broker composition;
// this package starts no background work.
package calendaradmission

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarmembership"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

var ErrConflict = errors.New("calendaradmission: current policy or provider membership differs from acceptance")
var ErrUnavailable = errors.New("calendaradmission: admission could not be confirmed")

type Result struct{ PolicyID string }

func (Result) String() string     { return "calendaradmission.Result(redacted)" }
func (r Result) GoString() string { return r.String() }

type consentRuntime interface {
	SpaceURI() string
	WithAcceptedAuthorization(context.Context, string, func(calendarinvite.Acceptance) error) error
}
type membershipPlan struct {
	create    officialspaces.Create
	committed bool
}
type ownerRuntime interface {
	prepare(context.Context, calendarinvite.Acceptance) (membershipPlan, error)
	commit(context.Context, officialspaces.Create) error
}
type providerRuntime interface {
	Grant(context.Context, string) error
	Inspect(context.Context) ([]calendarmembership.Member, error)
}

// Installer serializes its own admission calls. The owner service must serialize
// all other policy/ACL writers too: the pinned provider has no compare-and-swap.
// Provider access can succeed before policy publication fails. Errors must be
// reconciled by inspection; this component never removes access as a rollback.
type Installer struct {
	consent  consentRuntime
	owner    ownerRuntime
	provider providerRuntime
	target   officialspaces.Target
	mu       sync.Mutex
}

func New(consent *calendarinvite.Coordinator, owner *officialspaces.CalendarClient, provider *calendarmembership.Client) (*Installer, error) {
	if consent == nil || owner == nil || provider == nil || provider.Target() != owner.Target() {
		return nil, ErrConflict
	}
	return newInstaller(consent, calendarOwner{owner}, provider, owner.Target())
}
func newInstaller(consent consentRuntime, owner ownerRuntime, provider providerRuntime, target officialspaces.Target) (*Installer, error) {
	authority, err := calendar.ParseSpaceURI(target.SpaceURI)
	if err != nil || authority != target.RepoDID || !officialspaces.ValidCalendarTarget(target) || consent == nil || owner == nil || provider == nil || consent.SpaceURI() != target.SpaceURI {
		return nil, ErrConflict
	}
	return &Installer{consent: consent, owner: owner, provider: provider, target: target}, nil
}

// Install succeeds after the published policy and the provider both
// confirm access. A retry uses the published policy to decide whether
// to skip granting provider access.
func (i *Installer) Install(ctx context.Context, token string) (Result, error) {
	if i == nil {
		return Result{}, ErrUnavailable
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	var result Result
	err := i.consent.WithAcceptedAuthorization(ctx, token, func(receipt calendarinvite.Acceptance) error {
		if receipt.SpaceURI != i.target.SpaceURI || receipt.MemberDID == i.target.RepoDID || (receipt.Role != "editor" && receipt.Role != "viewer") {
			return ErrConflict
		}
		plan, err := i.owner.prepare(ctx, receipt)
		if err != nil {
			return preparationError(err)
		}
		if !plan.committed {
			if err := i.provider.Grant(ctx, receipt.MemberDID); err != nil {
				if limited := repository.RateLimit(err); limited != nil {
					return limited
				}
				return ErrUnavailable
			}
			current, err := i.owner.prepare(ctx, receipt)
			if err != nil {
				return preparationError(err)
			}
			if !samePlan(plan, current) {
				return ErrConflict
			}
			if !current.committed {
				if err := i.owner.commit(ctx, plan.create); err != nil {
					if limited := repository.RateLimit(err); limited != nil {
						return limited
					}
					return ErrUnavailable
				}
			}
		}
		verified, err := i.owner.prepare(ctx, receipt)
		if err != nil {
			return preparationError(err)
		}
		if !verified.committed || !samePlan(plan, verified) {
			return ErrConflict
		}
		members, err := i.provider.Inspect(ctx)
		if err != nil {
			if limited := repository.RateLimit(err); limited != nil {
				return limited
			}
			return ErrUnavailable
		}
		found := false
		for _, m := range members {
			if m.DID == receipt.MemberDID && m.Read && m.Write {
				found = true
			}
		}
		if !found {
			return ErrConflict
		}
		result = Result{PolicyID: verified.create.RKey}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}
func samePlan(a, b membershipPlan) bool {
	return a.create.Collection == b.create.Collection && a.create.RKey == b.create.RKey && bytes.Equal(a.create.Value, b.create.Value)
}
func preparationError(err error) error {
	if limited := repository.RateLimit(err); limited != nil {
		return limited
	}
	if errors.Is(err, calendarstate.ErrConflict) || errors.Is(err, ErrConflict) {
		return ErrConflict
	}
	return ErrUnavailable
}

type calendarOwner struct {
	client *officialspaces.CalendarClient
}

func (o calendarOwner) prepare(ctx context.Context, receipt calendarinvite.Acceptance) (membershipPlan, error) {
	source, err := o.client.ReadSourceAuthenticatedRepository(ctx)
	if err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return membershipPlan{}, limited
		}
		return membershipPlan{}, ErrUnavailable
	}
	if source == nil || source.Target() != o.client.Target() {
		return membershipPlan{}, ErrConflict
	}
	state, err := calendarstate.Recover(source)
	if err != nil {
		return membershipPlan{}, ErrUnavailable
	}
	create, committed, err := calendarstate.PrepareMembership(state, receipt.PolicyID, receipt.MemberDID, receipt.Role)
	return membershipPlan{create: create, committed: committed}, err
}
func (o calendarOwner) commit(ctx context.Context, create officialspaces.Create) error {
	_, err := o.client.CreateBatch(ctx, []officialspaces.Create{create})
	return err
}
