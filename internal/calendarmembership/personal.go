package calendarmembership

import (
	"context"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

// PersonalInspector exposes no ACL mutation. Verify performs fresh bounded
// inspection; it cannot lock provider policy against concurrent owner changes.
type PersonalInspector struct {
	client       *Client
	requireOwner bool
}

func NewPersonal(cfg Config, actor string, doer Doer) (*PersonalInspector, error) {
	owner, err := calendar.ParsePersonalSpaceURI(cfg.SpaceURI)
	if err != nil || owner != actor || !officialspaces.ValidPersonalTarget(officialspaces.Target{SpaceURI: cfg.SpaceURI, Epoch: cfg.Epoch}) || doer == nil {
		return nil, repository.ErrTarget
	}
	client, err := newClient(cfg, owner, doer)
	if err != nil {
		return nil, err
	}
	return &PersonalInspector{client: client}, nil
}

// NewContactsPersonal inspects the actor-only ACL of the separate contacts
// Space profile. It does not change calendar or mailbox credential grants.
func NewContactsPersonal(cfg Config, actor string, doer Doer) (*PersonalInspector, error) {
	owner, err := contacts.ParseSpaceURI(cfg.SpaceURI)
	if err != nil || owner != actor || !contacts.ValidProfile(cfg.SpaceURI, cfg.Epoch) || doer == nil {
		return nil, repository.ErrTarget
	}
	client, err := newClient(cfg, owner, doer)
	if err != nil {
		return nil, err
	}
	return &PersonalInspector{client: client, requireOwner: true}, nil
}

func (p *PersonalInspector) Verify(ctx context.Context) error {
	if p == nil || p.client == nil {
		return repository.ErrTarget
	}
	members, err := p.client.Inspect(ctx)
	if err != nil {
		return err
	}
	for _, member := range members {
		if member.DID != p.client.owner {
			return repository.ErrUnauthorized
		}
		if p.requireOwner && (!member.Read || !member.Write) {
			return repository.ErrUnauthorized
		}
	}
	// The authority owner is implicit in memberspace and cannot lock itself
	// out. An empty member list is private; any foreign member still denies it.
	return nil
}

func (p *PersonalInspector) Target() officialspaces.Target {
	if p == nil || p.client == nil {
		return officialspaces.Target{}
	}
	return p.client.Target()
}
