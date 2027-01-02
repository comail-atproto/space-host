package contactapi

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/contactstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

var (
	ErrAuthorizationRequired = errors.New("contactapi: consent required")
	ErrAccess                = errors.New("contactapi: actor access denied")
	ErrUnavailable           = errors.New("contactapi: contact authority unavailable")
)

// PersonalAccess must inspect the configured Space ACL with fresh owner
// credentials. It cannot be satisfied by browser-supplied actor or Space data.
type PersonalAccess interface {
	Target() officialspaces.Target
	Verify(context.Context) error
}

type PersonalContacts struct {
	actor  string
	client *officialspaces.ContactsClient
	access PersonalAccess
	mu     *sync.Mutex
}

var personalLocks sync.Map

func NewPersonal(actor string, client *officialspaces.ContactsClient, access PersonalAccess) (*PersonalContacts, error) {
	if client == nil || access == nil {
		return nil, ErrAccess
	}
	target := client.Target()
	owner, err := contacts.ParseSpaceURI(target.SpaceURI)
	if err != nil || owner != actor || target.RepoDID != actor || !contacts.ValidProfile(target.SpaceURI, target.Epoch) || access.Target() != target {
		return nil, ErrAccess
	}
	lock, _ := personalLocks.LoadOrStore(target.SpaceURI, &sync.Mutex{})
	return &PersonalContacts{actor: actor, client: client, access: access, mu: lock.(*sync.Mutex)}, nil
}

func (p *PersonalContacts) OwnerDID() string {
	if p == nil {
		return ""
	}
	return p.actor
}

func (p *PersonalContacts) Target() officialspaces.Target {
	if p == nil || p.client == nil {
		return officialspaces.Target{}
	}
	return p.client.Target()
}

func (p *PersonalContacts) ReadSnapshot(ctx context.Context) (BookSnapshot, error) {
	state, err := p.Read(ctx)
	if err != nil {
		return BookSnapshot{}, err
	}
	return BookSnapshot{State: state.Revision(), Contacts: state.List()}, nil
}

func (p *PersonalContacts) ApplySnapshot(ctx context.Context, request contactstate.ContactRequest) (BookSnapshot, error) {
	state, err := p.Apply(ctx, request)
	if err != nil {
		return BookSnapshot{}, err
	}
	return BookSnapshot{State: state.Revision(), Contacts: state.List()}, nil
}

func (p *PersonalContacts) Read(ctx context.Context) (*contactstate.State, error) {
	if p == nil {
		return nil, ErrAccess
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	state, _, err := p.read(ctx)
	return state, err
}

func (p *PersonalContacts) Apply(ctx context.Context, request contactstate.ContactRequest) (*contactstate.State, error) {
	if p == nil {
		return nil, ErrAccess
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	current, source, err := p.read(ctx)
	if err != nil {
		return nil, err
	}
	creates, err := current.Prepare(p.actor, request, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if containsAll(source, creates) {
		return current, nil
	}
	// The provider response can be lost; only the independent recovery below
	// decides success. A PDS that refuses for its rate limit has saved nothing.
	_, writeErr := p.client.CreateBatch(ctx, creates)
	if limited := repository.RateLimit(writeErr); limited != nil {
		return nil, limited
	}
	verified, source, err := p.read(ctx)
	if err != nil {
		return nil, err
	}
	accepted, err := verified.Prepare(p.actor, request, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if !containsAll(source, accepted) {
		return nil, ErrUnavailable
	}
	return verified, nil
}

func (p *PersonalContacts) read(ctx context.Context) (*contactstate.State, *officialspaces.SourceAuthenticatedRepository, error) {
	if err := p.access.Verify(ctx); err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return nil, nil, limited
		}
		if errors.Is(err, ErrAuthorizationRequired) {
			return nil, nil, ErrAuthorizationRequired
		}
		return nil, nil, ErrAccess
	}
	source, err := p.client.ReadSourceAuthenticatedRepository(ctx)
	if limited := repository.RateLimit(err); limited != nil {
		return nil, nil, limited
	}
	var state *contactstate.State
	if errors.Is(err, officialspaces.ErrUnwrittenRepository) {
		empty, emptyErr := p.client.ReadEmptySource(ctx)
		if emptyErr != nil {
			if limited := repository.RateLimit(emptyErr); limited != nil {
				return nil, nil, limited
			}
			return nil, nil, ErrUnavailable
		}
		state, err = contactstate.Begin(empty, p.actor)
	} else if err == nil {
		state, err = contactstate.Recover(source, p.actor)
	} else {
		return nil, nil, ErrUnavailable
	}
	if err != nil {
		if errors.Is(err, contactstate.ErrAccess) {
			return nil, nil, ErrAccess
		}
		return nil, nil, ErrUnavailable
	}
	if err := p.access.Verify(ctx); err != nil {
		if limited := repository.RateLimit(err); limited != nil {
			return nil, nil, limited
		}
		if errors.Is(err, ErrAuthorizationRequired) {
			return nil, nil, ErrAuthorizationRequired
		}
		return nil, nil, ErrAccess
	}
	return state, source, nil
}

func containsAll(source *officialspaces.SourceAuthenticatedRepository, creates []officialspaces.Create) bool {
	if source == nil {
		return len(creates) == 0
	}
	records, err := source.LexRecords()
	if err != nil {
		return false
	}
	for _, create := range creates {
		found := false
		for _, record := range records {
			if record.Collection == create.Collection && record.RKey == create.RKey && string(record.Value) == string(create.Value) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
