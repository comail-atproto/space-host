package officialspaces

import (
	"context"
	"encoding/json"

	"github.com/comail-atproto/space-host/internal/repository"
)

const CalendarPersonalPinnedEpoch = "spaces-alpha-20261001-calendar-personal-prototype-v1"
const CalendarPersonalSourcesPinnedEpoch = "spaces-alpha-20261009-calendar-personal-sources-prototype-v1"

// CalendarPersonalClient keeps private property records out of shared calendar
// and mailbox repositories. Only the actor's own repository is supported.
type CalendarPersonalClient struct{ client *Client }

func NewCalendarPersonal(config Config, writer WriterSource, reader CredentialSource) (*CalendarPersonalClient, error) {
	if config.SpaceAuthorityDID != config.RepoDID {
		return nil, repository.ErrTarget
	}
	validate := config.ApplicationRecordValidator
	if validate == nil {
		return nil, repository.ErrTarget
	}
	config.ApplicationRecordValidator = func(repo, collection, rkey string, value json.RawMessage) error {
		if collection != CalendarSpaceTypeForEpoch(config.Epoch)+".properties" {
			return repository.ErrTarget
		}
		return validate(repo, collection, rkey, value)
	}
	if config.Epoch != CalendarPersonalPinnedEpoch && config.Epoch != CalendarPersonalCanonicalEpoch {
		return nil, repository.ErrTarget
	}
	c, err := newClient(config, writer, reader, config.Epoch)
	if err != nil {
		return nil, err
	}
	return &CalendarPersonalClient{client: c}, nil
}

func (c *CalendarPersonalClient) Target() Target { return c.client.Target() }
func (c *CalendarPersonalClient) ValidateApplicationCreate(create Create) error {
	return c.client.ValidateApplicationCreate(create)
}
func (c *CalendarPersonalClient) CreateBatch(ctx context.Context, creates []Create) ([]CreateResult, error) {
	return c.client.CreateBatch(ctx, creates)
}
func (c *CalendarPersonalClient) ReadSourceAuthenticatedRepository(ctx context.Context) (*SourceAuthenticatedRepository, error) {
	return c.client.ReadSourceAuthenticatedRepository(ctx)
}
func (c *CalendarPersonalClient) ReadSourceAuthenticatedRecords(ctx context.Context) (Target, []SourceAuthenticatedRecord, error) {
	return c.client.ReadSourceAuthenticatedRecords(ctx)
}

// CalendarPersonalSourcesClient writes only source-preference records in the
// same actor-owned personal Space. Its OAuth profile is distinct from the
// older reminder-property profile.
type CalendarPersonalSourcesClient struct{ client *Client }

func NewCalendarPersonalSources(config Config, writer WriterSource, reader CredentialSource) (*CalendarPersonalSourcesClient, error) {
	if config.SpaceAuthorityDID != config.RepoDID {
		return nil, repository.ErrTarget
	}
	validate := config.ApplicationRecordValidator
	if validate == nil {
		return nil, repository.ErrTarget
	}
	config.ApplicationRecordValidator = func(repo, collection, rkey string, value json.RawMessage) error {
		if collection != CalendarSpaceTypeForEpoch(config.Epoch)+".sources" {
			return repository.ErrTarget
		}
		return validate(repo, collection, rkey, value)
	}
	if config.Epoch != CalendarPersonalSourcesPinnedEpoch && config.Epoch != CalendarPersonalSourcesCanonicalEpoch {
		return nil, repository.ErrTarget
	}
	c, err := newClient(config, writer, reader, config.Epoch)
	if err != nil {
		return nil, err
	}
	return &CalendarPersonalSourcesClient{client: c}, nil
}

func (c *CalendarPersonalSourcesClient) Target() Target { return c.client.Target() }
func (c *CalendarPersonalSourcesClient) ValidateApplicationCreate(create Create) error {
	return c.client.ValidateApplicationCreate(create)
}
func (c *CalendarPersonalSourcesClient) CreateBatch(ctx context.Context, creates []Create) ([]CreateResult, error) {
	return c.client.CreateBatch(ctx, creates)
}
func (c *CalendarPersonalSourcesClient) ReadSourceAuthenticatedRepository(ctx context.Context) (*SourceAuthenticatedRepository, error) {
	return c.client.ReadSourceAuthenticatedRepository(ctx)
}
func (c *CalendarPersonalSourcesClient) ReadSourceAuthenticatedRecords(ctx context.Context) (Target, []SourceAuthenticatedRecord, error) {
	return c.client.ReadSourceAuthenticatedRecords(ctx)
}
