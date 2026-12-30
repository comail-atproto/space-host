package officialspaces

import (
	"context"
	"encoding/json"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/repository"
)

// ContactsClient provides create-only contact history writes and authenticated
// full-repository recovery for one configured actor-owned Space.
type ContactsClient struct{ client *Client }

func NewContacts(config Config, writer WriterSource, reader CredentialSource) (*ContactsClient, error) {
	if config.SpaceAuthorityDID != config.RepoDID || config.ApplicationRecordValidator == nil {
		return nil, repository.ErrTarget
	}
	validate := config.ApplicationRecordValidator
	config.ApplicationRecordValidator = func(repoDID, collection, rkey string, value json.RawMessage) error {
		if !contacts.AllowedCollection(collection) {
			return repository.ErrTarget
		}
		return validate(repoDID, collection, rkey, value)
	}
	if config.Epoch != contacts.PinnedEpoch {
		return nil, repository.ErrTarget
	}
	client, err := newClient(config, writer, reader, config.Epoch)
	if err != nil {
		return nil, err
	}
	return &ContactsClient{client: client}, nil
}

func (c *ContactsClient) Target() Target { return c.client.Target() }
func (c *ContactsClient) TransportID() string {
	return "official-spaces-personal-contacts-transport@" + c.client.target.Epoch
}
func (c *ContactsClient) ValidateApplicationCreate(create Create) error {
	return c.client.ValidateApplicationCreate(create)
}
func (c *ContactsClient) CreateBatch(ctx context.Context, creates []Create) ([]CreateResult, error) {
	return c.client.CreateBatch(ctx, creates)
}
func (c *ContactsClient) ReadSourceAuthenticatedRepository(ctx context.Context) (*SourceAuthenticatedRepository, error) {
	return c.client.ReadGroupwareSourceRepository(ctx)
}
func (c *ContactsClient) ReadSourceAuthenticatedRecords(ctx context.Context) (Target, []SourceAuthenticatedRecord, error) {
	return c.client.ReadGroupwareSourceRecords(ctx)
}

// ReadEmptySource proves that both private history collections are empty
// between stable unwritten-commit checks under one authenticated reader.
func (c *ContactsClient) ReadEmptySource(ctx context.Context) (*EmptyPersonalSource, error) {
	if c == nil || c.client == nil || !contacts.ValidProfile(c.client.target.SpaceURI, c.client.target.Epoch) {
		return nil, ErrSnapshotVerification
	}
	if err := c.client.checkUnwritten(ctx, contacts.ContactCollection, contacts.OperationCollection); err != nil {
		return nil, normalizeSnapshotError(err)
	}
	source := &EmptyPersonalSource{target: c.client.target}
	source.seal = source.sourceSeal()
	return source, nil
}
