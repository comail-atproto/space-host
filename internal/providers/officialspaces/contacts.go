package officialspaces

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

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
	return c.client.ReadSourceAuthenticatedRepository(ctx)
}
func (c *ContactsClient) ReadSourceAuthenticatedRecords(ctx context.Context) (Target, []SourceAuthenticatedRecord, error) {
	return c.client.ReadSourceAuthenticatedRecords(ctx)
}

// ReadEmptySource proves that both private history collections are empty
// between stable unwritten-commit checks under one authenticated reader.
func (c *ContactsClient) ReadEmptySource(ctx context.Context) (*EmptyPersonalSource, error) {
	if c == nil || c.client == nil || !contacts.ValidProfile(c.client.target.SpaceURI, c.client.target.Epoch) {
		return nil, ErrSnapshotVerification
	}
	client := c.client
	unwritten := func(reader ScopedDoer) error {
		_, err := client.readSourceCommit(ctx, reader)
		if providerErrorIs(err, http.StatusBadRequest, "RepoNotFound") || providerErrorIs(err, http.StatusNotFound, "RepoNotFound") {
			return nil
		}
		if err == nil {
			return ErrSourceChanged
		}
		return err
	}
	if err := client.validateRepoSourceOrigin(ctx); err != nil {
		return nil, normalizeSnapshotError(err)
	}
	err := client.withReader(ctx, func(reader ScopedDoer) error {
		if err := unwritten(reader); err != nil {
			return err
		}
		for _, collection := range []string{contacts.ContactCollection, contacts.OperationCollection} {
			query := targetQuery(client.target)
			query.Set("collection", collection)
			query.Set("limit", "1")
			response, err := client.request(ctx, reader, http.MethodGet, listRecordsEndpoint, query, nil, "", "application/json")
			if err != nil {
				return err
			}
			if response.StatusCode != http.StatusOK {
				err := decodeProviderError(response)
				response.Body.Close()
				return err
			}
			encoded, err := io.ReadAll(io.LimitReader(response.Body, 4097))
			response.Body.Close()
			if err != nil || len(encoded) > 4096 {
				return ErrSnapshotVerification
			}
			object, err := discoveryObject(encoded, "records", "cursor")
			if err != nil {
				return ErrSnapshotVerification
			}
			var records []json.RawMessage
			if json.Unmarshal(object["records"], &records) != nil || records == nil || len(records) != 0 {
				return ErrSnapshotVerification
			}
			if _, exists := object["cursor"]; exists {
				return ErrSnapshotVerification
			}
		}
		return unwritten(reader)
	})
	if err != nil {
		return nil, normalizeSnapshotError(err)
	}
	source := &EmptyPersonalSource{target: client.target}
	source.seal = source.sourceSeal()
	return source, nil
}
