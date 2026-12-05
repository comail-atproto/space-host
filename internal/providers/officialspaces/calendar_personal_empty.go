package officialspaces

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
)

// EmptyPersonalSource proves a positive empty inventory between two exact
// unwritten-commit responses under one authenticated private reader. There is
// no signed commit yet, and this capability does not lock out concurrent writers.
type EmptyPersonalSource struct {
	target Target
	seal   [sha256.Size]byte
}

func (s *EmptyPersonalSource) String() string   { return "officialspaces.EmptyPersonalSource(redacted)" }
func (s *EmptyPersonalSource) GoString() string { return s.String() }
func (s *EmptyPersonalSource) Target() Target {
	if s.ValidateSeal() != nil {
		return Target{}
	}
	return s.target
}

func (s *EmptyPersonalSource) ValidateSeal() error {
	if s == nil {
		return ErrSnapshotVerification
	}
	var actor string
	var err error
	contactsTarget := contacts.ValidProfile(s.target.SpaceURI, s.target.Epoch)
	if contactsTarget {
		actor, err = contacts.ParseSpaceURI(s.target.SpaceURI)
	} else {
		actor, err = calendar.ParsePersonalSpaceURI(s.target.SpaceURI)
	}
	if err != nil || actor != s.target.RepoDID || (!contactsTarget && !ValidPersonalTarget(s.target)) || s.target.Origin == "" || s.seal != s.sourceSeal() {
		return ErrSnapshotVerification
	}
	return nil
}

func (s *EmptyPersonalSource) sourceSeal() [sha256.Size]byte {
	hash := sha256.New()
	for _, value := range []string{"comail-calendar-personal-empty-source-v1", s.target.Origin, s.target.SpaceURI, s.target.RepoDID, s.target.Epoch} {
		writeSnapshotField(hash, value)
	}
	var seal [sha256.Size]byte
	copy(seal[:], hash.Sum(nil))
	return seal
}

func (c *CalendarPersonalSourcesClient) ReadEmptySourcePreferences(ctx context.Context) (*EmptyPersonalSource, error) {
	if c == nil || c.client == nil || c.client.target.Epoch != PersonalEpochForSpace(c.client.target.SpaceURI, true) || !ValidPersonalTarget(c.client.target) {
		return nil, ErrSnapshotVerification
	}
	client := c.client
	if err := client.validateRepoSourceOrigin(ctx); err != nil {
		return nil, err
	}
	unwritten := func(credential ScopedDoer) error {
		_, err := client.readSourceCommit(ctx, credential)
		if providerErrorIs(err, http.StatusBadRequest, "RepoNotFound") || providerErrorIs(err, http.StatusNotFound, "RepoNotFound") {
			return nil
		}
		if err == nil {
			return ErrSourceChanged
		}
		return err
	}
	err := client.withReader(ctx, func(credential ScopedDoer) error {
		if err := unwritten(credential); err != nil {
			return err
		}
		query := targetQuery(client.target)
		query.Set("collection", calendar.SourcesCollectionFor(client.target.SpaceURI))
		query.Set("limit", "1")
		response, err := client.request(ctx, credential, http.MethodGet, listRecordsEndpoint, query, nil, "", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		encoded, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if err != nil || len(encoded) > 4096 {
			return ErrSnapshotVerification
		}
		obj, err := discoveryObject(encoded, "records", "cursor")
		if err != nil {
			return ErrSnapshotVerification
		}
		var records []json.RawMessage
		if json.Unmarshal(obj["records"], &records) != nil || records == nil || len(records) != 0 {
			return ErrSnapshotVerification
		}
		if _, exists := obj["cursor"]; exists {
			return ErrSnapshotVerification
		}
		return unwritten(credential)
	})
	if err != nil {
		return nil, normalizeSnapshotError(err)
	}
	source := &EmptyPersonalSource{target: client.target}
	source.seal = source.sourceSeal()
	return source, nil
}

func (c *CalendarPersonalClient) ReadEmptyPersonalSource(ctx context.Context) (*EmptyPersonalSource, error) {
	if c == nil || c.client == nil {
		return nil, ErrSnapshotVerification
	}
	client := c.client
	if err := client.validateRepoSourceOrigin(ctx); err != nil {
		return nil, err
	}
	unwritten := func(credential ScopedDoer) error {
		_, err := client.readSourceCommit(ctx, credential)
		if providerErrorIs(err, http.StatusBadRequest, "RepoNotFound") || providerErrorIs(err, http.StatusNotFound, "RepoNotFound") {
			return nil
		}
		if err == nil {
			return ErrSourceChanged
		}
		return err
	}
	err := client.withReader(ctx, func(credential ScopedDoer) error {
		if err := unwritten(credential); err != nil {
			return err
		}
		query := targetQuery(client.target)
		query.Set("collection", calendar.PropertiesCollectionFor(client.target.SpaceURI))
		query.Set("limit", "1")
		response, err := client.request(ctx, credential, http.MethodGet, listRecordsEndpoint, query, nil, "", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		encoded, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if err != nil || len(encoded) > 4096 {
			return ErrSnapshotVerification
		}
		obj, err := discoveryObject(encoded, "records", "cursor")
		if err != nil {
			return ErrSnapshotVerification
		}
		var records []json.RawMessage
		if json.Unmarshal(obj["records"], &records) != nil || records == nil || len(records) != 0 {
			return ErrSnapshotVerification
		}
		if _, exists := obj["cursor"]; exists {
			return ErrSnapshotVerification
		}
		return unwritten(credential)
	})
	if err != nil {
		return nil, normalizeSnapshotError(err)
	}
	source := &EmptyPersonalSource{target: client.target}
	source.seal = source.sourceSeal()
	return source, nil
}
