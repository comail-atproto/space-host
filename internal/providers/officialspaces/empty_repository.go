package officialspaces

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
)

// checkUnwritten proves that nobody has written to the repository yet. Every
// collection must be empty between two answers that there is no commit, all
// under one authenticated reader.
func (c *Client) checkUnwritten(ctx context.Context, collections ...string) error {
	if err := c.validateRepoSourceOrigin(ctx); err != nil {
		return err
	}
	unwritten := func(reader ScopedDoer) error {
		_, err := c.readSourceCommit(ctx, reader)
		if isRepoNotFound(err) {
			return nil
		}
		if err == nil {
			return ErrSourceChanged
		}
		return err
	}
	return normalizeSnapshotError(c.withReader(ctx, func(reader ScopedDoer) error {
		if err := unwritten(reader); err != nil {
			return err
		}
		for _, collection := range collections {
			// rsky has no list for a repository without a commit. The reference
			// PDS answers with an empty one.
			if err := c.checkEmptyCollection(ctx, reader, collection); err != nil && !isRepoNotFound(err) {
				return err
			}
		}
		return unwritten(reader)
	}))
}

func (c *Client) checkEmptyCollection(ctx context.Context, reader ScopedDoer, collection string) error {
	query := targetQuery(c.target)
	query.Set("collection", collection)
	query.Set("limit", "1")
	response, err := c.request(ctx, reader, http.MethodGet, listRecordsEndpoint, query, nil, "", "application/json")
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
	return nil
}

func isRepoNotFound(err error) bool {
	return providerErrorIs(err, http.StatusBadRequest, "RepoNotFound") || providerErrorIs(err, http.StatusNotFound, "RepoNotFound")
}
