package officialspaces

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

// EmptyFileSource proves an empty file profile with authenticated checks of
// every collection. It is a source proof, not a writer lease.
type EmptyFileSource struct {
	target Target
	seal   [sha256.Size]byte
}

func (s *EmptyFileSource) Target() Target {
	if s.ValidateSeal() != nil {
		return Target{}
	}
	return s.target
}

func (s *EmptyFileSource) ValidateSeal() error {
	if s == nil || s.target.Origin == "" || !ValidFilePersonalTarget(s.target.SpaceURI, s.target.Epoch) || s.seal != s.sourceSeal() {
		return ErrSnapshotVerification
	}
	spaceKey, ok := parseFilePersonalTarget(s.target)
	if !ok || spaceKey == "" {
		return ErrSnapshotVerification
	}
	return nil
}

func (s *EmptyFileSource) sourceSeal() [sha256.Size]byte {
	hash := sha256.New()
	for _, value := range []string{"comail-file-personal-empty-source-v1", s.target.Origin, s.target.SpaceURI, s.target.RepoDID, s.target.Epoch} {
		writeSnapshotField(hash, value)
	}
	var seal [sha256.Size]byte
	copy(seal[:], hash.Sum(nil))
	return seal
}

func (c *FilePersonalClient) ReadEmptyFileSource(ctx context.Context) (*EmptyFileSource, error) {
	if c == nil || c.client == nil || !ValidFilePersonalTarget(c.client.target.SpaceURI, c.client.target.Epoch) {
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
		for _, collection := range []string{fileauthority.FileCollection, fileauthority.TombstoneCollection, fileauthority.ChunkCollection, fileauthority.ManifestCollection} {
			query := targetQuery(client.target)
			query.Set("collection", collection)
			query.Set("limit", "1")
			response, err := client.request(ctx, credential, http.MethodGet, listRecordsEndpoint, query, nil, "", "application/json")
			if err != nil {
				return err
			}
			if response.StatusCode != http.StatusOK {
				err := decodeProviderError(response)
				response.Body.Close()
				return err
			}
			encoded, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
			response.Body.Close()
			if readErr != nil || len(encoded) > 4096 {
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
		}
		return unwritten(credential)
	})
	if err != nil {
		return nil, normalizeSnapshotError(err)
	}
	source := &EmptyFileSource{target: client.target}
	source.seal = source.sourceSeal()
	return source, nil
}
