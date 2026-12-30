package officialspaces

import (
	"context"
	"crypto/sha256"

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
	if err := c.client.checkUnwritten(ctx, fileauthority.FileCollection, fileauthority.TombstoneCollection, fileauthority.ChunkCollection, fileauthority.ManifestCollection); err != nil {
		return nil, err
	}
	source := &EmptyFileSource{target: c.client.target}
	source.seal = source.sourceSeal()
	return source, nil
}
