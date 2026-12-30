package officialspaces

import (
	"context"
	"crypto/sha256"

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
	if err := c.client.checkUnwritten(ctx, calendar.SourcesCollectionFor(c.client.target.SpaceURI)); err != nil {
		return nil, err
	}
	source := &EmptyPersonalSource{target: c.client.target}
	source.seal = source.sourceSeal()
	return source, nil
}

func (c *CalendarPersonalClient) ReadEmptyPersonalSource(ctx context.Context) (*EmptyPersonalSource, error) {
	if c == nil || c.client == nil {
		return nil, ErrSnapshotVerification
	}
	if err := c.client.checkUnwritten(ctx, calendar.PropertiesCollectionFor(c.client.target.SpaceURI)); err != nil {
		return nil, err
	}
	source := &EmptyPersonalSource{target: c.client.target}
	source.seal = source.sourceSeal()
	return source, nil
}
