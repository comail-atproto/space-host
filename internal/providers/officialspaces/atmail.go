package officialspaces

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// AtmailMailboxPinnedEpoch pins the draft mailbox read profile to the November
// 24 Spaces API. It does not certify any hosted deployment.
const AtmailMailboxPinnedEpoch = "spaces-alpha-20261124-atmail-mailbox-v1"
const atmailRecordLimit = 1000

var ErrAtmailReadLimit = errors.New("officialspaces: Atmail mailbox read exceeds limit")

type AtmailMailboxConfig struct {
	Origin, SpaceURI, Epoch string
	AllowHTTP               bool
	RepoSigningKeys         spacecredential.RepoSigningKeyResolver
}

// AtmailMailbox separates writer discovery from independently resolved writer
// repositories. Neither lane exposes writes or blob access.
type AtmailMailbox struct {
	authority *CalendarAuthority
	reader    CredentialSource
}

type AtmailDelivery struct {
	URI, CID string
	Delivery atmail.Received
}

type AtmailRead struct {
	Deliveries           []AtmailDelivery
	Invalid, Unsupported int
	UnavailableWriters   []string
}

func NewAtmailMailbox(config AtmailMailboxConfig, authorityReader, repositoryReader CredentialSource) (*AtmailMailbox, error) {
	authority, err := spacecredential.ParseAtmailSpaceURI(config.SpaceURI)
	if err != nil || config.Epoch != AtmailMailboxPinnedEpoch || authorityReader == nil || repositoryReader == nil || config.RepoSigningKeys == nil {
		return nil, repository.ErrTarget
	}
	origin, err := cleanOrigin(config.Origin, config.AllowHTTP)
	if err != nil {
		return nil, repository.ErrTarget
	}
	client := &Client{origin: origin, target: Target{Origin: origin, SpaceURI: config.SpaceURI, RepoDID: authority, Epoch: config.Epoch}, reader: authorityReader, repoKeys: config.RepoSigningKeys}
	return &AtmailMailbox{authority: &CalendarAuthority{client: client, allowHTTP: config.AllowHTTP}, reader: repositoryReader}, nil
}

// ReadDeliveries lists current writers and verifies each fetched record at its
// writer's PDS. Pagination is not an atomic snapshot. Writer failures are
// reported separately; exceeding a sync limit discards the whole result.
func (c *AtmailMailbox) ReadDeliveries(ctx context.Context) (AtmailRead, error) {
	if c == nil || c.authority == nil {
		return AtmailRead{}, repository.ErrTarget
	}
	repos, err := c.authority.listRepositories(ctx)
	if err != nil {
		if errors.Is(err, errWriterLimit) {
			return AtmailRead{}, ErrAtmailReadLimit
		}
		return AtmailRead{}, err
	}
	var result AtmailRead
	total := 0
	for _, repo := range repos {
		if err := ctx.Err(); err != nil {
			return AtmailRead{}, err
		}
		target := c.authority.client.target
		target.RepoDID = repo.Target.RepoDID
		origin, key, err := c.authority.client.repoKeys.ResolveRepoSource(ctx, syntax.DID(target.RepoDID), true)
		if err != nil || key == nil {
			result.UnavailableWriters = append(result.UnavailableWriters, target.RepoDID)
			continue
		}
		target.Origin = origin
		client, err := newAtmailClient(target, c.authority.allowHTTP, c.authority.client.repoKeys, c.reader)
		if err != nil {
			result.UnavailableWriters = append(result.UnavailableWriters, target.RepoDID)
			continue
		}
		read, count, err := client.readDeliveries(ctx, atmailRecordLimit-total)
		total += count
		if errors.Is(err, ErrAtmailReadLimit) {
			return AtmailRead{}, ErrAtmailReadLimit
		}
		if err != nil {
			result.UnavailableWriters = append(result.UnavailableWriters, target.RepoDID)
			continue
		}
		result.Deliveries = append(result.Deliveries, read.Deliveries...)
		result.Invalid += read.Invalid
		result.Unsupported += read.Unsupported
	}
	if err := ctx.Err(); err != nil {
		return AtmailRead{}, err
	}
	return result, nil
}

// AtmailClient is a read-only repository lane for one exact writer and origin.
type AtmailClient struct{ client *Client }

func NewAtmail(config Config, reader CredentialSource) (*AtmailClient, error) {
	space := "at://" + config.SpaceAuthorityDID + "/space/" + atmail.MailboxSpaceType + "/" + config.SpaceKey
	return newAtmailClient(Target{Origin: config.Origin, SpaceURI: space, RepoDID: config.RepoDID, Epoch: config.Epoch}, config.AllowHTTP, config.RepoSigningKeys, reader)
}

func newAtmailClient(target Target, allowHTTP bool, keys spacecredential.RepoSigningKeyResolver, reader CredentialSource) (*AtmailClient, error) {
	if target.Epoch != AtmailMailboxPinnedEpoch || keys == nil || reader == nil {
		return nil, repository.ErrTarget
	}
	if _, err := spacecredential.ParseAtmailSpaceURI(target.SpaceURI); err != nil {
		return nil, repository.ErrTarget
	}
	if _, err := syntax.ParseDID(target.RepoDID); err != nil {
		return nil, repository.ErrTarget
	}
	origin, err := cleanOrigin(target.Origin, allowHTTP)
	if err != nil {
		return nil, repository.ErrTarget
	}
	target.Origin = origin
	return &AtmailClient{client: &Client{origin: origin, target: target, reader: reader, repoKeys: keys}}, nil
}

func (c *AtmailClient) Target() Target { return c.client.Target() }
func (c *AtmailClient) ReadDeliveries(ctx context.Context) (AtmailRead, error) {
	if c == nil || c.client == nil {
		return AtmailRead{}, repository.ErrTarget
	}
	origin, key, err := c.client.repoKeys.ResolveRepoSource(ctx, syntax.DID(c.client.target.RepoDID), true)
	if err != nil || key == nil || !exactStockOrigin(origin, c.client.origin) {
		return AtmailRead{}, repository.ErrTarget
	}
	result, _, err := c.readDeliveries(ctx, atmailRecordLimit)
	return result, err
}

func (c *AtmailClient) readDeliveries(ctx context.Context, limit int) (AtmailRead, int, error) {
	var result AtmailRead
	count := 0
	err := c.client.withReader(ctx, func(reader ScopedDoer) error {
		records, err := c.client.inspectRecords(ctx, reader, atmail.DeliveryCollection, true, limit)
		count = len(records)
		if err != nil {
			return err
		}
		for _, record := range records {
			body, err := c.client.readRecordValue(ctx, reader, record.Collection, record.RKey)
			if errors.Is(err, spacecredential.ErrReadResponseLimit) {
				return ErrAtmailReadLimit
			}
			if err != nil {
				return err
			}
			if body.Record.CID != record.CID {
				return ErrSourceChanged
			}
			if int64(len(body.Record.Value)) > atmail.Ceilings().DeliveryBytes {
				return ErrAtmailReadLimit
			}
			value, err := atdata.UnmarshalCBOR(body.Record.Value)
			if err != nil {
				return ErrSnapshotVerification
			}
			id, _, err := atmail.CID(value)
			if err != nil || id.String() != record.CID {
				return ErrSnapshotVerification
			}
			raw, err := json.Marshal(value)
			if err != nil {
				return ErrSnapshotVerification
			}
			delivery, err := atmail.ReadDelivery(c.client.target.SpaceURI, c.client.target.RepoDID, raw, atmail.Ceilings())
			if errors.Is(err, atmail.ErrUnsupportedDelivery) {
				result.Unsupported++
				continue
			}
			if err != nil {
				result.Invalid++
				continue
			}
			result.Deliveries = append(result.Deliveries, AtmailDelivery{URI: record.URI, CID: record.CID, Delivery: delivery})
		}
		return nil
	})
	if err != nil {
		return AtmailRead{}, count, err
	}
	return result, count, nil
}
