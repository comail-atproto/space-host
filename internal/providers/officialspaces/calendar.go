package officialspaces

import (
	"context"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// CalendarPinnedEpoch identifies the experimental calendar wire profile. It is
// not a mailbox certificate or a claim about a hosted deployment's source.
const CalendarPinnedEpoch = "spaces-alpha-20261001-calendar-prototype-v1"

// CalendarClient exposes append-only calendar records and authenticated recovery,
// without the mailbox blob methods or production authority-v3 integration.
type CalendarClient struct{ client *Client }

func NewCalendar(config Config, writer WriterSource, reader CredentialSource) (*CalendarClient, error) {
	if config.Epoch != CalendarPinnedEpoch && config.Epoch != CalendarCanonicalEpoch {
		return nil, repository.ErrTarget
	}
	client, err := newClient(config, writer, reader, config.Epoch)
	if err != nil {
		return nil, err
	}
	return &CalendarClient{client: client}, nil
}

func (c *CalendarClient) Target() Target { return c.client.Target() }
func (c *CalendarClient) TransportID() string {
	return "official-spaces-calendar-transport@" + c.client.target.Epoch
}
func (c *CalendarClient) ValidateApplicationCreate(create Create) error {
	return c.client.ValidateApplicationCreate(create)
}
func (c *CalendarClient) CreateBatch(ctx context.Context, creates []Create) ([]CreateResult, error) {
	return c.client.CreateBatch(ctx, creates)
}
func (c *CalendarClient) ReadSourceAuthenticatedRepository(ctx context.Context) (*SourceAuthenticatedRepository, error) {
	return c.client.ReadGroupwareSourceRepository(ctx)
}
func (c *CalendarClient) ReadSourceAuthenticatedRecords(ctx context.Context) (Target, []SourceAuthenticatedRecord, error) {
	return c.client.ReadGroupwareSourceRecords(ctx)
}

func supportsSourceEpoch(epoch string) bool {
	return SupportsMailboxEpoch(epoch) || CalendarSpaceTypeForEpoch(epoch) != "" || epoch == FilePersonalPinnedEpoch || epoch == contacts.PinnedEpoch
}

func allowedCollectionForEpoch(collection, epoch string) bool {
	if epoch == AtmailMailboxPinnedEpoch {
		return collection == atmail.DeliveryCollection
	}
	if epoch == IncomingEpoch {
		return collection == incoming.DeliveryCollection
	}
	if epoch == AtmailStorePinnedEpoch {
		return collection == atmail.MailCollection || collection == atmail.StateCollection || collection == atmail.RetentionCollection
	}
	ns := CalendarSpaceTypeForEpoch(epoch)
	if personalEpoch(epoch) {
		return collection == ns+".properties" || collection == ns+".sources"
	}
	if epoch == contacts.PinnedEpoch {
		return contacts.AllowedCollection(collection)
	}
	if ns != "" {
		return collection == ns+".policy" || collection == ns+".revision" || collection == ns+".proposal"
	}
	if epoch == FilePersonalPinnedEpoch {
		return fileauthority.AllowedCollection(collection)
	}
	return SupportsMailboxEpoch(epoch) && allowedCollection(collection)
}

func (c *Client) recordURI(collection, rkey string) (string, error) {
	if c.target.Epoch == AtmailMailboxPinnedEpoch {
		if _, err := spacecredential.ParseAtmailSpaceURI(c.target.SpaceURI); err != nil || collection != atmail.DeliveryCollection || !validRecordKey(rkey) {
			return "", repository.ErrTarget
		}
		return c.target.SpaceURI + "/" + c.target.RepoDID + "/" + collection + "/" + rkey, nil
	}
	if c.target.Epoch == IncomingEpoch {
		if _, err := spacecredential.ParseIncomingSpaceURI(c.target.SpaceURI); err != nil || collection != incoming.DeliveryCollection || !validRecordKey(rkey) {
			return "", repository.ErrTarget
		}
		return c.target.SpaceURI + "/" + c.target.RepoDID + "/" + collection + "/" + rkey, nil
	}
	if c.target.Epoch == AtmailStorePinnedEpoch {
		if _, err := spacecredential.ParseAtmailStoreSpaceURI(c.target.SpaceURI); err != nil || !allowedCollectionForEpoch(collection, AtmailStorePinnedEpoch) || !validRecordKey(rkey) {
			return "", repository.ErrTarget
		}
		return c.target.SpaceURI + "/" + c.target.RepoDID + "/" + collection + "/" + rkey, nil
	}
	if contacts.ValidProfile(c.target.SpaceURI, c.target.Epoch) {
		return contacts.RecordURI(c.target.SpaceURI, c.target.RepoDID, collection, rkey)
	}
	if personalEpoch(c.target.Epoch) {
		if collection == calendar.PropertiesCollectionFor(c.target.SpaceURI) {
			return calendar.PersonalRecordURI(c.target.SpaceURI, c.target.RepoDID, collection, rkey)
		}
		return calendar.PersonalSourceRecordURI(c.target.SpaceURI, c.target.RepoDID, collection, rkey)
	}
	if ValidCalendarTarget(c.target) {
		return calendar.RecordURI(c.target.SpaceURI, c.target.RepoDID, collection, rkey)
	}
	if c.target.Epoch == FilePersonalPinnedEpoch {
		if !allowedCollectionForEpoch(collection, c.target.Epoch) || !validRecordKey(rkey) {
			return "", repository.ErrTarget
		}
		return c.target.SpaceURI + "/" + c.target.RepoDID + "/" + collection + "/" + rkey, nil
	}
	return repository.RecordURI(c.target.repositoryTarget(), collection, rkey)
}
