package spacecredential

import (
	"net/http"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/repository"
)

// AtmailConfig binds the authority exchange to one independently resolved writer.
type AtmailConfig = CalendarConfig

// ParseAtmailSpaceURI accepts one exact internal Atmail mailbox Space URI and
// returns its authority DID. Wire conversion belongs at the request boundary.
func ParseAtmailSpaceURI(raw string) (string, error) {
	return validateTypedSpaceURI(raw, atmail.MailboxSpaceType)
}

// ParseAtmailStoreSpaceURI accepts one exact internal Atmail store Space URI
// and returns its owner DID.
func ParseAtmailStoreSpaceURI(raw string) (string, error) {
	return validateTypedSpaceURI(raw, atmail.StoreSpaceType)
}

func NewAtmail(config AtmailConfig) (*Exchanger, error) {
	if _, err := ParseAtmailSpaceURI(config.SpaceURI); err != nil {
		return nil, err
	}
	return newCalendar(config, atmail.MailboxSpaceType)
}

// NewAtmailStore lends read-only credentials for the owner's private Atmail store Space.
func NewAtmailStore(config AtmailConfig) (*Exchanger, error) {
	owner, err := ParseAtmailStoreSpaceURI(config.SpaceURI)
	if err != nil || owner != config.RepoDID {
		return nil, repository.ErrTarget
	}
	return newCalendar(config, atmail.StoreSpaceType)
}

// NewAtmailAuthority lends credentials only for the mailbox's writer inventory.
func NewAtmailAuthority(config Config) (*Exchanger, error) {
	x, err := newExchanger(config, atmail.MailboxSpaceType)
	if err != nil {
		return nil, err
	}
	x.authorityOnly = true
	return x, nil
}

func (c *Credential) atmailAudience(request *http.Request, endpoint string) (string, error) {
	if owner, err := ParseAtmailStoreSpaceURI(c.spaceURI); err == nil {
		if c.authorityOnly || c.repoDID != owner {
			return "", repository.ErrTarget
		}
		return c.repositoryAudience(request, endpoint, func(collection string) bool {
			return collection == atmail.MailCollection || collection == atmail.StateCollection || collection == atmail.RetentionCollection
		})
	}
	authority, err := ParseAtmailSpaceURI(c.spaceURI)
	if err != nil {
		return "", repository.ErrTarget
	}
	if c.authorityOnly {
		return c.writerInventoryAudience(request, endpoint, authority)
	}
	if c.repoDID == "" {
		return "", repository.ErrTarget
	}
	if endpoint == "com.atproto.space.getBlob" {
		return c.blobAudience(request)
	}
	return c.repositoryAudience(request, endpoint, func(collection string) bool { return collection == atmail.DeliveryCollection })
}
