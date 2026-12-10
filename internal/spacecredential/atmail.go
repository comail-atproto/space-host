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

func NewAtmail(config AtmailConfig) (*Exchanger, error) {
	if _, err := ParseAtmailSpaceURI(config.SpaceURI); err != nil {
		return nil, err
	}
	return newCalendar(config, atmail.MailboxSpaceType)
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
	return c.repositoryAudience(request, endpoint, func(collection string) bool { return collection == atmail.DeliveryCollection })
}
