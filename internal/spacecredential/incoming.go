package spacecredential

import (
	"net/http"
	"net/url"

	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// ParseIncomingSpaceURI accepts one exact internal incoming Space URI and
// returns its owner DID.
func ParseIncomingSpaceURI(raw string) (string, error) {
	return validateTypedSpaceURI(raw, incoming.SpaceType)
}

// NewIncoming lends read-only credentials for what one sender left in the
// Space, at that sender's own host.
func NewIncoming(config CalendarConfig) (*Exchanger, error) {
	if _, err := ParseIncomingSpaceURI(config.SpaceURI); err != nil {
		return nil, err
	}
	return newCalendar(config, incoming.SpaceType)
}

// NewIncomingAuthority lends credentials only for the list of senders.
func NewIncomingAuthority(config Config) (*Exchanger, error) {
	x, err := newExchanger(config, incoming.SpaceType)
	if err != nil {
		return nil, err
	}
	x.authorityOnly = true
	return x, nil
}

func (c *Credential) incomingAudience(request *http.Request, endpoint string) (string, error) {
	owner, err := ParseIncomingSpaceURI(c.spaceURI)
	if err != nil {
		return "", repository.ErrTarget
	}
	if c.authorityOnly {
		return c.writerInventoryAudience(request, endpoint, owner)
	}
	if c.repoDID == "" {
		return "", repository.ErrTarget
	}
	if endpoint == "com.atproto.space.getBlob" {
		return c.blobAudience(request)
	}
	if endpoint != "com.atproto.space.listRecords" && endpoint != "com.atproto.space.getRecord" {
		return "", repository.ErrTarget
	}
	return c.repositoryAudience(request, endpoint, func(collection string) bool { return collection == incoming.DeliveryCollection })
}

// blobAudience accepts a read of one file that the sender's records name.
func (c *Credential) blobAudience(request *http.Request) (string, error) {
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || request.Method != http.MethodGet || len(query) != 3 || len(query["space"]) != 1 || len(query["repo"]) != 1 || len(query["cid"]) != 1 ||
		query.Get("space") != spaceuri.Wire(c.spaceURI) || query.Get("repo") != c.repoDID {
		return "", repository.ErrTarget
	}
	return c.repoDID, nil
}
