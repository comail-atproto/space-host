package officialspaces

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// IncomingEpoch names the read profile of an email.atmos.incoming Space.
const IncomingEpoch = "spaces-20261124-incoming-v1"

const incomingKeyPage = 100

// ErrInvalidDelivery means a record in an incoming Space holds no email that
// can be read. Trying the same record again gives the same answer.
var ErrInvalidDelivery = errors.New("officialspaces: delivery holds no readable email")

type IncomingConfig struct {
	Origin, SpaceURI string
	AllowHTTP        bool
	RepoSigningKeys  spacecredential.RepoSigningKeyResolver
}

// IncomingMailbox reads what other accounts left for one member. Anyone can
// write to this Space, so each call reads a small part of it: a full sender, a
// broken one or one that is offline never stops the others.
type IncomingMailbox struct {
	authority  *CalendarAuthority
	reader     CredentialSource
	collection string
}

// IncomingSender is one account that changed what it left in the Space.
type IncomingSender struct {
	DID     string
	Removed bool
}

// IncomingKey names one version of one delivery.
type IncomingKey struct{ Key, CID string }

func NewIncomingMailbox(config IncomingConfig, authorityReader, senderReader CredentialSource) (*IncomingMailbox, error) {
	owner, err := spacecredential.ParseIncomingSpaceURI(config.SpaceURI)
	if err != nil {
		return nil, repository.ErrTarget
	}
	return newIncomingMailbox(config, owner, IncomingEpoch, incoming.DeliveryCollection, authorityReader, senderReader)
}

func newIncomingMailbox(config IncomingConfig, owner, epoch, collection string, authorityReader, senderReader CredentialSource) (*IncomingMailbox, error) {
	if authorityReader == nil || senderReader == nil || config.RepoSigningKeys == nil {
		return nil, repository.ErrTarget
	}
	origin, err := cleanOrigin(config.Origin, config.AllowHTTP)
	if err != nil {
		return nil, repository.ErrTarget
	}
	client := &Client{origin: origin, target: Target{Origin: origin, SpaceURI: config.SpaceURI, RepoDID: owner, Epoch: epoch}, reader: authorityReader, repoKeys: config.RepoSigningKeys}
	return &IncomingMailbox{authority: &CalendarAuthority{client: client, allowHTTP: config.AllowHTTP}, reader: senderReader, collection: collection}, nil
}

// Senders returns up to 100 changes after a cursor, oldest first, and the next
// cursor. A change means "look at this sender again". An empty list means
// nothing changed, and the cursor stays the same.
func (m *IncomingMailbox) Senders(ctx context.Context, after string) ([]IncomingSender, string, error) {
	if after != "" {
		if _, err := syntax.ParseTID(after); err != nil {
			return nil, "", mailbox.ErrInvalidRecord
		}
	}
	var senders []IncomingSender
	next := after
	err := m.authority.client.withReader(ctx, func(credential ScopedDoer) error {
		entries, cursor, _, err := m.authority.writerPage(ctx, credential, after)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.SpaceRevision <= next {
				return ErrCalendarDiscovery
			}
			next = entry.SpaceRevision
			senders = append(senders, IncomingSender{DID: entry.Target.RepoDID, Removed: entry.removed})
		}
		if len(entries) > 0 && cursor != next {
			return ErrCalendarDiscovery
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return senders, next, nil
}

// Keys lists up to 100 deliveries of one sender after a record key, and says
// whether there are more. Hosts list in key order, the reference PDS from the
// last key down, and a sender picks its own keys. So a caller lists a sender
// from the start each time Senders names it. The sender's host makes the list,
// so a caller also sets its own limit on pages.
func (m *IncomingMailbox) Keys(ctx context.Context, sender, after string) ([]IncomingKey, bool, error) {
	client, err := m.sender(ctx, sender)
	if err != nil {
		return nil, false, err
	}
	query := targetQuery(client.target)
	query.Set("collection", m.collection)
	query.Set("limit", fmt.Sprint(incomingKeyPage))
	query.Set("excludeValues", "true")
	if after != "" {
		uri, err := client.recordURI(m.collection, after)
		if err != nil {
			return nil, false, mailbox.ErrInvalidRecord
		}
		query.Set("cursor", wireSpaceURI(Target{SpaceURI: uri, Epoch: client.target.Epoch}))
	}
	var keys []IncomingKey
	more := false
	err = client.withReader(ctx, func(credential ScopedDoer) error {
		response, err := client.request(ctx, credential, http.MethodGet, listRecordsEndpoint, query, nil, "", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return decodeProviderError(response)
		}
		var output struct {
			Cursor  string `json:"cursor,omitempty"`
			Records []struct {
				Collection string `json:"collection"`
				RKey       string `json:"rkey"`
				CID        string `json:"cid"`
			} `json:"records"`
		}
		if err := decodeStrictBounded(response.Body, maxJSONResponse, &output); err != nil {
			return err
		}
		if output.Records == nil || len(output.Records) > incomingKeyPage || output.Cursor != "" && len(output.Records) == 0 {
			return fmt.Errorf("%w: malformed delivery list", mailbox.ErrIntegrity)
		}
		seen := map[string]bool{after: true}
		for _, record := range output.Records {
			if record.Collection != m.collection || !validRecordKey(record.RKey) || !validRecordCID(record.CID) || seen[record.RKey] {
				return fmt.Errorf("%w: malformed delivery list", mailbox.ErrIntegrity)
			}
			seen[record.RKey] = true
			keys = append(keys, IncomingKey{Key: record.RKey, CID: record.CID})
		}
		more = output.Cursor != ""
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return keys, more, nil
}

// Message returns the complete email of one delivery. It reports
// ErrInvalidDelivery or mailbox.ErrMessageTooLarge for a delivery that will
// never be readable, and ErrSourceChanged when the sender replaced or removed it.
func (m *IncomingMailbox) Message(ctx context.Context, sender string, key IncomingKey) ([]byte, error) {
	var message []byte
	err := m.read(ctx, sender, key, func(client *Client, credential ScopedDoer, value map[string]any) error {
		blob, ok := value["message"].(atdata.Blob)
		created, _ := value["createdAt"].(string)
		if _, err := syntax.ParseDatetime(created); err != nil || !ok || value["$type"] != incoming.DeliveryCollection || blob.MimeType != mailbox.MessageMIMEType || blob.Size < 1 {
			return ErrInvalidDelivery
		}
		if blob.Size > mailbox.MaxRawMessageBytes {
			return mailbox.ErrMessageTooLarge
		}
		var err error
		message, err = client.deliveredBlob(ctx, credential, blob, mailbox.MessageMIMEType)
		return err
	})
	if err != nil {
		return nil, err
	}
	return message, nil
}

// deliveredBlob reads a file of a delivery. A file that is gone or changed can
// never be read.
func (c *Client) deliveredBlob(ctx context.Context, credential ScopedDoer, blob atdata.Blob, mediaType string) ([]byte, error) {
	data, err := c.readBlob(ctx, credential, blob.Ref.String(), mediaType)
	var damaged *BlobCheckError
	if errors.As(err, &damaged) || errors.Is(err, repository.ErrNotFound) {
		return nil, ErrInvalidDelivery
	}
	return data, err
}

// read gives the content of exactly this version of one delivery to use.
func (m *IncomingMailbox) read(ctx context.Context, sender string, key IncomingKey, use func(*Client, ScopedDoer, map[string]any) error) error {
	client, err := m.sender(ctx, sender)
	if err != nil {
		return err
	}
	if !validRecordKey(key.Key) || !validRecordCID(key.CID) {
		return mailbox.ErrInvalidRecord
	}
	return client.withReader(ctx, func(credential ScopedDoer) error {
		body, err := client.readRecordValue(ctx, credential, m.collection, key.Key)
		if errors.Is(err, errDeltaUnavailable) {
			// The host answers the list for this sender, but has no such record.
			return ErrSourceChanged
		}
		if err != nil {
			return err
		}
		if body.Record.CID != key.CID {
			return ErrSourceChanged
		}
		value, err := atdata.UnmarshalCBOR(body.Record.Value)
		if err != nil {
			return ErrInvalidDelivery
		}
		return use(client, credential, value)
	})
}

// sender finds the host that holds one sender's records right now.
func (m *IncomingMailbox) sender(ctx context.Context, sender string) (*Client, error) {
	did, err := syntax.ParseDID(sender)
	if err != nil {
		return nil, mailbox.ErrInvalidRecord
	}
	keys := m.authority.client.repoKeys
	origin, key, err := keys.ResolveRepoSource(ctx, did, true)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, repository.ErrTarget
	}
	origin, err = cleanOrigin(origin, m.authority.allowHTTP)
	if err != nil {
		return nil, repository.ErrTarget
	}
	target := m.authority.client.target
	target.Origin, target.RepoDID = origin, did.String()
	return &Client{origin: origin, target: target, reader: m.reader, repoKeys: keys}, nil
}
