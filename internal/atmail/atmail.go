// Package atmail builds records for the draft Atmail protocol, which sends
// mail between DIDs through AT Protocol Spaces. The protocol and the test
// vectors in testdata come from https://github.com/pfrazee/atmail.network.
package atmail

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

const (
	DeliveryCollection    = "network.atmail.delivery"
	DeclarationCollection = "network.atmail.declaration"
	MailboxSpaceType      = "network.atmail.mailbox"

	maxSubjectBytes  = 1024
	maxSubjectRunes  = 256
	maxMarkdownBytes = 256 * 1024
	maxDeliveryBytes = 512 * 1024
	maxRecipients    = 100
	sha256Multihash  = 0x12
)

var (
	ErrInvalidMessage = errors.New("atmail: invalid message")
	messageID         = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// Message is one plain Markdown message without attachments or ancestors.
type Message struct {
	ID        string // Lowercase UUIDv4, the same for every recipient and retry.
	Sender    string
	To, Cc    []string
	Subject   string
	Markdown  string
	CreatedAt time.Time
	// Extensions are added to the envelope contents. Atmail clients keep
	// unknown fields, and the envelope CID covers them, so a client that does
	// not know a field still shows the Markdown body.
	Extensions map[string]any
}

// Envelope returns the immutable envelope shared by every delivery of m.
func Envelope(m Message) (map[string]any, error) {
	if !messageID.MatchString(m.ID) || m.CreatedAt.IsZero() ||
		len(m.Subject) > maxSubjectBytes || utf8.RuneCountInString(m.Subject) > maxSubjectRunes ||
		!utf8.ValidString(m.Subject) || !utf8.ValidString(m.Markdown) || len(m.Markdown) > maxMarkdownBytes ||
		len(m.To)+len(m.Cc) > maxRecipients {
		return nil, ErrInvalidMessage
	}
	if _, err := syntax.ParseDID(m.Sender); err != nil {
		return nil, ErrInvalidMessage
	}
	seen := map[string]bool{}
	recipients := func(dids []string) ([]any, error) {
		list := make([]any, 0, len(dids))
		for _, did := range dids {
			if _, err := syntax.ParseDID(did); err != nil || seen[did] {
				return nil, ErrInvalidMessage
			}
			seen[did] = true
			list = append(list, did)
		}
		return list, nil
	}
	to, err := recipients(m.To)
	if err != nil {
		return nil, err
	}
	cc, err := recipients(m.Cc)
	if err != nil {
		return nil, err
	}
	contents := map[string]any{
		"messageId": m.ID,
		"sender":    m.Sender,
		"to":        to,
		"cc":        cc,
		"subject":   m.Subject,
		"body":      map[string]any{"$type": "network.atmail.markdown", "text": m.Markdown},
		"files":     []any{},
		"createdAt": m.CreatedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	for name, value := range m.Extensions {
		if _, taken := contents[name]; taken || name == "ancestors" {
			return nil, ErrInvalidMessage
		}
		contents[name] = value
	}
	return map[string]any{"$type": "network.atmail.envelope", "contents": contents, "attachments": []any{}}, nil
}

// CID returns the CIDv1 (DAG-CBOR, SHA-256) of a record or envelope and its
// canonical encoding.
func CID(value map[string]any) (cid.Cid, []byte, error) {
	encoded, err := atdata.MarshalCBOR(value)
	if err != nil {
		return cid.Undef, nil, err
	}
	id, err := cid.NewPrefixV1(cid.DagCBOR, sha256Multihash).Sum(encoded)
	return id, encoded, err
}

// Delivery returns the network.atmail.delivery record that offers m to one
// recipient. Publish the same value on every retry.
func Delivery(m Message, preparedAt time.Time) (json.RawMessage, error) {
	envelope, err := Envelope(m)
	if err != nil {
		return nil, err
	}
	envelopeCID, _, err := CID(envelope)
	if err != nil {
		return nil, ErrInvalidMessage
	}
	record := map[string]any{
		"$type":       DeliveryCollection,
		"version":     int64(1),
		"envelope":    envelope,
		"envelopeCid": atdata.CIDLink(envelopeCID),
		"createdAt":   preparedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	if _, encoded, err := CID(record); err != nil || len(encoded) > maxDeliveryBytes {
		return nil, ErrInvalidMessage
	}
	return json.Marshal(record)
}
