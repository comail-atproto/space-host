// Package atmail builds records for the draft Atmail protocol, which sends
// mail between DIDs through AT Protocol Spaces. The protocol is described at
// https://github.com/pfrazee/atmail.network.
package atmail

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/fxamacker/cbor/v2"
	"github.com/ipfs/go-cid"
	"github.com/rivo/uniseg"
)

const (
	DeliveryCollection    = "network.atmail.delivery"
	DeclarationCollection = "network.atmail.declaration"
	MailboxSpaceType      = "network.atmail.mailbox"
	StoreSpaceType        = "network.atmail.store"
	MailCollection        = "network.atmail.mail"
	StateCollection       = "network.atmail.state"
	RetentionCollection   = "network.atmail.adapter.retention"

	maxSubjectBytes  = 1024
	maxSubjectLength = 256 // what a reader sees as characters
	maxMarkdownBytes = 256 * 1024
	maxDeliveryBytes = 512 * 1024
	maxRecipients    = 100
	sha256Multihash  = 0x12
)

var (
	ErrInvalidMessage = errors.New("atmail: invalid message")
	messageID         = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// MessageRef identifies an ancestor message independently of transport location.
type MessageRef struct {
	Sender      string `json:"sender"`
	MessageID   string `json:"messageId"`
	EnvelopeCID string `json:"envelopeCid"`
}

// File is one attachment and its display name.
type File struct {
	Name string
	Blob atdata.Blob
}

// Message is one Markdown message.
type Message struct {
	ID        string // Lowercase UUIDv4, the same for every recipient and retry.
	Sender    string
	To, Cc    []string
	Subject   string
	Markdown  string
	CreatedAt time.Time
	Ancestors []MessageRef
	Files     []File
	// Extensions are added to the envelope contents. Atmail clients keep
	// unknown fields, and the envelope CID covers them, so a client that does
	// not know a field still shows the Markdown body.
	Extensions map[string]any
}

// MailRecordKey returns the deterministic store record key for one message:
// lowercaseHex(SHA256(DRISL-CBOR([senderDID, messageID]))).
func MailRecordKey(senderDID, msgID string) (string, error) {
	if _, err := syntax.ParseDID(senderDID); err != nil || !messageID.MatchString(msgID) {
		return "", ErrInvalidMessage
	}
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		return "", err
	}
	encoded, err := mode.Marshal([]string{senderDID, msgID})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// Envelope returns the immutable envelope shared by every delivery of m.
func Envelope(m Message) (map[string]any, error) {
	if !messageID.MatchString(m.ID) || m.CreatedAt.IsZero() ||
		len(m.Subject) > maxSubjectBytes || uniseg.GraphemeClusterCount(m.Subject) > maxSubjectLength ||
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
	if len(m.Ancestors) > 0 {
		if len(m.Ancestors) > maxAncestors {
			return nil, ErrInvalidMessage
		}
		ancestors := make([]any, 0, len(m.Ancestors))
		seenAncestors := map[string]bool{}
		for _, ref := range m.Ancestors {
			if _, err := syntax.ParseDID(ref.Sender); err != nil || !messageID.MatchString(ref.MessageID) {
				return nil, ErrInvalidMessage
			}
			parsedCID, err := cid.Decode(ref.EnvelopeCID)
			if err != nil || parsedCID.Version() != 1 || parsedCID.Prefix().Codec != cid.DagCBOR || parsedCID.Prefix().MhType != sha256Multihash || parsedCID.String() != ref.EnvelopeCID {
				return nil, ErrInvalidMessage
			}
			key := ref.Sender + " " + ref.MessageID
			if seenAncestors[key] || key == m.Sender+" "+m.ID {
				return nil, ErrInvalidMessage
			}
			seenAncestors[key] = true
			ancestors = append(ancestors, map[string]any{
				"sender":      ref.Sender,
				"messageId":   ref.MessageID,
				"envelopeCid": atdata.CIDLink(parsedCID),
			})
		}
		contents["ancestors"] = ancestors
	}
	files, attachments := make([]any, 0, len(m.Files)), make([]any, 0, len(m.Files))
	for index, file := range m.Files {
		files = append(files, map[string]any{"attachment": int64(index), "name": file.Name})
		attachments = append(attachments, file.Blob)
	}
	contents["files"] = files
	for name, value := range m.Extensions {
		if _, taken := contents[name]; taken || name == "ancestors" {
			return nil, ErrInvalidMessage
		}
		contents[name] = value
	}
	return map[string]any{"$type": "network.atmail.envelope", "contents": contents, "attachments": attachments}, nil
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
