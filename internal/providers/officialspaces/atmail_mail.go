package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// NewAtmailIncoming reads a mailbox of Paul Frazee's proposal in the same small
// steps as an incoming Space of Comail. Use Letter instead of Message.
func NewAtmailIncoming(config IncomingConfig, authorityReader, senderReader CredentialSource) (*IncomingMailbox, error) {
	owner, err := spacecredential.ParseAtmailSpaceURI(config.SpaceURI)
	if err != nil {
		return nil, repository.ErrTarget
	}
	return newIncomingMailbox(config, owner, AtmailMailboxPinnedEpoch, atmail.DeliveryCollection, authorityReader, senderReader)
}

// Letter returns one delivery with all of its files. Its errors are those of
// Message. A file that is missing makes the whole delivery unreadable, so nobody
// gets a message with a part left out.
func (m *IncomingMailbox) Letter(ctx context.Context, sender string, key IncomingKey) (atmail.Letter, error) {
	var letter atmail.Letter
	err := m.read(ctx, sender, key, func(client *Client, credential ScopedDoer, value map[string]any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return ErrInvalidDelivery
		}
		received, err := atmail.ReadDelivery(client.target.SpaceURI, client.target.RepoDID, raw, atmail.BridgeLimits())
		if err != nil {
			return ErrInvalidDelivery
		}
		if letter, err = client.letter(ctx, credential, received); err != nil {
			return err
		}
		for _, earlier := range received.Earlier {
			quoted, err := client.letter(ctx, credential, earlier)
			if err != nil {
				return err
			}
			quoted.Parents = nil
			letter.Earlier = append(letter.Earlier, quoted)
		}
		return nil
	})
	if err != nil {
		return atmail.Letter{}, err
	}
	return letter, nil
}

func (c *Client) letter(ctx context.Context, credential ScopedDoer, received atmail.Received) (atmail.Letter, error) {
	letter := received.Letter()
	for _, file := range received.Message.Files {
		data := []byte{}
		if file.Blob.Size > 0 {
			var err error
			if data, err = c.deliveredBlob(ctx, credential, file.Blob, ""); err != nil {
				return atmail.Letter{}, err
			}
		}
		if int64(len(data)) != file.Blob.Size {
			return atmail.Letter{}, ErrInvalidDelivery
		}
		letter.Files = append(letter.Files, atmail.LetterFile{Name: file.Name, MIMEType: file.Blob.MimeType, Data: data})
	}
	return letter, nil
}

// AtmailOutgoing leaves mail of one member in one mailbox of Paul Frazee's
// proposal. The record key is the message ID.
type AtmailOutgoing struct {
	out    *Outgoing
	limits atmail.Limits
}

// NewAtmailOutgoing takes the limits that the recipient's public record names.
func NewAtmailOutgoing(config OutgoingConfig, limits atmail.Limits, writer WriterSource) (*AtmailOutgoing, error) {
	if _, err := spacecredential.ParseAtmailSpaceURI(config.SpaceURI); err != nil {
		return nil, repository.ErrTarget
	}
	out, err := newOutgoing(config, AtmailMailboxPinnedEpoch, atmail.DeliveryCollection, writer, writer)
	if err != nil {
		return nil, err
	}
	return &AtmailOutgoing{out: out, limits: limits}, nil
}

// Leave writes one message. The same letter and time again is the same delivery.
// It reports ErrInvalidDelivery for a message that the recipient can't take. An earlier
// message that only has its ID is looked up here, and then in the others.
func (o *AtmailOutgoing) Leave(ctx context.Context, letter atmail.Letter, preparedAt time.Time, others ...*AtmailOutgoing) error {
	sender := o.out.records.target.RepoDID
	message := atmail.Message{ID: letter.MessageID, Sender: sender, To: letter.To, Cc: letter.Cc, Subject: letter.Subject, Markdown: letter.Markdown, CreatedAt: letter.CreatedAt}
	if letter.EmailID != "" {
		message.Extensions = map[string]any{atmail.EmailIDField: letter.EmailID}
	}
	named := map[[2]string]bool{{sender, letter.MessageID}: true}
	for _, parent := range letter.Parents {
		name := [2]string{parent.Sender, parent.MessageID}
		if named[name] {
			continue
		}
		named[name] = true
		if parent.EnvelopeCID == "" {
			if parent.Sender != sender {
				continue
			}
			own, err := o.Own(ctx, parent.MessageID)
			for index := 0; err == nil && own == nil && index < len(others); index++ {
				own, err = others[index].Own(ctx, parent.MessageID)
			}
			if err != nil {
				return err
			}
			if own == nil {
				continue // Nobody got it this way, so it means nothing to them.
			}
			parent.EnvelopeCID = own.EnvelopeCID
		}
		message.Ancestors = append(message.Ancestors, atmail.MessageRef{Sender: parent.Sender, MessageID: parent.MessageID, EnvelopeCID: parent.EnvelopeCID})
	}
	message.Ancestors = atmail.KeepAncestors(message.Ancestors)
	for _, file := range letter.Files {
		if int64(len(file.Data)) > o.limits.AttachmentBytes || int64(len(letter.Files)) > o.limits.Attachments {
			return ErrInvalidDelivery
		}
	}
	for _, file := range letter.Files {
		blob, err := o.upload(ctx, file)
		if err != nil {
			return err
		}
		message.Files = append(message.Files, atmail.File{Name: file.Name, Blob: blob})
	}
	record, err := atmail.Delivery(message, preparedAt)
	if err != nil {
		return ErrInvalidDelivery
	}
	if _, err := atmail.ReadDelivery(o.out.records.target.SpaceURI, sender, record, o.limits); err != nil {
		return ErrInvalidDelivery
	}
	return o.out.leave(ctx, letter.MessageID, record)
}

func (o *AtmailOutgoing) upload(ctx context.Context, file atmail.LetterFile) (atdata.Blob, error) {
	var blob atdata.Blob
	if len(file.Data) == 0 {
		return blob, ErrInvalidDelivery
	}
	if len(file.Data) > mailbox.MaxRawMessageBytes {
		return blob, mailbox.ErrMessageTooLarge
	}
	err := o.out.files.withWriter(ctx, func(writer ScopedDoer) error {
		// A host can name another type than the one it was told.
		uploaded, err := o.out.files.uploadBlob(ctx, writer, file.Data, file.MIMEType)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(uploaded)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, &blob)
	})
	return blob, err
}

// Own returns what the member left in this mailbox with a message ID, or nil.
func (o *AtmailOutgoing) Own(ctx context.Context, messageID string) (*atmail.Received, error) {
	if !validRecordKey(messageID) {
		return nil, mailbox.ErrInvalidRecord
	}
	id, value, err := o.out.existing(ctx, messageID)
	if err != nil || id == "" {
		return nil, err
	}
	target := o.out.records.target
	received, err := atmail.ReadDelivery(target.SpaceURI, target.RepoDID, value, atmail.Ceilings())
	if errors.Is(err, atmail.ErrInvalidDelivery) || errors.Is(err, atmail.ErrUnsupportedDelivery) {
		return nil, nil
	}
	return &received, err
}
