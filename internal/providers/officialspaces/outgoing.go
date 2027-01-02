package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

const createRecordEndpoint = "com.atproto.space.createRecord"

// ErrDeliveryConflict means the member already left another email with this key.
var ErrDeliveryConflict = errors.New("officialspaces: another delivery has this key")

// ErrDeliveryUpload means that the file did not get onto the member's host. It
// uses their normal sign-in, not what they allowed for Atmosphere Mail.
var ErrDeliveryUpload = errors.New("officialspaces: upload the email")

type OutgoingConfig struct {
	// Origin and SenderDID name the member who sends. SpaceURI is the
	// recipient's incoming Space.
	Origin, SenderDID, SpaceURI string
	AllowHTTP                   bool
}

// Outgoing leaves mail of one member in one other account's incoming Space.
// Everything is written on the member's own host.
type Outgoing struct {
	files, records *Client
	collection     string
}

func NewOutgoing(config OutgoingConfig, files, records WriterSource) (*Outgoing, error) {
	if _, err := spacecredential.ParseIncomingSpaceURI(config.SpaceURI); err != nil {
		return nil, repository.ErrTarget
	}
	return newOutgoing(config, IncomingEpoch, incoming.DeliveryCollection, files, records)
}

func newOutgoing(config OutgoingConfig, epoch, collection string, files, records WriterSource) (*Outgoing, error) {
	if files == nil || records == nil {
		return nil, repository.ErrTarget
	}
	did, err := syntax.ParseDID(config.SenderDID)
	if err != nil {
		return nil, repository.ErrTarget
	}
	origin, err := cleanOrigin(config.Origin, config.AllowHTTP)
	if err != nil {
		return nil, repository.ErrTarget
	}
	target := Target{Origin: origin, SpaceURI: config.SpaceURI, RepoDID: did.String(), Epoch: epoch}
	return &Outgoing{files: &Client{origin: origin, target: target, writer: files}, records: &Client{origin: origin, target: target, writer: records}, collection: collection}, nil
}

// Leave writes one email. The same key, time and content again is the same
// delivery, so a caller can repeat it after any error.
func (o *Outgoing) Leave(ctx context.Context, key, createdAt string, message []byte) error {
	if _, err := syntax.ParseDatetime(createdAt); err != nil || !validRecordKey(key) {
		return mailbox.ErrInvalidRecord
	}
	blob, err := o.files.UploadMessageBlob(ctx, message)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDeliveryUpload, err)
	}
	record, err := json.Marshal(map[string]any{"$type": incoming.DeliveryCollection, "message": blob, "createdAt": createdAt})
	if err != nil {
		return err
	}
	return o.leave(ctx, key, record)
}

// leave writes one record, unless exactly this one is already there.
func (o *Outgoing) leave(ctx context.Context, key string, record json.RawMessage) error {
	value, err := atdata.UnmarshalJSON(record)
	if err != nil {
		return mailbox.ErrInvalidRecord
	}
	want, _, err := atmail.CID(value)
	if err != nil {
		return mailbox.ErrInvalidRecord
	}
	created, err := o.create(ctx, key, record)
	var refused *ProviderError
	if errors.As(err, &refused) && refused.Status == http.StatusBadRequest {
		// Hosts have no one error for a key that is in use, so look.
		if found, _, readErr := o.existing(ctx, key); readErr != nil {
			return readErr
		} else if found != "" {
			created, err = found, nil
			if found != want.String() {
				return ErrDeliveryConflict
			}
		}
	}
	if err != nil {
		return err
	}
	if created != want.String() {
		return fmt.Errorf("%w: delivery receipt CID mismatch", mailbox.ErrIntegrity)
	}
	return nil
}

func (o *Outgoing) create(ctx context.Context, key string, record json.RawMessage) (string, error) {
	body, err := json.Marshal(map[string]any{"space": wireSpaceURI(o.records.target), "repo": o.records.target.RepoDID,
		"collection": o.collection, "rkey": key, "record": record, "validate": false})
	if err != nil {
		return "", err
	}
	var id string
	err = o.records.withWriter(ctx, func(writer ScopedDoer) error {
		response, err := o.records.request(ctx, writer, http.MethodPost, createRecordEndpoint, nil, body, "application/json", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		id, _, err = o.receipt(response, key)
		return err
	})
	return id, err
}

// existing returns the CID and the content of what the member already left with
// this key, or "" for nothing.
func (o *Outgoing) existing(ctx context.Context, key string) (string, json.RawMessage, error) {
	query := targetQuery(o.records.target)
	query.Set("collection", o.collection)
	query.Set("rkey", key)
	var id string
	var value json.RawMessage
	err := o.records.withWriter(ctx, func(reader ScopedDoer) error {
		response, err := o.records.request(ctx, reader, http.MethodGet, getRecordEndpoint, query, nil, "", "application/json")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		id, value, err = o.receipt(response, key)
		return err
	})
	var absent *ProviderError
	if errors.As(err, &absent) && (absent.Code == "RecordNotFound" || absent.Code == "RepoNotFound") {
		return "", nil, nil
	}
	return id, value, err
}

func (o *Outgoing) receipt(response *http.Response, key string) (string, json.RawMessage, error) {
	if response.StatusCode != http.StatusOK {
		return "", nil, decodeProviderError(response)
	}
	var output struct {
		URI              string          `json:"uri"`
		CID              string          `json:"cid"`
		Commit           json.RawMessage `json:"commit"`
		ValidationStatus string          `json:"validationStatus"`
		Value            json.RawMessage `json:"value"`
	}
	if err := decodeStrictBounded(response.Body, maxJSONResponse, &output); err != nil {
		return "", nil, err
	}
	want, err := o.records.recordURI(o.collection, key)
	if err != nil || output.URI != wireSpaceURI(Target{SpaceURI: want, Epoch: o.records.target.Epoch}) || !validRecordCID(output.CID) {
		return "", nil, fmt.Errorf("%w: delivery receipt target mismatch", mailbox.ErrIntegrity)
	}
	return output.CID, output.Value, nil
}
