package atmail

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

const (
	maxMailRecordBytes  = 1 << 20
	maxStateRecordBytes = 128 << 10
	maxStateLabels      = 100
	maxNotesBytes       = 64 << 10
)

var (
	// ErrInvalidStoredRecord means a store mail, state, or retention record
	// breaks an Atmail version 1 rule.
	ErrInvalidStoredRecord = errors.New("atmail: invalid stored record")
)

// SentRecipient is one sender-private recipient entry stored only in the
// sender's own network.atmail.mail record.
type SentRecipient struct {
	DID  string `json:"did"`
	Role string `json:"role"`
}

// ReceivedProvenance records the authenticated source of the first import.
type ReceivedProvenance struct {
	Sender      string    `json:"sender"`
	DeliveryURI string    `json:"deliveryUri"`
	DeliveryCID string    `json:"deliveryCid"`
	ReceivedAt  time.Time `json:"receivedAt"`
}

// StoredMail is a validated network.atmail.mail record from the owner's store.
type StoredMail struct {
	RecordKey   string
	Message     Message
	BodyType    string
	EnvelopeCID string
	StoredAt    time.Time
	Received    *ReceivedProvenance
	Recipients  []SentRecipient
}

// StoredState is a validated network.atmail.state record from the owner's store.
type StoredState struct {
	RecordKey string
	Read      bool
	Placement string
	Labels    []string
	Notes     string
	SentAt    *time.Time
}

// RetentionMarker is the portable retention/suppression status record written
// alongside network.atmail.mail and network.atmail.state.
type RetentionMarker struct {
	RecordKey string
	Sender    string
	MessageID string
	Recipient string
	Status    string
}

// PreparedPair holds the validated records to commit atomically into the
// owner's network.atmail.store Space.
type PreparedPair struct {
	RecordKey   string
	EnvelopeCID string
	Mail        json.RawMessage
	State       json.RawMessage
	Retention   json.RawMessage
}

// BuildImportedPair builds the network.atmail.mail, network.atmail.state, and
// retention marker records for a validated incoming delivery.
func BuildImportedPair(ownerDID string, received Received, deliveryURI, deliveryCID string, now time.Time) (PreparedPair, error) {
	if _, err := syntax.ParseDID(ownerDID); err != nil || now.IsZero() || received.Envelope == nil || !validDeliveryURI(deliveryURI, received.Message.Sender) {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	parsedDeliveryCID, err := cid.Decode(deliveryCID)
	if err != nil || parsedDeliveryCID.Version() != 1 || parsedDeliveryCID.Prefix().Codec != cid.DagCBOR || parsedDeliveryCID.Prefix().MhType != sha256Multihash || parsedDeliveryCID.String() != deliveryCID {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	parsedEnvCID, err := cid.Decode(received.EnvelopeCID)
	if err != nil || parsedEnvCID.Version() != 1 || parsedEnvCID.Prefix().Codec != cid.DagCBOR || parsedEnvCID.Prefix().MhType != sha256Multihash || parsedEnvCID.String() != received.EnvelopeCID {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	rkey, err := MailRecordKey(received.Message.Sender, received.Message.ID)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	ts := now.UTC().Format("2006-01-02T15:04:05.000Z")
	mailObj := map[string]any{
		"$type":       MailCollection,
		"envelope":    received.Envelope,
		"envelopeCid": atdata.CIDLink(parsedEnvCID),
		"storedAt":    ts,
		"received": map[string]any{
			"sender":      received.Message.Sender,
			"deliveryUri": deliveryURI,
			"deliveryCid": atdata.CIDLink(parsedDeliveryCID),
			"receivedAt":  ts,
		},
	}
	if len(received.Context) > 0 {
		mailObj["context"] = received.Context
	}
	stateObj := map[string]any{
		"$type":     StateCollection,
		"read":      false,
		"placement": "inbox",
		"labels":    []any{},
	}
	return finalizePreparedPair(ownerDID, rkey, received.Message.Sender, received.Message.ID, received.EnvelopeCID, mailObj, stateObj)
}

// BuildSentPair builds the network.atmail.mail, network.atmail.state, and
// retention marker records for a confirmed outgoing send.
func BuildSentPair(ownerDID string, message Message, recipients []SentRecipient, sentAt, storedAt time.Time) (PreparedPair, error) {
	if _, err := syntax.ParseDID(ownerDID); err != nil || message.Sender != ownerDID || sentAt.IsZero() || storedAt.IsZero() || len(recipients) == 0 || len(recipients) > maxRecipients {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	envelope, err := Envelope(message)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	envCID, _, err := CID(envelope)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	rkey, err := MailRecordKey(message.Sender, message.ID)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	rawRecipients, err := encodeSentRecipients(message, recipients)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	mailObj := map[string]any{
		"$type":       MailCollection,
		"envelope":    envelope,
		"envelopeCid": atdata.CIDLink(envCID),
		"storedAt":    storedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
		"recipients":  rawRecipients,
	}
	stateObj := map[string]any{
		"$type":     StateCollection,
		"read":      true,
		"placement": "outbox",
		"labels":    []any{},
		"sentAt":    sentAt.UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	return finalizePreparedPair(ownerDID, rkey, message.Sender, message.ID, envCID.String(), mailObj, stateObj)
}

func finalizePreparedPair(ownerDID, rkey, senderDID, msgID, envelopeCID string, mailObj, stateObj map[string]any) (PreparedPair, error) {
	if _, encoded, err := CID(mailObj); err != nil || len(encoded) > maxMailRecordBytes {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	if _, encoded, err := CID(stateObj); err != nil || len(encoded) > maxStateRecordBytes {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	retentionObj := map[string]any{
		"$type":     RetentionCollection,
		"version":   int64(1),
		"sender":    senderDID,
		"messageId": msgID,
		"recipient": ownerDID,
		"status":    "retained",
	}
	mailJSON, err := json.Marshal(mailObj)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	stateJSON, err := json.Marshal(stateObj)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	retentionJSON, err := json.Marshal(retentionObj)
	if err != nil {
		return PreparedPair{}, ErrInvalidStoredRecord
	}
	if _, err := ReadStoredMail(ownerDID, rkey, mailJSON); err != nil {
		return PreparedPair{}, err
	}
	if _, err := ReadStoredState(rkey, stateJSON); err != nil {
		return PreparedPair{}, err
	}
	return PreparedPair{
		RecordKey:   rkey,
		EnvelopeCID: envelopeCID,
		Mail:        mailJSON,
		State:       stateJSON,
		Retention:   retentionJSON,
	}, nil
}

func encodeSentRecipients(message Message, recipients []SentRecipient) ([]any, error) {
	seen := make(map[string]string, len(recipients))
	list := make([]any, 0, len(recipients))
	for _, r := range recipients {
		if _, err := syntax.ParseDID(r.DID); err != nil || (r.Role != "to" && r.Role != "cc" && r.Role != "bcc") {
			return nil, ErrInvalidStoredRecord
		}
		if _, dup := seen[r.DID]; dup {
			return nil, ErrInvalidStoredRecord
		}
		seen[r.DID] = r.Role
		list = append(list, map[string]any{"did": r.DID, "role": r.Role})
	}
	for _, did := range message.To {
		if seen[did] != "to" {
			return nil, ErrInvalidStoredRecord
		}
	}
	for _, did := range message.Cc {
		if seen[did] != "cc" {
			return nil, ErrInvalidStoredRecord
		}
	}
	for did, role := range seen {
		if role == "to" && !slices.Contains(message.To, did) {
			return nil, ErrInvalidStoredRecord
		}
		if role == "cc" && !slices.Contains(message.Cc, did) {
			return nil, ErrInvalidStoredRecord
		}
		if role == "bcc" && (slices.Contains(message.To, did) || slices.Contains(message.Cc, did)) {
			return nil, ErrInvalidStoredRecord
		}
	}
	return list, nil
}

// ReadStoredMail validates one network.atmail.mail record stored at rkey in
// ownerDID's store Space.
func ReadStoredMail(ownerDID, rkey string, raw []byte) (StoredMail, error) {
	if _, err := syntax.ParseDID(ownerDID); err != nil || rkey == "" {
		return StoredMail{}, ErrInvalidStoredRecord
	}
	record, err := atdata.UnmarshalJSON(raw)
	if err != nil || record["$type"] != MailCollection {
		return StoredMail{}, ErrInvalidStoredRecord
	}
	if _, encoded, err := CID(record); err != nil || len(encoded) > maxMailRecordBytes {
		return StoredMail{}, ErrInvalidStoredRecord
	}
	link, ok := record["envelopeCid"].(atdata.CIDLink)
	envelope, isEnvelope := record["envelope"].(map[string]any)
	storedAt, storedErr := syntax.ParseDatetime(text(record, "storedAt"))
	if !ok || !isEnvelope || storedErr != nil {
		return StoredMail{}, ErrInvalidStoredRecord
	}
	if envelope["$type"] != envelopeType {
		return StoredMail{}, ErrUnsupportedDelivery
	}
	receivedEnv, err := readEnvelope(envelope, Ceilings())
	if err != nil || link.String() != receivedEnv.EnvelopeCID {
		return StoredMail{}, ErrInvalidStoredRecord
	}
	expectedKey, err := MailRecordKey(receivedEnv.Message.Sender, receivedEnv.Message.ID)
	if err != nil || expectedKey != rkey {
		return StoredMail{}, ErrInvalidStoredRecord
	}
	out := StoredMail{
		RecordKey:   rkey,
		Message:     receivedEnv.Message,
		BodyType:    receivedEnv.BodyType,
		EnvelopeCID: receivedEnv.EnvelopeCID,
		StoredAt:    storedAt.Time(),
	}
	if rawRec, present := record["received"]; present {
		recMap, ok := rawRec.(map[string]any)
		if !ok {
			return StoredMail{}, ErrInvalidStoredRecord
		}
		sender := text(recMap, "sender")
		deliveryURI := text(recMap, "deliveryUri")
		deliveryLink, ok := recMap["deliveryCid"].(atdata.CIDLink)
		receivedAt, timeErr := syntax.ParseDatetime(text(recMap, "receivedAt"))
		if sender != receivedEnv.Message.Sender || !validDeliveryURI(deliveryURI, sender) || !ok || deliveryLink.CID().Prefix().Codec != cid.DagCBOR || timeErr != nil {
			return StoredMail{}, ErrInvalidStoredRecord
		}
		out.Received = &ReceivedProvenance{
			Sender:      sender,
			DeliveryURI: deliveryURI,
			DeliveryCID: deliveryLink.String(),
			ReceivedAt:  receivedAt.Time(),
		}
	}
	if rawRecipients, present := record["recipients"]; present {
		if receivedEnv.Message.Sender != ownerDID {
			return StoredMail{}, ErrInvalidStoredRecord
		}
		items, ok := rawRecipients.([]any)
		if !ok || len(items) == 0 || len(items) > maxRecipients {
			return StoredMail{}, ErrInvalidStoredRecord
		}
		parsed := make([]SentRecipient, 0, len(items))
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				return StoredMail{}, ErrInvalidStoredRecord
			}
			parsed = append(parsed, SentRecipient{DID: text(entry, "did"), Role: text(entry, "role")})
		}
		if _, err := encodeSentRecipients(receivedEnv.Message, parsed); err != nil {
			return StoredMail{}, ErrInvalidStoredRecord
		}
		out.Recipients = parsed
	}
	if out.Received == nil && len(out.Recipients) == 0 {
		return StoredMail{}, ErrInvalidStoredRecord
	}
	return out, nil
}

// ReadStoredState validates one network.atmail.state record stored at rkey.
func ReadStoredState(rkey string, raw []byte) (StoredState, error) {
	if rkey == "" {
		return StoredState{}, ErrInvalidStoredRecord
	}
	record, err := atdata.UnmarshalJSON(raw)
	if err != nil || record["$type"] != StateCollection {
		return StoredState{}, ErrInvalidStoredRecord
	}
	if _, encoded, err := CID(record); err != nil || len(encoded) > maxStateRecordBytes {
		return StoredState{}, ErrInvalidStoredRecord
	}
	read, ok := record["read"].(bool)
	placement := text(record, "placement")
	rawLabels, labelsOK := list(record, "labels", maxStateLabels, false)
	if !ok || (placement != "inbox" && placement != "outbox") || !labelsOK {
		return StoredState{}, ErrInvalidStoredRecord
	}
	labels := make([]string, 0, len(rawLabels))
	seen := make(map[string]bool, len(rawLabels))
	for _, value := range rawLabels {
		label, ok := value.(string)
		if !ok || seen[label] {
			return StoredState{}, ErrInvalidStoredRecord
		}
		switch label {
		case "archive", "trash":
		case "screen":
			if placement != "inbox" {
				return StoredState{}, ErrInvalidStoredRecord
			}
		default:
			if !messageID.MatchString(label) {
				return StoredState{}, ErrInvalidStoredRecord
			}
		}
		seen[label] = true
		labels = append(labels, label)
	}
	out := StoredState{RecordKey: rkey, Read: read, Placement: placement, Labels: labels}
	if rawNotes, present := record["notes"]; present {
		notes, ok := rawNotes.(string)
		if !ok || len(notes) > maxNotesBytes {
			return StoredState{}, ErrInvalidStoredRecord
		}
		out.Notes = notes
	}
	if rawSentAt, present := record["sentAt"]; present {
		sentStr, ok := rawSentAt.(string)
		if !ok {
			return StoredState{}, ErrInvalidStoredRecord
		}
		parsed, err := syntax.ParseDatetime(sentStr)
		if err != nil {
			return StoredState{}, ErrInvalidStoredRecord
		}
		t := parsed.Time()
		out.SentAt = &t
	} else if placement == "outbox" {
		return StoredState{}, ErrInvalidStoredRecord
	}
	return out, nil
}

// ReadRetentionMarker validates a network.atmail.adapter.retention record.
func ReadRetentionMarker(ownerDID, rkey string, raw []byte) (RetentionMarker, error) {
	record, err := atdata.UnmarshalJSON(raw)
	if err != nil || record["$type"] != RetentionCollection {
		return RetentionMarker{}, ErrInvalidStoredRecord
	}
	version, ok := record["version"].(int64)
	status := text(record, "status")
	sender := text(record, "sender")
	msgID := text(record, "messageId")
	recipient := text(record, "recipient")
	if !ok || version != 1 || (status != "retained" && status != "deleted") || recipient != ownerDID {
		return RetentionMarker{}, ErrInvalidStoredRecord
	}
	expectedKey, err := MailRecordKey(sender, msgID)
	if err != nil || expectedKey != rkey {
		return RetentionMarker{}, ErrInvalidStoredRecord
	}
	return RetentionMarker{RecordKey: rkey, Sender: sender, MessageID: msgID, Recipient: recipient, Status: status}, nil
}

func validDeliveryURI(uri, senderDID string) bool {
	rest, ok := strings.CutPrefix(uri, "at:space/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 6 || parts[1] != MailboxSpaceType || parts[2] == "" || parts[3] != senderDID || parts[4] != DeliveryCollection || parts[5] == "" {
		return false
	}
	if _, err := syntax.ParseDID(parts[0]); err != nil {
		return false
	}
	if _, err := syntax.ParseRecordKey(parts[2]); err != nil || parts[2] == "*" {
		return false
	}
	_, err := syntax.ParseRecordKey(parts[5])
	return err == nil && parts[5] != "*"
}
