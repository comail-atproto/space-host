package atmail

import (
	"errors"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/rivo/uniseg"
)

const (
	envelopeType = "network.atmail.envelope"
	markdownType = "network.atmail.markdown"
	maxAncestors = 32
	maxFileName  = 255
)

var (
	// ErrInvalidDelivery means the record breaks an Atmail version 1 rule.
	ErrInvalidDelivery = errors.New("atmail: invalid delivery")
	// ErrUnsupportedDelivery means the record uses a protocol version or
	// envelope type this package does not read. It is not malformed.
	ErrUnsupportedDelivery = errors.New("atmail: unsupported delivery")
)

// Limits are the receiver's limits for one delivery. A recipient may advertise
// values below the protocol ceilings.
type Limits struct {
	DeliveryBytes, Attachments, AttachmentBytes, TotalAttachmentBytes int64
}

// Ceilings returns the Atmail version 1 protocol limits.
func Ceilings() Limits {
	return Limits{DeliveryBytes: maxDeliveryBytes, Attachments: 10, AttachmentBytes: 25 << 20, TotalAttachmentBytes: 25 << 20}
}

// Received is a validated delivery. Message.Extensions holds the contents
// fields that this package does not define. Markdown is empty when BodyType is
// not network.atmail.markdown; show such a message with a placeholder.
type Received struct {
	Message     Message
	BodyType    string
	EnvelopeCID string
	Envelope    map[string]any
	Context     []any
	// Earlier holds the same as Context, read. Only the author of this delivery
	// vouches for it.
	Earlier     []Received
	Attachments []atdata.Blob
}

// ReadDelivery validates one network.atmail.delivery record that authorDID
// wrote into the mailbox Space space. The caller must already have
// authenticated the record as written by authorDID. ReadDelivery does not fetch
// or check attachment bytes.
func ReadDelivery(space, authorDID string, raw []byte, limits Limits) (Received, error) {
	record, err := atdata.UnmarshalJSON(raw)
	if err != nil || record["$type"] != DeliveryCollection {
		return Received{}, ErrInvalidDelivery
	}
	version, ok := record["version"].(int64)
	if !ok || version < 1 {
		return Received{}, ErrInvalidDelivery
	}
	if _, err := syntax.ParseDatetime(text(record, "createdAt")); err != nil {
		return Received{}, ErrInvalidDelivery
	}
	link, ok := record["envelopeCid"].(atdata.CIDLink)
	envelope, isEnvelope := record["envelope"].(map[string]any)
	if !ok || !isEnvelope {
		return Received{}, ErrInvalidDelivery
	}
	context, ok := list(record, "context", maxAncestors, true)
	if !ok {
		return Received{}, ErrInvalidDelivery
	}
	if version != 1 || envelope["$type"] != envelopeType {
		return Received{}, ErrUnsupportedDelivery
	}
	if _, encoded, err := CID(record); err != nil || int64(len(encoded)) > limits.DeliveryBytes || !mailboxSpace(space) {
		return Received{}, ErrInvalidDelivery
	}
	received, err := readEnvelope(envelope, limits)
	if err != nil {
		return Received{}, err
	}
	// Context envelopes come from this sender, not from their claimed authors.
	// They must match the message's ancestors, in order, and count toward the
	// attachment limits.
	blobs := append([]atdata.Blob{}, received.Attachments...)
	ancestors, _ := list(envelope["contents"].(map[string]any), "ancestors", maxAncestors, true)
	previous := -1
	for _, item := range context {
		ancestor, ok := item.(map[string]any)
		if !ok || ancestor["$type"] != envelopeType {
			return Received{}, ErrInvalidDelivery
		}
		quoted, err := readEnvelope(ancestor, Ceilings())
		if err != nil {
			return Received{}, ErrInvalidDelivery
		}
		index := -1
		for i, value := range ancestors {
			ref := value.(map[string]any)
			if ref["envelopeCid"].(atdata.CIDLink).String() == quoted.EnvelopeCID && ref["sender"] == quoted.Message.Sender && ref["messageId"] == quoted.Message.ID {
				index = i
				break
			}
		}
		if index <= previous {
			return Received{}, ErrInvalidDelivery
		}
		previous = index
		received.Earlier = append(received.Earlier, quoted)
		blobs = append(blobs, quoted.Attachments...)
	}
	if !within(blobs, limits) || received.Message.Sender != authorDID || link.String() != received.EnvelopeCID {
		return Received{}, ErrInvalidDelivery
	}
	if len(context) > 0 {
		received.Context = context
	}
	return received, nil
}

func readEnvelope(envelope map[string]any, limits Limits) (Received, error) {
	contents, ok := envelope["contents"].(map[string]any)
	attachments, hasAttachments := list(envelope, "attachments", 10, false)
	if !ok || !hasAttachments || has(envelope, "bcc", "context") || has(contents, "bcc", "context") {
		return Received{}, ErrInvalidDelivery
	}
	message := Message{ID: text(contents, "messageId"), Sender: text(contents, "sender")}
	subject, hasSubject := contents["subject"].(string)
	created, err := syntax.ParseDatetime(text(contents, "createdAt"))
	if _, senderErr := syntax.ParseDID(message.Sender); senderErr != nil || err != nil || !messageID.MatchString(message.ID) ||
		!hasSubject || len(subject) > maxSubjectBytes || uniseg.GraphemeClusterCount(subject) > maxSubjectLength {
		return Received{}, ErrInvalidDelivery
	}
	message.Subject, message.CreatedAt = subject, created.Time()

	seen := map[string]bool{}
	for name, target := range map[string]*[]string{"to": &message.To, "cc": &message.Cc} {
		values, ok := list(contents, name, maxRecipients, false)
		if !ok {
			return Received{}, ErrInvalidDelivery
		}
		for _, value := range values {
			did, _ := value.(string)
			if _, err := syntax.ParseDID(did); err != nil || seen[did] {
				return Received{}, ErrInvalidDelivery
			}
			seen[did] = true
			*target = append(*target, did)
		}
	}
	if len(seen) > maxRecipients {
		return Received{}, ErrInvalidDelivery
	}

	body, ok := contents["body"].(map[string]any)
	bodyType := text(body, "$type")
	nsid, fragment, _ := strings.Cut(bodyType, "#")
	if _, err := syntax.ParseNSID(nsid); !ok || err != nil || fragment == "main" || strings.Contains(fragment, "#") || has(body, "bcc") {
		return Received{}, ErrInvalidDelivery
	}
	if bodyType == markdownType {
		markdown, ok := body["text"].(string)
		if !ok || len(markdown) > maxMarkdownBytes {
			return Received{}, ErrInvalidDelivery
		}
		message.Markdown = markdown
	}

	ancestors, ok := list(contents, "ancestors", maxAncestors, true)
	if !ok {
		return Received{}, ErrInvalidDelivery
	}
	for _, value := range ancestors {
		ref, _ := value.(map[string]any)
		link, ok := ref["envelopeCid"].(atdata.CIDLink)
		key := text(ref, "sender") + " " + text(ref, "messageId")
		if _, err := syntax.ParseDID(text(ref, "sender")); err != nil || !ok || link.CID().Prefix().Codec != cid.DagCBOR ||
			!messageID.MatchString(text(ref, "messageId")) || seen["ancestor "+key] || key == message.Sender+" "+message.ID {
			return Received{}, ErrInvalidDelivery
		}
		seen["ancestor "+key] = true
		message.Ancestors = append(message.Ancestors, MessageRef{
			Sender:      text(ref, "sender"),
			MessageID:   text(ref, "messageId"),
			EnvelopeCID: link.String(),
		})
	}

	// Every attachment has exactly one description, and blobs appear only in
	// the attachments array.
	files, ok := list(contents, "files", 10, false)
	if !ok || len(files) != len(attachments) || containsBlob(contents) {
		return Received{}, ErrInvalidDelivery
	}
	names := make(map[int64]string, len(files))
	for _, value := range files {
		file, _ := value.(map[string]any)
		index, ok := file["attachment"].(int64)
		name, hasName := file["name"].(string)
		if !ok || !hasName || len(name) > maxFileName || index < 0 || index >= int64(len(attachments)) {
			return Received{}, ErrInvalidDelivery
		}
		if _, twice := names[index]; twice {
			return Received{}, ErrInvalidDelivery
		}
		names[index] = name
	}
	received := Received{BodyType: bodyType}
	for index, value := range attachments {
		blob, ok := value.(atdata.Blob)
		if !ok {
			return Received{}, ErrInvalidDelivery
		}
		received.Attachments = append(received.Attachments, blob)
		message.Files = append(message.Files, File{Name: names[int64(index)], Blob: blob})
	}
	if !within(received.Attachments, limits) {
		return Received{}, ErrInvalidDelivery
	}
	for name, value := range envelope {
		if name != "attachments" && containsBlob(value) {
			return Received{}, ErrInvalidDelivery
		}
	}
	for name, value := range contents {
		switch name {
		case "messageId", "sender", "to", "cc", "subject", "body", "files", "createdAt", "ancestors":
		default:
			if message.Extensions == nil {
				message.Extensions = map[string]any{}
			}
			message.Extensions[name] = value
		}
	}
	id, _, err := CID(envelope)
	if err != nil {
		return Received{}, ErrInvalidDelivery
	}
	received.Message, received.EnvelopeCID, received.Envelope = message, id.String(), envelope
	return received, nil
}

// within reports whether the attachments fit the count and size limits. Each
// position counts, even when two positions hold the same blob.
func within(blobs []atdata.Blob, limits Limits) bool {
	var total int64
	for _, blob := range blobs {
		total += blob.Size
		if blob.Size < 0 || blob.Size > limits.AttachmentBytes || total > limits.TotalAttachmentBytes {
			return false
		}
	}
	return int64(len(blobs)) <= limits.Attachments
}

// mailboxSpace accepts both spellings of a Space reference:
// at:space/{did}/{type}/{key} and at://{did}/space/{type}/{key}.
func mailboxSpace(space string) bool {
	var parts []string
	if rest, ok := strings.CutPrefix(space, "at:space/"); ok {
		parts = strings.Split(rest, "/")
	} else if rest, ok := strings.CutPrefix(space, "at://"); ok {
		parts = strings.Split(rest, "/")
		if len(parts) != 4 || parts[1] != "space" {
			return false
		}
		parts = []string{parts[0], parts[2], parts[3]}
	}
	if len(parts) != 3 || parts[1] != MailboxSpaceType || parts[2] == "" {
		return false
	}
	_, err := syntax.ParseDID(parts[0])
	return err == nil
}

func text(object map[string]any, name string) string {
	value, _ := object[name].(string)
	return value
}

func has(object map[string]any, names ...string) bool {
	for _, name := range names {
		if _, ok := object[name]; ok {
			return true
		}
	}
	return false
}

func list(object map[string]any, name string, limit int, optional bool) ([]any, bool) {
	value, present := object[name]
	if !present {
		return nil, optional
	}
	values, ok := value.([]any)
	return values, ok && len(values) <= limit
}

func containsBlob(value any) bool {
	switch v := value.(type) {
	case atdata.Blob:
		return true
	case map[string]any:
		if v["$type"] == "blob" {
			return true
		}
		for _, item := range v {
			if containsBlob(item) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if containsBlob(item) {
				return true
			}
		}
	}
	return false
}
