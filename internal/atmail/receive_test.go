package atmail

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
)

const (
	annaDID  = "did:web:anna.example"
	benDID   = "did:web:ben.example"
	benSpace = "at:space/" + benDID + "/network.atmail.mailbox/summer"
)

// offer is one delivery from Anna to Ben that a test can bend before a reader
// sees it. Its envelope CID is worked out after the change, so a refused
// delivery is refused for the change and not for a stale CID.
type offer struct {
	space, author              string
	limits                     Limits
	record, envelope, contents map[string]any
	envelopeCID                any
}

func (o *offer) body() map[string]any { return o.contents["body"].(map[string]any) }
func (o *offer) files() []any         { return o.contents["files"].([]any) }
func (o *offer) ancestors() []any     { return o.contents["ancestors"].([]any) }
func (o *offer) context() []any       { return o.record["context"].([]any) }

// useUnknownBody swaps the body for a type this package does not define.
func (o *offer) useUnknownBody() {
	o.contents["body"] = map[string]any{"$type": "example.trip.plan", "stops": int64(3)}
}

func uuid(n int) string { return fmt.Sprintf("%08d-0000-4000-8000-000000000000", n) }

func file(content string, size int64) atdata.Blob {
	id, err := cid.NewPrefixV1(cid.Raw, sha256Multihash).Sum([]byte(content))
	if err != nil {
		panic(err)
	}
	return atdata.Blob{Ref: atdata.CIDLink(id), MimeType: "text/plain", Size: size}
}

// attach replaces an envelope's files with one described file per blob.
func attach(envelope map[string]any, blobs ...atdata.Blob) {
	attachments, files := []any{}, []any{}
	for i, blob := range blobs {
		attachments = append(attachments, blob)
		files = append(files, map[string]any{"attachment": int64(i), "name": fmt.Sprintf("file-%d.txt", i)})
	}
	envelope["attachments"] = attachments
	envelope["contents"].(map[string]any)["files"] = files
}

func reference(t *testing.T, envelope map[string]any) map[string]any {
	t.Helper()
	id, _, err := CID(envelope)
	if err != nil {
		t.Fatal(err)
	}
	contents := envelope["contents"].(map[string]any)
	return map[string]any{"sender": contents["sender"], "messageId": contents["messageId"], "envelopeCid": atdata.CIDLink(id)}
}

// newOffer returns a valid third message in a conversation. It has one file
// and carries both earlier messages as context.
func newOffer(t *testing.T) *offer {
	t.Helper()
	var earlier, references []any
	for i, sender := range []string{annaDID, benDID} {
		envelope := mustEnvelope(t, Message{ID: uuid(i + 1), Sender: sender, To: []string{"did:web:cleo.example"}, Subject: "Trip", Markdown: fmt.Sprintf("Message %d", i+1), CreatedAt: created})
		earlier, references = append(earlier, envelope), append(references, reference(t, envelope))
	}
	envelope := mustEnvelope(t, Message{ID: uuid(3), Sender: annaDID, To: []string{benDID}, Cc: []string{"did:web:cleo.example"}, Subject: "Trip", Markdown: "See you at *ten*.", CreatedAt: created})
	attach(envelope, file("map", 40))
	contents := envelope["contents"].(map[string]any)
	contents["ancestors"] = references
	return &offer{
		space: benSpace, author: annaDID, limits: Ceilings(), envelope: envelope, contents: contents,
		record: map[string]any{"$type": DeliveryCollection, "version": int64(1), "envelope": envelope, "createdAt": "2026-12-30T08:15:00.000Z", "context": earlier},
	}
}

func (o *offer) read(t *testing.T) (Received, error) {
	t.Helper()
	o.record["envelopeCid"] = o.envelopeCID
	if o.envelopeCID == nil {
		id, _, err := CID(o.envelope)
		if err != nil {
			t.Fatal(err)
		}
		o.record["envelopeCid"] = atdata.CIDLink(id)
	}
	raw, err := json.Marshal(o.record)
	if err != nil {
		t.Fatal(err)
	}
	return ReadDelivery(o.space, o.author, raw, o.limits)
}

func TestReadDeliveryAccepts(t *testing.T) {
	for name, change := range map[string]func(*offer){
		"a reply with a file and context": func(*offer) {},
		"the internal Space spelling":     func(o *offer) { o.space = "at://" + benDID + "/space/network.atmail.mailbox/summer" },
		"no context for known ancestors":  func(o *offer) { delete(o.record, "context") },
		"context for only one ancestor":   func(o *offer) { o.record["context"] = o.context()[1:] },
		"a new conversation":              func(o *offer) { delete(o.contents, "ancestors"); delete(o.record, "context") },
		"no files":                        func(o *offer) { attach(o.envelope) },
		"the same file twice":             func(o *offer) { attach(o.envelope, file("map", 40), file("map", 40)) },
		"files that just fit":             func(o *offer) { attach(o.envelope, file("a", 20<<20), file("b", 5<<20)) },
		"an empty subject and body":       func(o *offer) { o.contents["subject"], o.body()["text"] = "", "" },
		"a subject at the limit":          func(o *offer) { o.contents["subject"] = strings.Repeat("ø", 256) },
		"a hidden recipient":              func(o *offer) { o.contents["to"], o.contents["cc"] = []any{annaDID}, []any{} },
		"only hidden recipients":          func(o *offer) { o.contents["to"], o.contents["cc"] = []any{}, []any{} },
		"a body type it does not know":    (*offer).useUnknownBody,
		"fields it does not know":         func(o *offer) { o.record["x"], o.envelope["x"], o.contents["x"], o.body()["x"] = "1", "2", "3", "4" },
		"header names inside the body":    func(o *offer) { o.body()["sender"], o.body()["subject"] = benDID, "Not this" },
	} {
		o := newOffer(t)
		change(o)
		got, err := o.read(t)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Message.Sender != annaDID || got.Message.Subject != o.contents["subject"] {
			t.Errorf("%s: headers came from the wrong place: %+v", name, got.Message)
		}
	}
}

func TestReadDeliveryRefuses(t *testing.T) {
	many := func(n int, item func(int) any) []any {
		items := make([]any, n)
		for i := range items {
			items[i] = item(i)
		}
		return items
	}
	person := func(i int) any { return fmt.Sprintf("did:web:guest%d.example", i) }
	for name, change := range map[string]func(*offer){
		// Who wrote it and where.
		"another account wrote it":      func(o *offer) { o.author = "did:web:mallory.example" },
		"another Space type":            func(o *offer) { o.space = "at:space/" + benDID + "/email.atmos.mailbox/primary" },
		"a Space with no key":           func(o *offer) { o.space = "at:space/" + benDID + "/network.atmail.mailbox/" },
		"a Space owned by no DID":       func(o *offer) { o.space = "at:space/ben.example/network.atmail.mailbox/summer" },
		"a malformed internal Space":    func(o *offer) { o.space = "at://" + benDID + "/room/network.atmail.mailbox/summer" },
		"a body that claims the sender": func(o *offer) { o.contents["sender"], o.body()["sender"] = benDID, annaDID },

		// The delivery record.
		"another record type":       func(o *offer) { o.record["$type"] = "network.atmail.mail" },
		"version zero":              func(o *offer) { o.record["version"] = int64(0) },
		"a version as text":         func(o *offer) { o.record["version"] = "1" },
		"no delivery time":          func(o *offer) { delete(o.record, "createdAt") },
		"no envelope":               func(o *offer) { delete(o.record, "envelope") },
		"the CID of other content":  func(o *offer) { o.envelopeCID = o.ancestors()[0].(map[string]any)["envelopeCid"] },
		"a CID as text":             func(o *offer) { o.envelopeCID = "not a link" },
		"a delivery over its limit": func(o *offer) { o.limits.DeliveryBytes = 400 },

		// Headers. An unknown body never excuses a bad header.
		"an uppercase message ID":  func(o *offer) { o.contents["messageId"] = "ABCDEF00-0000-4000-8000-000000000000" },
		"a version 7 message ID":   func(o *offer) { o.contents["messageId"] = "00000003-0000-7000-8000-000000000000" },
		"a wrong UUID variant":     func(o *offer) { o.contents["messageId"] = "00000003-0000-4000-c000-000000000000" },
		"a handle as the sender":   func(o *offer) { o.useUnknownBody(); o.contents["sender"] = "anna.example"; o.author = "anna.example" },
		"no subject":               func(o *offer) { o.useUnknownBody(); delete(o.contents, "subject") },
		"a subject over 256 runes": func(o *offer) { o.useUnknownBody(); o.contents["subject"] = strings.Repeat("a", 257) },
		"a creation time in words": func(o *offer) { o.useUnknownBody(); o.contents["createdAt"] = "this morning" },
		"recipients as text":       func(o *offer) { o.useUnknownBody(); o.contents["to"] = benDID },
		"a handle as a recipient":  func(o *offer) { o.useUnknownBody(); o.contents["cc"] = []any{"cleo.example"} },
		"one person in To and Cc":  func(o *offer) { o.contents["cc"] = []any{benDID} },
		"101 people in all": func(o *offer) {
			o.contents["to"], o.contents["cc"] = many(60, person), many(41, func(i int) any { return person(60 + i) })
		},
		"101 people in To": func(o *offer) { o.contents["to"] = many(101, person) },
		"headers only in the body": func(o *offer) {
			o.body()["subject"] = o.contents["subject"]
			delete(o.contents, "subject")
		},
		"a typed contents object with no headers": func(o *offer) {
			o.envelope["contents"] = map[string]any{"$type": "example.trip.contents", "body": o.body()}
			delete(o.record, "context")
		},
		"a text envelope":        func(o *offer) { o.envelope["contents"] = "hello" },
		"Bcc in the envelope":    func(o *offer) { o.envelope["bcc"] = []any{benDID} },
		"Bcc in the contents":    func(o *offer) { o.contents["bcc"] = []any{benDID} },
		"Bcc in the body":        func(o *offer) { o.body()["bcc"] = []any{benDID} },
		"context in the message": func(o *offer) { o.envelope["context"] = o.context() },

		// The body.
		"a body with no type":       func(o *offer) { delete(o.body(), "$type") },
		"a body type tagged main":   func(o *offer) { o.body()["$type"] = "example.trip.plan#main" },
		"a body type with two tags": func(o *offer) { o.body()["$type"] = "example.trip.plan#a#b" },
		"Markdown with no text":     func(o *offer) { delete(o.body(), "text") },
		"Markdown over 256 KiB":     func(o *offer) { o.body()["text"] = strings.Repeat("a", maxMarkdownBytes+1) },

		// Files.
		"no file list":               func(o *offer) { o.useUnknownBody(); delete(o.contents, "files") },
		"no attachment list":         func(o *offer) { attach(o.envelope); delete(o.envelope, "attachments") },
		"an attachment that is text": func(o *offer) { o.envelope["attachments"] = []any{"map"} },
		"a file nobody described":    func(o *offer) { o.contents["files"] = []any{} },
		"a file with no name":        func(o *offer) { o.useUnknownBody(); delete(o.files()[0].(map[string]any), "name") },
		"a very long file name":      func(o *offer) { o.files()[0].(map[string]any)["name"] = strings.Repeat("a", 256) },
		"a file that is not there":   func(o *offer) { o.files()[0].(map[string]any)["attachment"] = int64(1) },
		"a negative file index":      func(o *offer) { o.files()[0].(map[string]any)["attachment"] = int64(-1) },
		"one file described twice": func(o *offer) {
			attach(o.envelope, file("a", 1), file("b", 1))
			o.files()[1].(map[string]any)["attachment"] = int64(0)
		},
		"a file of unknown size":       func(o *offer) { attach(o.envelope, file("a", -1)) },
		"a file in the body":           func(o *offer) { o.body()["picture"] = []any{map[string]any{"image": file("a", 1)}} },
		"a file elsewhere in contents": func(o *offer) { o.contents["cover"] = file("a", 1) },
		"a file beside the contents":   func(o *offer) { o.envelope["cover"] = file("a", 1) },
		"a file over 25 MiB":           func(o *offer) { attach(o.envelope, file("a", 25<<20+1)) },
		"one file twice over 25 MiB":   func(o *offer) { attach(o.envelope, file("a", 13<<20), file("a", 13<<20)) },
		"any file when none is wanted": func(o *offer) { o.limits.Attachments = 0 },

		// References to earlier messages.
		"33 ancestors": func(o *offer) {
			o.useUnknownBody()
			link := o.ancestors()[0].(map[string]any)["envelopeCid"]
			o.contents["ancestors"] = many(33, func(i int) any {
				return map[string]any{"sender": benDID, "messageId": uuid(100 + i), "envelopeCid": link}
			})
			delete(o.record, "context")
		},
		"an ancestor with no sender": func(o *offer) { o.useUnknownBody(); delete(o.ancestors()[0].(map[string]any), "sender") },
		"an ancestor CID as text": func(o *offer) {
			o.ancestors()[0].(map[string]any)["envelopeCid"] = "not a link"
			delete(o.record, "context")
		},
		"an ancestor with a bad ID": func(o *offer) { o.ancestors()[0].(map[string]any)["messageId"] = "first"; delete(o.record, "context") },
		"an ancestor listed twice":  func(o *offer) { o.contents["ancestors"] = append(o.ancestors(), o.ancestors()[0]) },
		"itself as an ancestor":     func(o *offer) { o.ancestors()[0].(map[string]any)["messageId"] = uuid(3); delete(o.record, "context") },
		"a file as an ancestor": func(o *offer) {
			o.ancestors()[0].(map[string]any)["envelopeCid"] = file("a", 1).Ref
			delete(o.record, "context")
		},

		// Earlier messages carried as context.
		"context out of order":            func(o *offer) { o.record["context"] = []any{o.context()[1], o.context()[0]} },
		"context given twice":             func(o *offer) { o.record["context"] = append(o.context(), o.context()[1]) },
		"context over 32 messages":        func(o *offer) { o.record["context"] = many(33, func(int) any { return o.context()[0] }) },
		"context that is not a list":      func(o *offer) { o.record["context"] = "earlier" },
		"context that was changed":        func(o *offer) { o.context()[0].(map[string]any)["contents"].(map[string]any)["subject"] = "Changed" },
		"context with no reference":       func(o *offer) { o.contents["ancestors"] = o.ancestors()[1:] },
		"context by another author":       func(o *offer) { o.ancestors()[0].(map[string]any)["sender"] = benDID },
		"a private record as context":     func(o *offer) { o.context()[0].(map[string]any)["$type"] = "network.atmail.mail"; o.quoteFiles() },
		"context inside context":          func(o *offer) { o.context()[1].(map[string]any)["context"] = []any{o.context()[0]} },
		"context over the size it allows": func(o *offer) { o.limits.DeliveryBytes = 1000 },
		"context files over the count":    func(o *offer) { o.quoteFiles(file("a", 1)); o.limits.Attachments = 1 },
		"context files over the total":    func(o *offer) { o.quoteFiles(file("a", 25<<20)) },
		"a context file over its limit":   func(o *offer) { o.quoteFiles(file("a", 100)); o.limits.AttachmentBytes = 50 },
	} {
		o := newOffer(t)
		change(o)
		if _, err := o.read(t); !errors.Is(err, ErrInvalidDelivery) {
			t.Errorf("%s: got %v, want ErrInvalidDelivery", name, err)
		}
	}
}

// quoteFiles gives the first context message files and updates its reference.
func (o *offer) quoteFiles(blobs ...atdata.Blob) {
	envelope := o.context()[0].(map[string]any)
	attach(envelope, blobs...)
	id, _, err := CID(envelope)
	if err != nil {
		panic(err)
	}
	o.ancestors()[0].(map[string]any)["envelopeCid"] = atdata.CIDLink(id)
}

func TestReadDeliveryCountsContextTowardLimits(t *testing.T) {
	o := newOffer(t)
	o.quoteFiles(file("a", 50))
	o.limits.Attachments, o.limits.AttachmentBytes, o.limits.TotalAttachmentBytes = 2, 50, 90
	if _, err := o.read(t); err != nil {
		t.Fatalf("a delivery at every limit was refused: %v", err)
	}
	o.limits.TotalAttachmentBytes = 89
	if _, err := o.read(t); !errors.Is(err, ErrInvalidDelivery) {
		t.Fatalf("a delivery one byte over was accepted: %v", err)
	}
}

func TestReadDeliveryReportsUnsupportedKinds(t *testing.T) {
	for name, change := range map[string]func(*offer){
		"a later version":       func(o *offer) { o.record["version"] = int64(2) },
		"another envelope type": func(o *offer) { o.envelope["$type"] = "example.sealed.envelope" },
	} {
		o := newOffer(t)
		change(o)
		if _, err := o.read(t); !errors.Is(err, ErrUnsupportedDelivery) {
			t.Errorf("%s: got %v, want ErrUnsupportedDelivery", name, err)
		}
	}
}

func TestReadDeliveryReturnsWhatDeliveryBuilt(t *testing.T) {
	message := valid()
	message.Extensions = map[string]any{"emailAtmos": map[string]any{"html": "<p>notes</p>"}}
	raw, err := Delivery(message, created.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadDelivery(benSpace, message.Sender, raw, Ceilings())
	if err != nil {
		t.Fatal(err)
	}
	if got.Message.ID != message.ID || got.Message.Markdown != message.Markdown || got.Message.To[0] != message.To[0] ||
		got.BodyType != "network.atmail.markdown" || !got.Message.CreatedAt.Equal(created) ||
		got.Message.Extensions["emailAtmos"].(map[string]any)["html"] != "<p>notes</p>" {
		t.Fatalf("read back %+v", got)
	}
}
