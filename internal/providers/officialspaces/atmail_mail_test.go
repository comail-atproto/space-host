package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	letterOne = "0b8f6c1e-5d0a-4a3b-9c77-2f6f1f0c9a11"
	letterTwo = "4f1f7a52-90c3-4c0e-8a8e-6b7f4f7f2b22"
)

// atmailHost plays the host of the sender, which holds the records and files that
// they left in one mailbox.
type atmailHost struct {
	t       *testing.T
	records map[string]json.RawMessage
	blobs   map[string]string
	lost    bool
	calls   []string
}

type atmailHostWriter struct{ host *atmailHost }

func (w atmailHostWriter) AcquireWriter(context.Context, Target) (ScopedDoer, error) {
	return &scriptedDoer{handle: w.host.answer}, nil
}

func newAtmailHost(t *testing.T) *atmailHost {
	return &atmailHost{t: t, records: map[string]json.RawMessage{}, blobs: map[string]string{}}
}

func (h *atmailHost) outgoing(limits atmail.Limits) *AtmailOutgoing {
	h.t.Helper()
	out, err := NewAtmailOutgoing(OutgoingConfig{Origin: "https://sender.example", SenderDID: testDID, SpaceURI: atmailTestSpace}, limits, atmailHostWriter{h})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *atmailHost) incoming() *IncomingMailbox {
	h.t.Helper()
	private, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		h.t.Fatal(err)
	}
	public, _ := private.PublicKey()
	lane := func(origin, repo string) *atmailScriptSource {
		return &atmailScriptSource{check: func(target Target) bool {
			return target == Target{Origin: origin, SpaceURI: atmailTestSpace, RepoDID: repo, Epoch: AtmailMailboxPinnedEpoch}
		}, handle: h.answer}
	}
	incoming, err := NewAtmailIncoming(IncomingConfig{Origin: "https://member.example", SpaceURI: atmailTestSpace, RepoSigningKeys: &atmailFixtureKeys{writerOrigin: "https://sender.example", issuer: public}},
		lane("https://member.example", testSpaceDID), lane("https://sender.example", testDID))
	if err != nil {
		h.t.Fatal(err)
	}
	return incoming
}

func (h *atmailHost) answer(r *http.Request, endpoint string) (*http.Response, error) {
	h.calls = append(h.calls, strings.TrimPrefix(endpoint, "com.atproto."))
	query, uri := r.URL.Query(), func(key string) string {
		return atmailTestSpace + "/" + testDID + "/" + atmail.DeliveryCollection + "/" + key
	}
	switch endpoint {
	case uploadBlobEndpoint:
		data, _ := io.ReadAll(r.Body)
		id := testBlobCID(h.t, data)
		h.blobs[id] = string(data)
		return jsonResponse(r, http.StatusOK, fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":%q},"mimeType":%q,"size":%d}}`, id, r.Header.Get("Content-Type"), len(data))), nil
	case createRecordEndpoint:
		var input struct {
			Space, RKey string
			Record      json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Space != spaceuri.Wire(atmailTestSpace) {
			h.t.Error("create", input, err)
		}
		if h.records[input.RKey] != nil {
			return jsonResponse(r, http.StatusBadRequest, `{"error":"InvalidRequest"}`), nil
		}
		h.records[input.RKey] = input.Record
		if h.lost {
			return nil, errors.New("connection reset")
		}
		return jsonResponse(r, http.StatusOK, fmt.Sprintf(`{"uri":%q,"cid":%q}`, spaceuri.Wire(uri(input.RKey)), h.cid(input.RKey))), nil
	case listRecordsEndpoint:
		var records []string
		for key := range h.records {
			records = append(records, fmt.Sprintf(`{"collection":%q,"rkey":%q,"cid":%q}`, atmail.DeliveryCollection, key, h.cid(key)))
		}
		return jsonResponse(r, http.StatusOK, `{"records":[`+strings.Join(records, ",")+`]}`), nil
	case getRecordEndpoint:
		key := query.Get("rkey")
		if h.records[key] == nil {
			return jsonResponse(r, http.StatusBadRequest, `{"error":"RecordNotFound"}`), nil
		}
		response := jsonResponse(r, http.StatusOK, fmt.Sprintf(`{"uri":%q,"cid":%q,"value":%s}`, spaceuri.Wire(uri(key)), h.cid(key), h.records[key]))
		if r.URL.Query().Get("repo") == testDID && len(h.calls) > 1 && h.calls[len(h.calls)-2] == "read" {
			value, _ := atdata.UnmarshalJSON(h.records[key])
			_, encoded, _ := atmail.CID(value)
			response.Body = &spacesdk.RecordBody{ReadCloser: io.NopCloser(strings.NewReader("{}")), Record: spacesdk.VerifiedRecord{URI: uri(key), CID: h.cid(key), Value: encoded}}
		}
		return response, nil
	case getBlobEndpoint:
		data, found := h.blobs[query.Get("cid")]
		if !found {
			return jsonResponse(r, http.StatusBadRequest, `{"error":"BlobNotFound"}`), nil
		}
		return rawResponse(r, http.StatusOK, "application/octet-stream", data), nil
	}
	return nil, errors.New("unexpected " + endpoint)
}

func (h *atmailHost) cid(key string) string {
	value, err := atdata.UnmarshalJSON(h.records[key])
	if err != nil {
		h.t.Fatal(err)
	}
	id, _, err := atmail.CID(value)
	if err != nil {
		h.t.Fatal(err)
	}
	return id.String()
}

func (h *atmailHost) read(key string) (atmail.Letter, error) {
	h.calls = append(h.calls, "read")
	return h.incoming().Letter(h.t.Context(), testDID, IncomingKey{Key: key, CID: h.cid(key)})
}

func atmailLetter(id string) atmail.Letter {
	return atmail.Letter{MessageID: id, EmailID: id + "@mail.example", To: []string{testSpaceDID}, Cc: []string{}, Subject: "Trip", Markdown: "See you at **ten**.", CreatedAt: time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC),
		Files: []atmail.LetterFile{{Name: "plan.txt", MIMEType: "text/plain", Data: []byte("train at nine")}, {Name: "map.png", MIMEType: "image/png", Data: []byte("not really")}}}
}

func TestAtmailLetterArrivesAsItWasSent(t *testing.T) {
	host, at := newAtmailHost(t), time.Date(2027, 1, 2, 10, 0, 1, 0, time.UTC)
	out := host.outgoing(atmail.Ceilings())
	host.lost = true
	if err := out.Leave(t.Context(), atmailLetter(letterOne), at); err == nil {
		t.Fatal("a lost answer was reported as delivered")
	}
	host.lost = false
	for range 2 {
		if err := out.Leave(t.Context(), atmailLetter(letterOne), at); err != nil || len(host.records) != 1 {
			t.Fatal(err, len(host.records))
		}
	}
	changed := atmailLetter(letterOne)
	changed.Markdown = "Another text"
	if err := out.Leave(t.Context(), changed, at); !errors.Is(err, ErrDeliveryConflict) {
		t.Fatal("another text took over the message", err)
	}
	keys, more, err := host.incoming().Keys(t.Context(), testDID, "")
	if err != nil || more || len(keys) != 1 || keys[0].Key != letterOne {
		t.Fatal(keys, more, err)
	}
	got, err := host.read(letterOne)
	want := atmailLetter(letterOne)
	want.Sender, want.EmailID, want.EnvelopeCID = testDID, "", got.EnvelopeCID
	if err != nil || got.EnvelopeCID == "" || !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v %v\nwant %+v", got, err, want)
	}

	// An answer in the same mailbox names the first message, which only says its ID.
	// A message that the recipient never got is left out.
	answer := atmailLetter(letterTwo)
	answer.Files, answer.Parents = nil, []atmail.LetterRef{{Sender: testDID, MessageID: "11111111-2222-4333-8444-555555555555"}, {Sender: testDID, MessageID: letterOne}}
	if err := out.Leave(t.Context(), answer, at); err != nil {
		t.Fatal(err)
	}
	own, err := out.Own(t.Context(), letterOne)
	if err != nil || own == nil || own.EmailID() != letterOne+"@mail.example" {
		t.Fatal(own, err)
	}
	if got, err = host.read(letterTwo); err != nil || len(got.Parents) != 1 || got.Parents[0] != (atmail.LetterRef{Sender: testDID, MessageID: letterOne, EnvelopeCID: own.EnvelopeCID}) {
		t.Fatalf("parents %+v %v", got.Parents, err)
	}
}

// Somebody who is new in a conversation gets the same message as the others, or an
// answer to all would name a message that they do not have.
func TestAtmailLetterIsTheSameForSomebodyNew(t *testing.T) {
	old, new, at := newAtmailHost(t), newAtmailHost(t), time.Date(2027, 1, 2, 10, 0, 1, 0, time.UTC)
	if err := old.outgoing(atmail.Ceilings()).Leave(t.Context(), atmailLetter(letterOne), at); err != nil {
		t.Fatal(err)
	}
	second := atmailLetter(letterTwo)
	second.Parents = []atmail.LetterRef{{Sender: testDID, MessageID: letterOne}}
	var envelopes []string
	for _, pair := range [][2]*atmailHost{{old, new}, {new, old}} {
		if err := pair[0].outgoing(atmail.Ceilings()).Leave(t.Context(), second, at, pair[1].outgoing(atmail.Ceilings())); err != nil {
			t.Fatal(err)
		}
		got, err := pair[0].read(letterTwo)
		if err != nil || len(got.Parents) != 1 {
			t.Fatal(got.Parents, err)
		}
		envelopes = append(envelopes, got.EnvelopeCID)
	}
	if envelopes[0] != envelopes[1] {
		t.Fatal("two people got two messages with one ID", envelopes)
	}
}

func TestAtmailLetterBringsEarlierMessages(t *testing.T) {
	host, at := newAtmailHost(t), time.Date(2027, 1, 2, 10, 0, 1, 0, time.UTC)
	out := host.outgoing(atmail.Ceilings())
	first, second := atmailLetter(letterOne), atmailLetter(letterTwo)
	second.Files, second.Parents = nil, []atmail.LetterRef{{Sender: testDID, MessageID: letterOne}}
	for _, letter := range []atmail.Letter{first, second} {
		if err := out.Leave(t.Context(), letter, at); err != nil {
			t.Fatal(err)
		}
	}
	// Comail sends no earlier messages along, but other apps do.
	var one, two map[string]any
	_ = json.Unmarshal(host.records[letterOne], &one)
	_ = json.Unmarshal(host.records[letterTwo], &two)
	two["context"] = []any{one["envelope"]}
	host.records[letterTwo], _ = json.Marshal(two)
	got, err := host.read(letterTwo)
	if err != nil || len(got.Earlier) != 1 || got.Earlier[0].Markdown != first.Markdown || len(got.Earlier[0].Files) != 2 || string(got.Earlier[0].Files[0].Data) != "train at nine" {
		t.Fatalf("%+v %v", got.Earlier, err)
	}
	// A file that is gone, also one of an earlier message, refuses all of it.
	for id, data := range host.blobs {
		delete(host.blobs, id)
		if _, err := host.read(letterTwo); !errors.Is(err, ErrInvalidDelivery) {
			t.Fatal("a missing file was not noticed", err)
		}
		host.blobs[id] = data + "!"
		if _, err := host.read(letterTwo); !errors.Is(err, ErrInvalidDelivery) {
			t.Fatal("a changed file was not noticed", err)
		}
		host.blobs[id] = data
	}
	two["context"] = []any{two["envelope"]}
	host.records[letterTwo], _ = json.Marshal(two)
	if _, err := host.read(letterTwo); !errors.Is(err, ErrInvalidDelivery) {
		t.Fatal("an unrelated message was taken as an earlier one", err)
	}
}

func TestAtmailLetterRespectsTheLimitsOfTheRecipient(t *testing.T) {
	small, none := atmail.Ceilings(), atmail.Ceilings()
	small.AttachmentBytes, none.Attachments = 5, 0
	empty, badID := atmailLetter(letterOne), atmailLetter("trip")
	empty.Files[0].Data = nil
	for name, test := range map[string]struct {
		limits atmail.Limits
		letter atmail.Letter
	}{"large file": {small, atmailLetter(letterOne)}, "no files": {none, atmailLetter(letterOne)}, "empty file": {atmail.Ceilings(), empty}, "bad ID": {atmail.Ceilings(), badID}} {
		host := newAtmailHost(t)
		if err := host.outgoing(test.limits).Leave(t.Context(), test.letter, time.Now()); !errors.Is(err, ErrInvalidDelivery) || len(host.records) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, space := range []string{incomingSpace, strings.Replace(atmailTestSpace, "mailbox", "store", 1)} {
		if _, err := NewAtmailOutgoing(OutgoingConfig{Origin: "https://sender.example", SenderDID: testDID, SpaceURI: space}, atmail.Ceilings(), atmailHostWriter{}); !errors.Is(err, repository.ErrTarget) {
			t.Error("another Space was accepted", space)
		}
	}
	if _, err := newAtmailHost(t).outgoing(atmail.Ceilings()).Own(t.Context(), "a/b"); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Error(err)
	}
}
