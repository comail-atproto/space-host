package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"github.com/ipfs/go-cid"
)

const (
	incomingSpace = "at://" + testSpaceDID + "/space/" + incoming.SpaceType + "/primary"
	incomingEmail = "From: Anna <anna@example.com>\r\nSubject: Trip\r\n\r\nSee you at ten.\r\n"
)

// incomingPDS plays the member's host, which lists senders, and the sender's
// host, which holds what they left.
type incomingPDS struct {
	t       *testing.T
	changes string
	keys    func(cursor string) string
	record  map[string]any
	blob    string
	missing string
	queries []string
}

func (p *incomingPDS) mailbox() *IncomingMailbox {
	p.t.Helper()
	private, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		p.t.Fatal(err)
	}
	public, _ := private.PublicKey()
	lane := func(origin, repo string) *atmailScriptSource {
		return &atmailScriptSource{check: func(target Target) bool {
			return target == Target{Origin: origin, SpaceURI: incomingSpace, RepoDID: repo, Epoch: IncomingEpoch}
		}, handle: p.answer}
	}
	keys := &atmailFixtureKeys{writerOrigin: "https://sender.example", issuer: public}
	mailbox, err := NewIncomingMailbox(IncomingConfig{Origin: "https://member.example", SpaceURI: incomingSpace, RepoSigningKeys: keys}, lane("https://member.example", testSpaceDID), lane("https://sender.example", testDID))
	if err != nil {
		p.t.Fatal(err)
	}
	return mailbox
}

func (p *incomingPDS) answer(r *http.Request, endpoint string) (*http.Response, error) {
	query := r.URL.Query()
	p.queries = append(p.queries, endpoint+" "+query.Get("cursor"))
	if query.Get("space") != spaceuri.Wire(incomingSpace) {
		p.t.Errorf("%s asked for another Space", endpoint)
	}
	if endpoint == p.missing {
		return jsonResponse(r, http.StatusBadRequest, map[string]string{getBlobEndpoint: `{"error":"BlobNotFound"}`, getRecordEndpoint: `{"error":"RecordNotFound"}`}[endpoint]), nil
	}
	switch endpoint {
	case "com.atproto.space.listWriters":
		return jsonResponse(r, http.StatusOK, p.changes), nil
	case listRecordsEndpoint:
		if query.Get("excludeValues") != "true" || query.Get("limit") != "100" {
			p.t.Error("a list of deliveries asked for more than their keys")
		}
		return jsonResponse(r, http.StatusOK, p.keys(query.Get("cursor"))), nil
	case getRecordEndpoint:
		id, encoded, err := atmail.CID(p.record)
		if err != nil {
			p.t.Fatal(err)
		}
		response := jsonResponse(r, http.StatusOK, `{}`)
		response.Body = &spacesdk.RecordBody{ReadCloser: io.NopCloser(strings.NewReader("{}")), Record: spacesdk.VerifiedRecord{
			URI: incomingSpace + "/" + testDID + "/" + incoming.DeliveryCollection + "/" + query.Get("rkey"), CID: id.String(), Value: encoded}}
		return response, nil
	case getBlobEndpoint:
		return rawResponse(r, http.StatusOK, mailbox.MessageMIMEType, p.blob), nil
	}
	return nil, errors.New("unexpected method " + endpoint)
}

func incomingBlob(t *testing.T, data string) atdata.Blob {
	t.Helper()
	id, err := cid.Decode(testBlobCID(t, []byte(data)))
	if err != nil {
		t.Fatal(err)
	}
	return atdata.Blob{Ref: atdata.CIDLink(id), MimeType: mailbox.MessageMIMEType, Size: int64(len(data))}
}

func TestIncomingSendersReadsOnePage(t *testing.T) {
	p := &incomingPDS{t: t, changes: inventoryPage(t, inventoryEntry(testDID, 1, 5), removedInventoryEntry("did:web:gone.example", 6))}
	senders, next, err := p.mailbox().Senders(t.Context(), syntax.NewTIDFromInteger(4).String())
	if err != nil || len(senders) != 2 || senders[0] != (IncomingSender{DID: testDID}) || senders[1] != (IncomingSender{DID: "did:web:gone.example", Removed: true}) {
		t.Fatalf("senders = %+v, %v", senders, err)
	}
	if next != syntax.NewTIDFromInteger(6).String() || len(p.queries) != 1 || !strings.HasSuffix(p.queries[0], syntax.NewTIDFromInteger(4).String()) {
		t.Fatalf("next = %s after %v", next, p.queries)
	}
	p.changes = inventoryPage(t)
	if senders, again, err := p.mailbox().Senders(t.Context(), next); err != nil || len(senders) != 0 || again != next {
		t.Fatalf("no change moved the cursor: %v %s %v", senders, again, err)
	}
	p.changes = inventoryPage(t, inventoryEntry(testDID, 1, 5))
	if _, _, err := p.mailbox().Senders(t.Context(), next); !errors.Is(err, ErrCalendarDiscovery) {
		t.Fatalf("a change older than the cursor was accepted: %v", err)
	}
	if _, _, err := p.mailbox().Senders(t.Context(), "yesterday"); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Fatalf("a bad cursor was sent: %v", err)
	}
}

// A sender with thousands of deliveries costs one small page per call.
func TestIncomingKeysReadsAFullSenderInPages(t *testing.T) {
	const total = 1234
	uri := func(i int) string {
		return spaceuri.Wire(fmt.Sprintf("%s/%s/%s/mail-%05d", incomingSpace, testDID, incoming.DeliveryCollection, i))
	}
	p := &incomingPDS{t: t, keys: func(cursor string) string {
		// Like the reference PDS, from the last key down.
		next := total - 1
		if cursor != "" {
			for next = total - 1; uri(next) != cursor; next-- {
			}
			next--
		}
		page := map[string]any{}
		records := []map[string]string{}
		for i := next; i >= 0 && len(records) < 100; i-- {
			records = append(records, map[string]string{"collection": incoming.DeliveryCollection, "rkey": fmt.Sprintf("mail-%05d", i), "cid": testCID})
			page["cursor"] = uri(i)
		}
		if len(records) < 100 {
			delete(page, "cursor")
		}
		page["records"] = records
		raw, _ := json.Marshal(page)
		return string(raw)
	}}
	m, after, count := p.mailbox(), "", 0
	for more := true; more; {
		var keys []IncomingKey
		var err error
		before := len(p.queries)
		keys, more, err = m.Keys(t.Context(), testDID, after)
		if err != nil || len(keys) == 0 || len(p.queries) != before+1 {
			t.Fatalf("after %q: %d keys, %d requests, %v", after, len(keys), len(p.queries)-before, err)
		}
		after, count = keys[len(keys)-1].Key, count+len(keys)
	}
	if count != total {
		t.Fatalf("read %d of %d deliveries", count, total)
	}
}

func TestIncomingKeysRefusesAMalformedList(t *testing.T) {
	entry := func(collection, key string) string {
		return fmt.Sprintf(`{"collection":%q,"rkey":%q,"cid":%q}`, collection, key, testCID)
	}
	for name, page := range map[string]string{
		"the key it asked after": `{"records":[` + entry(incoming.DeliveryCollection, "b") + `],"cursor":"x"}`,
		"one key twice":          `{"records":[` + entry(incoming.DeliveryCollection, "a") + `,` + entry(incoming.DeliveryCollection, "a") + `]}`,
		"a cursor and no keys":   `{"records":[],"cursor":"x"}`,
		"another kind of record": `{"records":[` + entry("email.atmos.message", "c") + `]}`,
		"no list":                `{}`,
	} {
		p := &incomingPDS{t: t, keys: func(string) string { return page }}
		if keys, _, err := p.mailbox().Keys(t.Context(), testDID, "b"); !errors.Is(err, mailbox.ErrIntegrity) || keys != nil {
			t.Errorf("%s: got %v, %v", name, keys, err)
		}
	}
}

func TestIncomingMessage(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"$type": incoming.DeliveryCollection, "message": incomingBlob(t, incomingEmail), "createdAt": "2026-12-30T08:15:00Z"}
	}
	resize := func(size int64) func(map[string]any) {
		return func(r map[string]any) {
			blob := r["message"].(atdata.Blob)
			blob.Size = size
			r["message"] = blob
		}
	}
	for name, test := range map[string]struct {
		change func(map[string]any)
		want   error
	}{
		"a normal email":           {func(map[string]any) {}, nil},
		"fields it does not know":  {func(r map[string]any) { r["later"] = "x" }, nil},
		"no email":                 {func(r map[string]any) { delete(r, "message") }, ErrInvalidDelivery},
		"an email as text":         {func(r map[string]any) { r["message"] = incomingEmail }, ErrInvalidDelivery},
		"no time":                  {func(r map[string]any) { delete(r, "createdAt") }, ErrInvalidDelivery},
		"another record type":      {func(r map[string]any) { r["$type"] = "email.atmos.message" }, ErrInvalidDelivery},
		"an empty email":           {resize(0), ErrInvalidDelivery},
		"an email that is too big": {resize(mailbox.MaxRawMessageBytes + 1), mailbox.ErrMessageTooLarge},
		"a picture": {func(r map[string]any) {
			blob := r["message"].(atdata.Blob)
			blob.MimeType = "image/png"
			r["message"] = blob
		}, ErrInvalidDelivery},
	} {
		p := &incomingPDS{t: t, record: good(), blob: incomingEmail}
		test.change(p.record)
		id, _, err := atmail.CID(p.record)
		if err != nil {
			t.Fatal(err)
		}
		message, err := p.mailbox().Message(t.Context(), testDID, IncomingKey{Key: "one", CID: id.String()})
		if !errors.Is(err, test.want) || test.want == nil && string(message) != incomingEmail || test.want != nil && message != nil {
			t.Errorf("%s: got %d bytes, %v, want %v", name, len(message), err, test.want)
		}
		if test.want != nil && len(p.queries) != 1 {
			t.Errorf("%s: downloaded an email it had to refuse", name)
		}
	}

	p := &incomingPDS{t: t, record: good(), blob: "Subject: Something else\r\n\r\n"}
	id, _, _ := atmail.CID(p.record)
	if _, err := p.mailbox().Message(t.Context(), testDID, IncomingKey{Key: "one", CID: id.String()}); !errors.Is(err, ErrInvalidDelivery) {
		t.Errorf("other bytes than the record names: %v", err)
	}
	for missing, want := range map[string]error{getBlobEndpoint: ErrInvalidDelivery, getRecordEndpoint: ErrSourceChanged} {
		p := &incomingPDS{t: t, record: good(), blob: incomingEmail, missing: missing}
		if _, err := p.mailbox().Message(t.Context(), testDID, IncomingKey{Key: "one", CID: id.String()}); !errors.Is(err, want) {
			t.Errorf("%s says it is not there: %v", missing, err)
		}
	}
	if _, err := p.mailbox().Message(t.Context(), testDID, IncomingKey{Key: "one", CID: testCID}); !errors.Is(err, ErrSourceChanged) {
		t.Errorf("a replaced delivery: %v", err)
	}
}

func TestIncomingMailboxReportsAnOfflineSender(t *testing.T) {
	m := (&incomingPDS{t: t}).mailbox()
	for _, sender := range []string{"did:example:unavailable", "anna.example", ""} {
		if _, _, err := m.Keys(t.Context(), sender, ""); err == nil {
			t.Errorf("sender %q was read", sender)
		}
	}
	if _, _, err := m.Keys(t.Context(), "anna.example", ""); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Error("a handle in place of a DID looks like an outage", err)
	}
	if _, _, err := m.Keys(t.Context(), testDID, "not/a/key"); !errors.Is(err, mailbox.ErrInvalidRecord) {
		t.Error("a bad key looks like an outage", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := m.Senders(ctx, ""); err == nil {
		t.Error("a canceled read went on")
	}
	for _, space := range []string{"", "at://" + testSpaceDID + "/space/email.atmos.mailbox/primary", spaceuri.Wire(incomingSpace)} {
		if _, err := NewIncomingMailbox(IncomingConfig{Origin: "https://member.example", SpaceURI: space, RepoSigningKeys: &atmailFixtureKeys{}}, &atmailScriptSource{}, &atmailScriptSource{}); !errors.Is(err, repository.ErrTarget) {
			t.Errorf("Space %q was accepted: %v", space, err)
		}
	}
}
