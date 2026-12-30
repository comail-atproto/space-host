package atmail

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
)

var created = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func valid() Message {
	return Message{
		ID: "c1d7a0b2-7f35-4c1e-8a64-20b9d3e5f781", Sender: "did:web:anna.example", To: []string{"did:web:ben.example"},
		Subject: "Garden plan", Markdown: "Beans go on the **left**.", CreatedAt: created,
	}
}

// The expected CID comes from a separate encoder written from the DAG-CBOR
// rules, so a change in our encoder cannot also change the expectation.
func TestCIDIsStable(t *testing.T) {
	message := Message{
		ID: "5b0c2c8e-1f4e-4d0a-9a53-6f1f0f7f3a10", Sender: annaDID, To: []string{benDID},
		Subject: "Søndag på fjellet 🏔", Markdown: "Vi går *klokka ti*.", CreatedAt: time.Date(2026, 12, 30, 8, 15, 0, 0, time.UTC),
	}
	envelope := mustEnvelope(t, message)
	attach(envelope, file("Bring a coat.\n", 14))
	envelope["contents"].(map[string]any)["files"].([]any)[0].(map[string]any)["name"] = "coat.txt"
	id, encoded, err := CID(envelope)
	if err != nil || len(encoded) != 407 || id.String() != "bafyreicnhlo7ocpp7rwbpndu27l5faql23rou54jomcxfwv4xrtgsboiza" {
		t.Fatalf("CID = %s of %d bytes (err %v)", id, len(encoded), err)
	}
}

func TestDeliveryCarriesTheEnvelopeCID(t *testing.T) {
	message := valid()
	message.Extensions = map[string]any{"emailAtmos": map[string]any{"html": "<p>Beans go on the <b>left</b>.</p>"}}
	raw, err := Delivery(message, created.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	record, err := atdata.UnmarshalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	envelope := record["envelope"].(map[string]any)
	want, _, err := CID(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if got := record["envelopeCid"].(atdata.CIDLink).String(); got != want.String() {
		t.Fatalf("envelopeCid = %s, want %s", got, want)
	}
	contents := envelope["contents"].(map[string]any)
	if contents["emailAtmos"] == nil || contents["body"].(map[string]any)["text"] != message.Markdown {
		t.Fatalf("contents lost the extension or the Markdown body: %v", contents)
	}
	plain, _, _ := CID(mustEnvelope(t, valid()))
	if plain.String() == want.String() {
		t.Fatal("the envelope CID must cover extension fields")
	}
}

func mustEnvelope(t *testing.T, m Message) map[string]any {
	t.Helper()
	envelope, err := Envelope(m)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestEnvelopeRejectsInvalidMessages(t *testing.T) {
	for name, change := range map[string]func(*Message){
		"uppercase message ID":     func(m *Message) { m.ID = strings.ToUpper(m.ID) },
		"sender is not a DID":      func(m *Message) { m.Sender = "alice.example" },
		"recipient in To and Cc":   func(m *Message) { m.Cc = m.To },
		"subject over 1024 bytes":  func(m *Message) { m.Subject = strings.Repeat("a", 1025) },
		"body over 256 KiB":        func(m *Message) { m.Markdown = strings.Repeat("a", 256*1024+1) },
		"missing creation time":    func(m *Message) { m.CreatedAt = time.Time{} },
		"extension replaces field": func(m *Message) { m.Extensions = map[string]any{"subject": "other"} },
	} {
		message := valid()
		change(&message)
		if _, err := Envelope(message); !errors.Is(err, ErrInvalidMessage) {
			t.Errorf("%s: got %v, want ErrInvalidMessage", name, err)
		}
	}
}
