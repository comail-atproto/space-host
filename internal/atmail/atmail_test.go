package atmail

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
)

var created = time.Date(2026, 11, 28, 18, 0, 0, 0, time.UTC)

func valid() Message {
	return Message{
		ID: "e44c7a2c-6395-4556-bbc6-a93ceb6eb35d", Sender: "did:example:alice", To: []string{"did:example:bob"},
		Subject: "Meeting notes", Markdown: "Here are the **notes**.", CreatedAt: created,
	}
}

// The upstream vectors fix the canonical encoding and CID of each record.
func TestCIDMatchesUpstreamVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/canonical.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			ID         string
			Value      json.RawMessage
			EncodedHex string
			CID        string
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil || len(fixture.Vectors) == 0 {
		t.Fatalf("read vectors: %v", err)
	}
	for _, vector := range fixture.Vectors {
		value, err := atdata.UnmarshalJSON(vector.Value)
		if err != nil {
			t.Fatalf("%s: %v", vector.ID, err)
		}
		id, encoded, err := CID(value)
		if err != nil || hex.EncodeToString(encoded) != vector.EncodedHex || id.String() != vector.CID {
			t.Errorf("%s: got CID %s, want %s (err %v)", vector.ID, id, vector.CID, err)
		}
	}
}

func TestDeliveryCarriesTheEnvelopeCID(t *testing.T) {
	message := valid()
	message.Extensions = map[string]any{"emailAtmos": map[string]any{"html": "<p>Here are the <b>notes</b>.</p>"}}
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
