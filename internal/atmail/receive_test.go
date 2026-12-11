package atmail

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
)

type conformanceCase struct {
	ID      string
	Value   json.RawMessage
	Context struct {
		AuthorDID string `json:"authorDid"`
		Space     string
		Limits    map[string]int64
	}
	Expect struct{ Lexicon, Atmail bool }
}

// The upstream cases say which deliveries and envelopes a version 1 reader
// must accept. A case is valid only when both of its expectations are true.
func TestReadersMatchUpstreamConformanceCases(t *testing.T) {
	paths, err := filepath.Glob("testdata/cases/*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no conformance cases: %v", err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var c conformanceCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var kind struct {
			Type string `json:"$type"`
		}
		_ = json.Unmarshal(c.Value, &kind)
		if kind.Type == DeliveryCollection {
			limits := Ceilings()
			for name, target := range map[string]*int64{"maxDeliveryBytes": &limits.DeliveryBytes, "maxAttachments": &limits.Attachments, "maxAttachmentBytes": &limits.AttachmentBytes, "maxTotalAttachmentBytes": &limits.TotalAttachmentBytes} {
				if value, ok := c.Context.Limits[name]; ok && value < *target {
					*target = value
				}
			}
			_, err = ReadDelivery(c.Context.Space, c.Context.AuthorDID, c.Value, limits)
		} else {
			var envelope map[string]any
			if envelope, err = atdata.UnmarshalJSON(c.Value); err == nil {
				_, err = readEnvelope(envelope, Ceilings())
			}
		}
		if want := c.Expect.Lexicon && c.Expect.Atmail; (err == nil) != want {
			t.Errorf("%s: accepted = %v, want %v (%v)", c.ID, err == nil, want, err)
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
	space := "at:space/did:example:bob/network.atmail.mailbox/incoming"
	got, err := ReadDelivery(space, message.Sender, raw, Ceilings())
	if err != nil {
		t.Fatal(err)
	}
	if got.Message.ID != message.ID || got.Message.Markdown != message.Markdown || got.Message.To[0] != message.To[0] ||
		got.BodyType != "network.atmail.markdown" || !got.Message.CreatedAt.Equal(created) ||
		got.Message.Extensions["emailAtmos"].(map[string]any)["html"] != "<p>notes</p>" {
		t.Fatalf("read back %+v", got)
	}
	if _, err := ReadDelivery(space, "did:example:mallory", raw, Ceilings()); !errors.Is(err, ErrInvalidDelivery) {
		t.Fatalf("a delivery written by another DID was accepted: %v", err)
	}
	if _, err := ReadDelivery("at://did:example:bob/space/email.atmos.mailbox/primary", message.Sender, raw, Ceilings()); !errors.Is(err, ErrInvalidDelivery) {
		t.Fatalf("a delivery outside an Atmail mailbox Space was accepted: %v", err)
	}
}
