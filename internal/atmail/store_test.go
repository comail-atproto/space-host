package atmail

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/fxamacker/cbor/v2"
)

func TestMailRecordKeyMatchesUpstreamVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/canonical.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		MailKeys []struct {
			ID         string
			Sender     string
			MessageID  string
			EncodedHex string
			Key        string
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil || len(fixture.MailKeys) == 0 {
		t.Fatalf("read mailKeys vectors: %v", err)
	}
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range fixture.MailKeys {
		encoded, err := mode.Marshal([]string{vector.Sender, vector.MessageID})
		if err != nil || hex.EncodeToString(encoded) != vector.EncodedHex {
			t.Fatalf("%s: cbor mismatch (err=%v)", vector.ID, err)
		}
		got, err := MailRecordKey(vector.Sender, vector.MessageID)
		if err != nil || got != vector.Key {
			t.Errorf("%s: MailRecordKey = %q (err=%v), want %q", vector.ID, got, err, vector.Key)
		}
	}
}

func TestEnvelopeAndDeliveryPreserveAncestors(t *testing.T) {
	parent := valid()
	parentEnv, err := Envelope(parent)
	if err != nil {
		t.Fatal(err)
	}
	parentCID, _, err := CID(parentEnv)
	if err != nil {
		t.Fatal(err)
	}
	reply := Message{
		ID:        "00000000-0000-4000-8000-000000000001",
		Sender:    "did:example:bob",
		To:        []string{"did:example:alice"},
		Subject:   "Re: " + parent.Subject,
		Markdown:  "Got it, thanks!",
		CreatedAt: created.Add(2 * time.Minute),
		Ancestors: []MessageRef{{Sender: parent.Sender, MessageID: parent.ID, EnvelopeCID: parentCID.String()}},
	}
	raw, err := Delivery(reply, created.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadDelivery("at:space/did:example:alice/network.atmail.mailbox/atmail", reply.Sender, raw, Ceilings())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Message.Ancestors) != 1 || got.Message.Ancestors[0] != reply.Ancestors[0] {
		t.Fatalf("ancestors = %+v, want %+v", got.Message.Ancestors, reply.Ancestors)
	}
}

func TestBuildAndReadImportedAndSentPairs(t *testing.T) {
	msg := valid()
	msg.Cc = []string{"did:example:carol"}
	deliveryJSON, err := Delivery(msg, created.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	deliveryObj, err := atdata.UnmarshalJSON(deliveryJSON)
	if err != nil {
		t.Fatal(err)
	}
	deliveryCID, _, err := CID(deliveryObj)
	if err != nil {
		t.Fatal(err)
	}
	received, err := ReadDelivery("at:space/did:example:bob/network.atmail.mailbox/atmail", msg.Sender, deliveryJSON, Ceilings())
	if err != nil {
		t.Fatal(err)
	}
	deliveryURI := "at:space/did:example:bob/network.atmail.mailbox/atmail/" + msg.Sender + "/network.atmail.delivery/abc123"
	imported, err := BuildImportedPair("did:example:bob", received, deliveryURI, deliveryCID.String(), created.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	storedMail, err := ReadStoredMail("did:example:bob", imported.RecordKey, imported.Mail)
	if err != nil {
		t.Fatal(err)
	}
	if storedMail.EnvelopeCID != received.EnvelopeCID || storedMail.Received == nil || storedMail.Received.DeliveryURI != deliveryURI || storedMail.Received.DeliveryCID != deliveryCID.String() {
		t.Fatalf("unexpected imported mail: %+v", storedMail)
	}
	storedState, err := ReadStoredState(imported.RecordKey, imported.State)
	if err != nil {
		t.Fatal(err)
	}
	if storedState.Placement != "inbox" || storedState.Read || storedState.SentAt != nil {
		t.Fatalf("unexpected imported state: %+v", storedState)
	}
	marker, err := ReadRetentionMarker("did:example:bob", imported.RecordKey, imported.Retention)
	if err != nil || marker.Status != "retained" || marker.Recipient != "did:example:bob" {
		t.Fatalf("unexpected retention marker: %+v err=%v", marker, err)
	}

	// Sent pair includes private bcc recipient without putting bcc in the envelope.
	sentPair, err := BuildSentPair("did:example:alice", msg, []SentRecipient{
		{DID: "did:example:bob", Role: "to"},
		{DID: "did:example:carol", Role: "cc"},
		{DID: "did:example:dave", Role: "bcc"},
	}, created.Add(time.Minute), created.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if sentPair.EnvelopeCID != received.EnvelopeCID || sentPair.RecordKey != imported.RecordKey {
		t.Fatalf("sent envelope/key diverged from imported delivery")
	}
	sentMail, err := ReadStoredMail("did:example:alice", sentPair.RecordKey, sentPair.Mail)
	if err != nil {
		t.Fatal(err)
	}
	if len(sentMail.Recipients) != 3 || sentMail.Recipients[2] != (SentRecipient{DID: "did:example:dave", Role: "bcc"}) {
		t.Fatalf("unexpected sent recipients: %+v", sentMail.Recipients)
	}
	sentState, err := ReadStoredState(sentPair.RecordKey, sentPair.State)
	if err != nil || sentState.Placement != "outbox" || !sentState.Read || sentState.SentAt == nil {
		t.Fatalf("unexpected sent state: %+v err=%v", sentState, err)
	}

	// Mismatched rkey is rejected.
	if _, err := ReadStoredMail("did:example:bob", "wrongkey", imported.Mail); !errors.Is(err, ErrInvalidStoredRecord) {
		t.Fatalf("wrong rkey accepted: %v", err)
	}
}
