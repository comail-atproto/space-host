package atmail

import (
	"errors"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
)

// The expected key comes from the same separate encoder as the CID test.
func TestMailRecordKeyIsStable(t *testing.T) {
	got, err := MailRecordKey(annaDID, "5b0c2c8e-1f4e-4d0a-9a53-6f1f0f7f3a10")
	if err != nil || got != "8544c14cb7f4f41d8a6acb0d6b505ea30c97e554a0d343127f353bc64bfe6516" {
		t.Fatalf("MailRecordKey = %q (err %v)", got, err)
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
		Sender:    "did:web:ben.example",
		To:        []string{"did:web:anna.example"},
		Subject:   "Re: " + parent.Subject,
		Markdown:  "Got it, thanks!",
		CreatedAt: created.Add(2 * time.Minute),
		Ancestors: []MessageRef{{Sender: parent.Sender, MessageID: parent.ID, EnvelopeCID: parentCID.String()}},
	}
	raw, err := Delivery(reply, created.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadDelivery("at:space/did:web:anna.example/network.atmail.mailbox/atmail", reply.Sender, raw, Ceilings())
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
	received, err := ReadDelivery("at:space/did:web:ben.example/network.atmail.mailbox/atmail", msg.Sender, deliveryJSON, Ceilings())
	if err != nil {
		t.Fatal(err)
	}
	deliveryURI := "at:space/did:web:ben.example/network.atmail.mailbox/atmail/" + msg.Sender + "/network.atmail.delivery/abc123"
	imported, err := BuildImportedPair("did:web:ben.example", received, deliveryURI, deliveryCID.String(), created.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	storedMail, err := ReadStoredMail("did:web:ben.example", imported.RecordKey, imported.Mail)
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
	marker, err := ReadRetentionMarker("did:web:ben.example", imported.RecordKey, imported.Retention)
	if err != nil || marker.Status != "retained" || marker.Recipient != "did:web:ben.example" {
		t.Fatalf("unexpected retention marker: %+v err=%v", marker, err)
	}

	// Sent pair includes private bcc recipient without putting bcc in the envelope.
	sentPair, err := BuildSentPair("did:web:anna.example", msg, []SentRecipient{
		{DID: "did:web:ben.example", Role: "to"},
		{DID: "did:example:carol", Role: "cc"},
		{DID: "did:example:dave", Role: "bcc"},
	}, created.Add(time.Minute), created.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if sentPair.EnvelopeCID != received.EnvelopeCID || sentPair.RecordKey != imported.RecordKey {
		t.Fatalf("sent envelope/key diverged from imported delivery")
	}
	sentMail, err := ReadStoredMail("did:web:anna.example", sentPair.RecordKey, sentPair.Mail)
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
	if _, err := ReadStoredMail("did:web:ben.example", "wrongkey", imported.Mail); !errors.Is(err, ErrInvalidStoredRecord) {
		t.Fatalf("wrong rkey accepted: %v", err)
	}
}
