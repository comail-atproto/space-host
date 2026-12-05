package authorityv3

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/imapstore"
	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestOfficialEngineRequiresExactIMAPGrantForDatedAndDeletedCreates(t *testing.T) {
	date := time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)
	for _, test := range []struct {
		name string
		edit func(*StoreInput)
	}{
		{name: "dated", edit: func(input *StoreInput) { input.DeliveredAt = date }},
		{name: "initially deleted", edit: func(input *StoreInput) { input.DeletePending = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, granted := range []bool{false, true} {
				t.Run(map[bool]string{false: "legacy grant", true: "full grant"}[granted], func(t *testing.T) {
					target := testOfficialEngineTarget()
					raw := []byte("From: proof@example.test\r\n\r\nsynthetic")
					source := "imap-append:" + test.name
					input := StoreInput{RecipientDID: target.RepoDID, Raw: raw, Placement: Placement{
						SourceKey: source, MailboxIDs: []string{standardFolderID(target.RepoDID, "inbox")}, Keywords: []string{"$seen"},
					}}
					test.edit(&input)
					fingerprint := sourceFingerprint(target.RepoDID, source, raw)
					logical := logicalMessageID(target.RepoDID, source, fingerprint)
					before := testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64))
					after := cloneOfficialEngineTestSnapshot(before)
					after.SnapshotID = "sha256-" + strings.Repeat("2", 64)
					deliveredAt := time.Time{}
					if !input.DeliveredAt.IsZero() {
						deliveredAt = input.DeliveredAt.UTC()
					}
					after.Messages = []MessageVersion{{RKey: fingerprint, Fingerprint: fingerprint, LogicalMessageID: logical, DeliveredAt: deliveredAt.Format(time.RFC3339Nano), Raw: raw}}
					after.States = []MessageState{{LogicalMessageID: logical, Version: fingerprint, MailboxIDs: input.Placement.MailboxIDs, Keywords: input.Placement.Keywords, DeletePending: input.DeletePending}}
					writer := newFakeOfficialWriter(target)
					writer.imapGranted = granted
					writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreisynthetic"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
					reads := 0
					engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
						reads++
						if writer.uploadCalls == 0 {
							return cloneOfficialEngineTestSnapshot(before), nil
						}
						return cloneOfficialEngineTestSnapshot(after), nil
					})
					if err != nil {
						t.Fatal(err)
					}
					receipt, err := engine.Store(t.Context(), input)
					if !granted {
						if !errors.Is(err, imapstore.ErrIMAPGrantMissing) || reads != 0 || writer.uploadCalls != 0 || len(writer.batches) != 0 {
							t.Fatalf("legacy grant reached source or writer: receipt=%+v err=%v reads=%d uploads=%d batches=%v", receipt, err, reads, writer.uploadCalls, writer.batchSizes())
						}
						return
					}
					if err != nil || !receipt.Verified || writer.imapGrantCalls != 1 || writer.uploadCalls != 1 || len(writer.batches) != 1 {
						t.Fatalf("full grant store failed: receipt=%+v err=%v grant checks=%d uploads=%d batches=%v", receipt, err, writer.imapGrantCalls, writer.uploadCalls, writer.batchSizes())
					}
				})
			}
		})
	}
}

func TestStoreAcceptsAnExplicitIMAPInternalDate(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	raw := []byte("Subject: synthetic append\r\n\r\nunchanged bytes")
	input := storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, DeliveredAt: "2020-02-03T05:05:06+01:00", Message: protocolMessage{Raw: raw}, Placement: Placement{SourceKey: "imap-append:one", MailboxIDs: snapshot.States[0].MailboxIDs}}
	engine := &fakeEngine{capabilities: fullCapabilities(target), receipt: Receipt{Target: target, Verified: true, Fingerprint: sourceFingerprint(target.RepoDID, input.Placement.SourceKey, raw), SHA256: rawSHA256(raw), Size: int64(len(raw))}}
	engine.capabilities.NativeMessageCreate = true
	engine.capabilities.NativeIMAPMailbox = true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	response := performRequest(t, handler, "/v3/messages/store", input, "relay-secret")
	if response.Code != http.StatusOK || !engine.gotStore.DeliveredAt.Equal(time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)) {
		t.Fatalf("internal date discarded: %d %+v", response.Code, engine.gotStore.DeliveredAt)
	}
	engine.gotStore = StoreInput{}
	input.DeliveredAt = "invalid date"
	if response := performRequest(t, handler, "/v3/messages/store", input, "relay-secret"); response.Code != http.StatusBadRequest || engine.gotStore.Raw != nil {
		t.Fatal("invalid date reached the PDS writer")
	}
}

func TestStoreAcceptsInitialDeletedFlagAndBindsReplay(t *testing.T) {
	target, snapshot := validLimitSnapshot()
	raw := []byte("From: alice@example.test\r\n\r\nbody\r\n")
	input := storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, DeletePending: true, Message: protocolMessage{Raw: raw}, Placement: Placement{SourceKey: "imap-append:deleted", MailboxIDs: snapshot.States[0].MailboxIDs}}
	engine := &fakeEngine{capabilities: fullCapabilities(target), receipt: Receipt{Target: target, Verified: true, Fingerprint: sourceFingerprint(target.RepoDID, input.Placement.SourceKey, raw), SHA256: rawSHA256(raw), Size: int64(len(raw))}}
	engine.capabilities.NativeMessageCreate = true
	engine.capabilities.NativeIMAPMailbox = true
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: engine})
	response := performRequest(t, handler, "/v3/messages/store", input, "relay-secret")
	if response.Code != http.StatusOK || !engine.gotStore.DeletePending {
		t.Fatalf("deleted flag lost: %d %+v", response.Code, engine.gotStore)
	}
	changed := engine.gotStore
	changed.DeletePending = false
	if StoreRequestDigest(changed) == StoreRequestDigest(engine.gotStore) {
		t.Fatal("delete flag was not bound to replay")
	}
	engine.gotStore = StoreInput{}
	engine.capabilities.NativeIMAPMailbox = false
	if response := performRequest(t, handler, "/v3/messages/store", input, "relay-secret"); response.Code != http.StatusNotImplemented || engine.gotStore.Raw != nil {
		t.Fatal("unadvertised initial deleted flag reached PDS writer")
	}
}
