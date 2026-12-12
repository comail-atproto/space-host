package mailboxstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestStoredMessageReadDoesNotDownloadOtherMessages(t *testing.T) {
	for _, epoch := range []string{officialspaces.PinnedEpoch, officialspaces.HabitatPinnedEpoch} {
		t.Run(epoch, func(t *testing.T) {
			inventory, blobs := historicalContentInventory(t)
			inventory.target.Epoch = epoch
			client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs)
			authenticated, err := client.ReadSourceAuthenticatedRepository(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			state, err := ReduceOfficialSpacesSource(t.Context(), authenticated)
			if err != nil {
				t.Fatal(err)
			}
			requested := state.Messages()[0]
			got, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, requested.RKey)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(raw)
			if got.ValidateSeal() != nil || got.Target() != inventory.target || !bytes.Equal(raw, blobs[requested.Record.Raw.Ref.Link]) || mailbox.ValidateStoredMessage(inventory.target.RepoDID, requested.RKey, requested.Record, raw) != nil {
				t.Fatal("requested message was not verified against its authenticated metadata")
			}
			if credentials.blobGets != 1 {
				t.Fatalf("saved-message verification fetched %d blobs; want only the requested one", credentials.blobGets)
			}
		})
	}
}

func TestStoreMetadataIsIndependentAndRejectsBrokenSeal(t *testing.T) {
	inventory, _ := validContentInventory(t)
	state, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := state.StoreMetadata()
	if err != nil {
		t.Fatal(err)
	}
	meta.Messages[0].RKey = ""
	meta.States[0].MailboxIDs[0] = ""
	meta.Folders[0].Name = ""
	if err := state.ValidateSeal(); err != nil {
		t.Fatal("metadata shared the verified state")
	}
	state.revision = "changed"
	if _, err := state.StoreMetadata(); !errors.Is(err, ErrSourceReduction) {
		t.Fatalf("broken seal: %v", err)
	}
}

func TestStoredMessageReadVerifiesGenericBlob(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs)
	credentials.blobType = "application/octet-stream"
	reduced, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	requested := reduced.Messages()[0]
	state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, requested.RKey)
	if err != nil || state.ValidateSeal() != nil || !bytes.Equal(raw, blobs[requested.Record.Raw.Ref.Link]) {
		t.Fatalf("verified mail read failed: %v", err)
	}
}

func TestStoredMessageReadMissingVersionNeedsNoBlobs(t *testing.T) {
	inventory, blobs := historicalContentInventory(t)
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs)
	state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, "sha256-"+strings.Repeat("f", 64))
	if err != nil || state == nil || state.ValidateSeal() != nil || len(raw) != 0 || credentials.blobGets != 0 {
		t.Fatalf("missing message: state=%v bytes=%d error=%v blob reads=%d", state != nil, len(raw), err, credentials.blobGets)
	}
}

func TestStoredMessageReadRejectsChangedSourceAndCorruptContent(t *testing.T) {
	for _, mode := range []string{"changed source", "corrupt content", "wrong media type", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			inventory, blobs := validContentInventory(t)
			reader := fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1))
			client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, reader)
			reduced, err := reduceOfficialSpacesInventory(t.Context(), inventory)
			if err != nil {
				t.Fatal(err)
			}
			requested := reduced.Messages()[0]
			_, warm, err := ReadOfficialSpacesStoredMessage(t.Context(), client, requested.RKey)
			clear(warm)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "changed source":
				drifted := inventory.clone()
				drifted.revision = "3jzfcijpj2z2b"
				key, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x71}, 32))
				if err != nil {
					t.Fatal(err)
				}
				credentials.after, _ = encodeSyntheticSource(t, drifted, key)
			case "corrupt content":
				changed := bytes.Clone(blobs[requested.Record.Raw.Ref.Link])
				changed[0] ^= 0xff
				blobs[requested.Record.Raw.Ref.Link] = changed
			case "wrong media type":
				credentials.blobType = `text/plain; name="did:plc:privatemember"`
			case "canceled":
				cancel()
			}
			state, raw, err := ReadOfficialSpacesStoredMessage(ctx, client, requested.RKey)
			if err == nil || state != nil || raw != nil {
				t.Fatalf("unsafe verification: state=%v bytes=%d error=%v", state != nil, len(raw), err)
			}
			if mode == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation error=%v", err)
			}
			// The store log names the failed blob check after normalization.
			wantBlob := map[string]string{"corrupt content": "blob_cid_mismatch/message/rfc822", "wrong media type": "blob_media_type/text/plain"}[mode]
			var blob *officialspaces.BlobCheckError
			if wantBlob != "" && (!errors.As(err, &blob) || blob.Reason()+"/"+blob.MediaType() != wantBlob ||
				!errors.Is(err, mailbox.ErrIntegrity) || !errors.Is(err, ErrContentVerification) || strings.Contains(err.Error(), "privatemember")) {
				t.Fatalf("blob check lost: error=%v", err)
			}
			if credentials.acquired != credentials.closed {
				t.Fatalf("credential leaked: opened=%d closed=%d", credentials.acquired, credentials.closed)
			}
		})
	}
}

func TestStoredMessageReadObservesSteps(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, _ := newSyntheticAuthenticatedClient(t, inventory, blobs)
	state, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[messageread.Step]int{}
	ctx := messageread.WithObserver(t.Context(), func(step messageread.Step, _ time.Duration) { counts[step]++ })
	_, raw, err := ReadOfficialSpacesStoredMessage(ctx, client, state.Messages()[0].RKey)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []messageread.Step{messageread.Origin, messageread.Credential, messageread.CommitFirst, messageread.State, messageread.Blob, messageread.CommitLast, messageread.Validation} {
		if counts[step] != 1 {
			t.Errorf("step %s observed %d times, want 1", step, counts[step])
		}
		delete(counts, step)
	}
	if len(counts) != 0 {
		t.Errorf("unexpected steps: %v", counts)
	}
}
