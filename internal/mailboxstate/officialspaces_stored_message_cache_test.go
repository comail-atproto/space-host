package mailboxstate

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

var storedMessageTestReaders atomic.Uint64

func TestStoredMessageReadsShareUnchangedMetadata(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		for _, fixedReader := range []bool{false, true} {
			t.Run(fmt.Sprintf("concurrent=%t/fixed-reader=%t", concurrent, fixedReader), func(t *testing.T) {
				inventory, blobs := validContentInventory(t)
				reader := ""
				if fixedReader {
					reader = fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1))
				}
				client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, reader)
				expected, err := reduceOfficialSpacesInventory(t.Context(), inventory)
				if err != nil {
					t.Fatal(err)
				}
				type result struct {
					state *ReducedSourceState
					raw   []byte
					err   error
				}
				const reads = 6
				results := make(chan result, reads)
				start := make(chan struct{})
				for i := range reads {
					rkey := expected.messages[i%len(expected.messages)].RKey
					read := func() {
						<-start
						state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
						results <- result{state, raw, err}
					}
					if concurrent {
						go read()
					} else {
						if i == 0 {
							close(start)
						}
						read()
					}
				}
				if concurrent {
					close(start)
				}
				// Each request receives private expanded metadata, including cache hits.
				reductions := make(map[*MessageVersion]bool)
				for range reads {
					got := <-results
					if got.err != nil || got.state == nil || got.state.ValidateSeal() != nil || !bytes.Equal(got.raw, blobs[firstBlobCID(blobs)]) {
						clear(got.raw)
						t.Fatalf("message read failed: %v", got.err)
					}
					clear(got.raw)
					reductions[&got.state.messages[0]] = true
				}
				want := reads
				if fixedReader {
					want = 1
				}
				if credentials.repoGets != want || len(reductions) != reads || credentials.blobGets != reads || credentials.headGets != 2*reads+want || credentials.acquired != reads || credentials.closed != reads {
					t.Fatalf("repository reads=%d reductions=%d blobs=%d heads=%d credentials=%d/%d; want repository reads=%d, private handles=6, blobs=%d, heads=%d", credentials.repoGets, len(reductions), credentials.blobGets, credentials.headGets, credentials.acquired, credentials.closed, want, reads, 2*reads+want)
				}
			})
		}
	}
}

func TestStoredMessageReadSeesChangedState(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	reader := fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1))
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, reader)
	expected, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	rkey := expected.messageStates[0].Version
	before, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	changed := inventory.clone()
	changed.revision = "3jzfcijpj2z2b"
	previous := before.MessageStates()[0]
	revision := StateRevision{Record: RevisionRecord{
		Type: MessageStateRevisionCollection, LogicalMessageID: previous.LogicalMessageID,
		OperationID: "delete", Parents: previous.Heads, Revision: previous.Height + 1,
		Tombstone: true, CreatedAt: "2026-11-29T12:00:00Z",
	}}
	revision.RKey, err = StateRevisionRKey(inventory.target.RepoDID, revision.Record)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := NewOperationClaim(inventory.target.RepoDID, revision, testRequestDigest())
	if err != nil {
		t.Fatal(err)
	}
	changed.records = append(changed.records,
		sourceRecord(t, MessageStateRevisionCollection, revision.RKey, revision.Record),
		sourceRecord(t, MessageStateOperationCollection, claim.RKey, claim.Record),
	)
	key, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	credentials.latest, credentials.car = encodeSyntheticSource(t, changed, key)
	after, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	defer clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	if after.Revision() != changed.revision || after.SnapshotID() == before.SnapshotID() || !after.MessageStates()[0].Tombstone || before.MessageStates()[0].Tombstone || credentials.repoGets != 2 {
		t.Fatalf("changed state was not read: repository reads=%d", credentials.repoGets)
	}
}

func TestStoredMessageStateCacheSeparatesTargetsAndReaders(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	expected, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	reader := fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1))
	client, _ := newSyntheticAuthenticatedClient(t, inventory, blobs, reader)
	rkey := expected.messages[0].RKey
	first, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"target", "reader"} {
		t.Run(name, func(t *testing.T) {
			other := inventory.clone()
			otherReader := reader
			if name == "target" {
				other.target.Origin = "https://another.example"
			} else {
				otherReader += "-other"
			}
			otherClient, credentials := newSyntheticAuthenticatedClient(t, other, blobs, otherReader)
			state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), otherClient, rkey)
			defer clear(raw)
			if err != nil {
				t.Fatal(err)
			}
			if state.Target() != other.target || &state.messages[0] == &first.messages[0] || credentials.repoGets != 1 {
				t.Fatal("read reused metadata from another target or reader")
			}
		})
	}
	// Replacing a caller's handle or changing accessor results cannot damage
	// the cached metadata used by another request.
	first.Messages()[0].Record.SourceKey = "changed"
	first.Folders()[0].Heads[0] = "changed"
	first.MessageStates()[0].MailboxIDs[0] = "changed"
	*first = ReducedSourceState{}
	state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	defer clear(raw)
	if err != nil || state.ValidateSeal() != nil {
		t.Fatalf("caller changed cached metadata: %v", err)
	}
}

func TestStoredMessageReadRejectsBlobThatDoesNotMatchRecord(t *testing.T) {
	inventory, blobs := invalidSharedBlobReferenceInventory(t)
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	state, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	var invalidRKey string
	for _, message := range state.Messages() {
		if mailbox.ValidateStoredMessage(inventory.target.RepoDID, message.RKey, message.Record, blobs[message.Record.Raw.Ref.Link]) != nil {
			invalidRKey = message.RKey
		}
	}
	if invalidRKey == "" {
		t.Fatal("fixture has no mismatched record")
	}
	for range 2 {
		got, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, invalidRKey)
		defer clear(raw)
		if got != nil || raw != nil || !errors.Is(err, mailbox.ErrIntegrity) {
			t.Fatalf("record mismatch: state=%t returnedBytes=%d error=%v", got != nil, len(raw), err)
		}
	}
	if credentials.repoGets != 1 || credentials.blobGets != 2 {
		t.Fatalf("repository reads=%d blobs=%d", credentials.repoGets, credentials.blobGets)
	}
}

func TestStoredMessageReductionsFollowSnapshotLifetime(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	source, err := client.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	initial, err := ReduceOfficialSpacesSource(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	rkey := initial.messages[0].RKey
	cached := cachedStoredMessageReduction(t, client)
	// More active scopes than the old independent reduction cache could hold.
	for range 40 {
		other, _ := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
		_, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), other, rkey)
		clear(raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cachedStoredMessageReduction(t, client) != cached || credentials.repoGets != 1 {
		t.Fatal("unchanged cached snapshot reduced again")
	}
	// A failed signed head must discard both snapshot and reduction, even when
	// the same commit is valid again on the next request.
	credentials.latest = `{}`
	if state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey); err == nil || state != nil || raw != nil {
		t.Fatal("invalid head accepted")
	}
	key, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	credentials.latest, credentials.car = encodeSyntheticSource(t, inventory, key)
	_, raw, err = ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cachedStoredMessageReduction(t, client) == cached || credentials.repoGets != 2 {
		t.Fatal("failed verification kept a reduction")
	}
}

func TestStoredMessageReadRejectsMutatedReduction(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, _ := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	expected, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, expected.messages[0].RKey)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Only package-private access can change the compressed cache bytes.
	cachedStoredMessageReduction(t, client).data[0] ^= 1
	if state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, expected.messages[0].RKey); err == nil || state != nil || raw != nil {
		t.Fatal("mutated reduction accepted")
	}
}

func TestStoredMessageReadRefetchesSnapshotWithBadRecordSeal(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	source, err := client.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state, err := ReduceOfficialSpacesSource(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	// Accessors return copies; change the private backing bytes to test corruption.
	record := reflect.ValueOf(source).Elem().FieldByName("records").Index(0).FieldByName("Value").Bytes()
	record[0] ^= 1
	if source.ValidateSeal() == nil {
		t.Fatal("mutated record retained a valid seal")
	}
	rkey := state.messages[0].RKey
	if state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey); !errors.Is(err, ErrSourceReduction) || state != nil || raw != nil {
		t.Fatal("mutated snapshot accepted")
	}
	state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	defer clear(raw)
	if err != nil || state.ValidateSeal() != nil || !bytes.Equal(raw, blobs[firstBlobCID(blobs)]) || credentials.repoGets != 2 {
		t.Fatalf("bad snapshot was not refetched: exports=%d error=%v", credentials.repoGets, err)
	}
}

func TestStoredMessageReductionKeepsSnapshotAfterFailedTrailingHead(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	expected, err := reduceOfficialSpacesInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	rkey := expected.messages[0].RKey
	_, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	cached := cachedStoredMessageReduction(t, client)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	credentials.after = `{}`
	if state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey); err == nil || state != nil || raw != nil {
		t.Fatal("invalid trailing head accepted")
	}
	credentials.after = ""
	_, raw, err = ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cachedStoredMessageReduction(t, client) != cached || credentials.repoGets != 1 {
		t.Fatal("failed trailing response discarded a valid snapshot or reduction")
	}
}

func cachedStoredMessageReduction(t *testing.T, client *officialspaces.Client) *cachedSourceState {
	t.Helper()
	source, err := client.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state, err := source.Reduce(t.Context(), func() (officialspaces.SnapshotReducedState, error) {
		t.Fatal("cached reduction missing")
		return nil, ErrSourceReduction
	})
	if err != nil {
		t.Fatal(err)
	}
	return state.(*cachedSourceState)
}

func TestStoredMessageReductionRejectsOtherSnapshot(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, _ := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	source, err := client.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReduceOfficialSpacesSource(t.Context(), source); err != nil {
		t.Fatal(err)
	}
	cached := cachedStoredMessageReduction(t, client)
	other := inventory.clone()
	other.revision = "3jzfcijpj2z2b"
	otherClient, _ := newSyntheticAuthenticatedClient(t, other, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	otherSource, err := otherClient.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherSource.Reduce(t.Context(), func() (officialspaces.SnapshotReducedState, error) { return cached, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := ReduceOfficialSpacesSource(t.Context(), otherSource); !errors.Is(err, ErrSourceReduction) {
		t.Fatal("valid reduction seal accepted for a different snapshot")
	}
	if _, err := ReduceOfficialSpacesSource(t.Context(), otherSource); err != nil {
		t.Fatalf("rejected reduction stayed cached: %v", err)
	}
}

func TestStoredMessageReductionRecoversFromOriginalSealFailure(t *testing.T) {
	inventory, blobs := validContentInventory(t)
	client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
	source, err := client.ReadSourceAuthenticatedRepository(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state, err := ReduceOfficialSpacesSource(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	cached := cachedStoredMessageReduction(t, client)
	state.seal[0] ^= 1
	// Keep the compressed seal valid while breaking the original state seal.
	var data bytes.Buffer
	writer, err := flate.NewWriter(&data, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	reader := flate.NewReader(bytes.NewReader(cached.data))
	var value encodedSourceState
	if err := json.NewDecoder(reader).Decode(&value); err != nil {
		t.Fatal(err)
	}
	reader.Close()
	value.Seal = state.seal
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	cached.data = data.Bytes()
	cached.seal = sha256.Sum256(cached.data)
	if _, err := ReduceOfficialSpacesSource(t.Context(), source); !errors.Is(err, ErrSourceReduction) {
		t.Fatal("invalid original seal accepted")
	}
	recovered, err := ReduceOfficialSpacesSource(t.Context(), source)
	if err != nil || recovered.ValidateSeal() != nil {
		t.Fatalf("rejected original seal stayed cached: %v", err)
	}
	if credentials.repoGets != 1 {
		t.Fatal("valid snapshot was discarded")
	}
}

// The message download starts from the cached mailbox while the first commit
// check runs. Bytes fetched that way must not be returned when the PDS has
// since removed the message or moves on during the read.
func TestStoredMessageReadDropsEarlyDownloadWhenMailboxChanged(t *testing.T) {
	key, err := atcrypto.ParsePrivateBytesP256(bytes.Repeat([]byte{0x71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	warm := func(t *testing.T) (*officialspaces.Client, *syntheticSourceCredentials, officialSpacesInventory, string) {
		inventory, blobs := validContentInventory(t)
		client, credentials := newSyntheticAuthenticatedClient(t, inventory, blobs, fmt.Sprintf("did:example:stored-message-%d", storedMessageTestReaders.Add(1)))
		expected, err := reduceOfficialSpacesInventory(t.Context(), inventory)
		if err != nil {
			t.Fatal(err)
		}
		rkey := expected.messages[0].RKey
		_, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
		if err != nil || len(raw) == 0 {
			t.Fatalf("first read: bytes=%d error=%v", len(raw), err)
		}
		clear(raw)
		return client, credentials, inventory, rkey
	}
	t.Run("message removed before the read", func(t *testing.T) {
		client, credentials, inventory, rkey := warm(t)
		removed := inventory.clone()
		removed.records = removeSourceCollection(removed.records, mailbox.MessageCollection, len(removed.records))
		removed.records = removeSourceCollection(removed.records, MessageStateRevisionCollection, len(removed.records))
		removed.records = removeSourceCollection(removed.records, MessageStateOperationCollection, len(removed.records))
		credentials.latest, credentials.car = encodeSyntheticSource(t, removed, key)
		blobGets := credentials.blobGets
		state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
		if err != nil || state == nil || raw != nil || len(state.Messages()) != 0 {
			t.Fatalf("removed message returned: bytes=%d error=%v", len(raw), err)
		}
		if credentials.blobGets != blobGets+1 {
			t.Fatalf("early downloads=%d, want 1", credentials.blobGets-blobGets)
		}
	})
	t.Run("mailbox changes after the download", func(t *testing.T) {
		client, credentials, inventory, rkey := warm(t)
		drifted := inventory.clone()
		drifted.revision = "3jzfcijpj2z2b"
		credentials.after, _ = encodeSyntheticSource(t, drifted, key)
		state, raw, err := ReadOfficialSpacesStoredMessage(t.Context(), client, rkey)
		if !errors.Is(err, officialspaces.ErrSnapshotVerification) || state != nil || raw != nil {
			t.Fatalf("changed mailbox returned: bytes=%d error=%v", len(raw), err)
		}
	})
}
