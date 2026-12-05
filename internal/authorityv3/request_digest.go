package authorityv3

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"
)

// Request digests implement the normative language-neutral encodings in
// docs/authority-v3-request-digests.md. Fields are enumerated explicitly below;
// their order does not depend on Go reflection or JSON serialization.

func StoreRequestDigest(input StoreInput) string {
	if input.DeletePending {
		input.DeletePending = false
		encoded := requestDigestEncoder{bytes: []byte("comail-authority-v3-deleted-store-request-v1\x00")}
		encoded.string(StoreRequestDigest(input))
		return encoded.digest()
	}

	if !input.DeliveredAt.IsZero() {
		deliveredAt := input.DeliveredAt.UTC().Format(time.RFC3339Nano)
		input.DeliveredAt = time.Time{}
		encoded := requestDigestEncoder{bytes: []byte("comail-authority-v3-dated-store-request-v1\x00")}
		encoded.string(StoreRequestDigest(input))
		encoded.string(deliveredAt)
		return encoded.digest()
	}
	if len(input.Placement.MailboxIDs) > 0 {
		encoded := requestDigestEncoder{bytes: []byte("comail-authority-v3-create-request-v1\x00")}
		encoded.string(input.RecipientDID)
		encoded.string(input.Placement.SourceKey)
		encoded.strings(input.Placement.MailboxIDs)
		encoded.strings(input.Placement.Keywords)
		encoded.byteString(input.Raw)
		return encoded.digest()
	}
	encoded := requestDigestEncoder{bytes: []byte("comail-authority-v3-store-request-v1\x00")}
	encoded.string(input.RecipientDID)
	encoded.string(input.Placement.SourceKey)
	encoded.uvarint(uint64(len(input.Placement.Folders)))
	for _, folder := range input.Placement.Folders {
		encoded.string(folder.SourceKey)
		encoded.string(folder.Name)
		encoded.string(folder.Role)
	}
	encoded.strings(input.Placement.Keywords)
	encoded.byteString(input.Raw)
	return encoded.digest()
}

func StateMutationRequestDigest(mutation StateMutation) string {
	encoded := requestDigestEncoder{bytes: []byte("comail-authority-v3-state-mutation-v1\x00")}
	encoded.string(mutation.SnapshotID)
	encoded.string(mutation.LogicalMessageID)
	encoded.string(mutation.OperationID)
	encoded.strings(mutation.ExpectedHeads)
	encoded.string(mutation.ExpectedHeadsDigest)
	encoded.string(mutation.ExpectedStateDigest)
	encoded.uvarint(mutation.ExpectedHeight)
	encoded.uvarint(uint64(mutation.ExpectedRevisionCount))
	encoded.string(mutation.Version)
	encoded.strings(mutation.MailboxIDs)
	encoded.strings(mutation.Keywords)
	encoded.boolean(mutation.DeletePending)
	encoded.boolean(mutation.Tombstone)
	return encoded.digest()
}

func DraftRequestDigest(input DraftInput) string {
	encoded := requestDigestEncoder{bytes: []byte("comail-authority-v3-draft-replace-v1\x00")}
	encoded.string(input.RecipientDID)
	encoded.string(input.SourceKey)
	encoded.byteString(input.Raw)
	encoded.string(StateMutationRequestDigest(input.Mutation))
	return encoded.digest()
}

type requestDigestEncoder struct {
	bytes []byte
}

func (encoder *requestDigestEncoder) uvarint(value uint64) {
	var buffer [binary.MaxVarintLen64]byte
	length := binary.PutUvarint(buffer[:], value)
	encoder.bytes = append(encoder.bytes, buffer[:length]...)
}

func (encoder *requestDigestEncoder) byteString(value []byte) {
	encoder.uvarint(uint64(len(value)))
	encoder.bytes = append(encoder.bytes, value...)
}

func (encoder *requestDigestEncoder) string(value string) {
	encoder.byteString([]byte(value))
}

func (encoder *requestDigestEncoder) strings(values []string) {
	encoder.uvarint(uint64(len(values)))
	for _, value := range values {
		encoder.string(value)
	}
}

func (encoder *requestDigestEncoder) boolean(value bool) {
	if value {
		encoder.bytes = append(encoder.bytes, 1)
		return
	}
	encoder.bytes = append(encoder.bytes, 0)
}

func (encoder *requestDigestEncoder) digest() string {
	sum := sha256.Sum256(encoder.bytes)
	clear(encoder.bytes)
	encoder.bytes = nil
	return "sha256-" + hex.EncodeToString(sum[:])
}
