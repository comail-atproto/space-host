// Package imapuid validates the durable mailbox identities used by IMAP.
// These records contain message references and protocol numbers, never mail bytes.
package imapuid

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

const (
	Collection         = "email.atmos.imapIdentity"
	MaxIdentityRecords = 100_000
	MaxUID             = uint32(math.MaxUint32)
)

var (
	ErrInvalidRecord   = errors.New("imapuid: invalid identity record")
	ErrUIDExhausted    = errors.New("imapuid: UID space exhausted")
	ErrOperationReplay = errors.New("imapuid: operation replay conflicts with stored assignment")
)

type Kind string

const (
	KindFolder      Kind = "folder"
	KindMessage     Kind = "message"
	KindSubscribe   Kind = "subscribe"
	KindUnsubscribe Kind = "unsubscribe"
	// MaxSubscriptions matches the authority's existing bounded mailbox-name scale.
	MaxSubscriptions = 4096
)

// IdentityRecord is one append-only allocation in a DID's PDS repository.
// Sequence is the create-only slot and, for folder records, the UIDVALIDITY
// value. Message UIDs increase independently within each folder; subscriptions
// use slots without changing message UID counters.
type IdentityRecord struct {
	Type              string `json:"$type"`
	Sequence          uint32 `json:"sequence"`
	Kind              Kind   `json:"kind"`
	FolderID          string `json:"folderId,omitempty"`
	UIDValidity       uint32 `json:"uidValidity,omitempty"`
	UID               uint32 `json:"uid,omitempty"`
	OperationID       string `json:"operationId,omitempty"`
	LogicalMessageID  string `json:"logicalMessageId,omitempty"`
	Version           string `json:"version,omitempty"`
	MembershipEpoch   string `json:"membershipEpoch,omitempty"`
	MailboxName       string `json:"mailboxName,omitempty"`
	ClientOperationID string `json:"clientOperationId,omitempty"`
}

// Record pairs the strict record value with its deterministic PDS rkey.
type Record struct {
	RKey  string
	Value IdentityRecord
}

type MessageBinding struct {
	FolderID         string
	LogicalMessageID string
	Version          string
	MembershipEpoch  string
}

type FolderIdentity struct {
	FolderID    string
	UIDValidity uint32
}

type MessageIdentity struct {
	FolderID         string
	UID              uint32
	OperationID      string
	LogicalMessageID string
	Version          string
	MembershipEpoch  string
}

type Subscription struct {
	MailboxName string `json:"mailboxName"`
	Subscribed  bool   `json:"subscribed"`
}

type SubscriptionOperation struct {
	OperationID string
	Sequence    uint32
	MailboxName string
	Subscribed  bool
}

type Inventory struct {
	folders                map[string]FolderIdentity
	messages               map[string]MessageIdentity
	operations             map[string]MessageIdentity
	subscriptionOperations map[string]SubscriptionOperation
	subscriptions          map[string]Subscription
	lastUID                map[string]uint32
	nextSlot               uint64
}

func NewFolderRecord(actorDID, folderID string, sequence uint64) (Record, error) {
	if !validActor(actorDID) || !validFolderID(folderID) || sequence == 0 || sequence > uint64(MaxUID) {
		return Record{}, ErrUIDExhausted
	}
	value := IdentityRecord{
		Type: Collection, Sequence: uint32(sequence), Kind: KindFolder,
		FolderID: folderID, UIDValidity: uint32(sequence),
	}
	return Record{RKey: slotRKey(sequence), Value: value}, nil
}

func NewMessageRecord(actorDID string, sequence uint64, binding MessageBinding, uid uint32) (Record, error) {
	if !validActor(actorDID) || !validFolderID(binding.FolderID) || !validSHA256(binding.LogicalMessageID) ||
		!validSHA256(binding.Version) || !validStateRKey(binding.MembershipEpoch) ||
		sequence == 0 || sequence > uint64(MaxUID) || uid == 0 {
		return Record{}, ErrInvalidRecord
	}
	value := IdentityRecord{
		Type: Collection, Sequence: uint32(sequence), Kind: KindMessage, FolderID: binding.FolderID, UID: uid,
		OperationID:      messageOperationID(actorDID, binding.FolderID, binding.MembershipEpoch),
		LogicalMessageID: binding.LogicalMessageID, Version: binding.Version,
		MembershipEpoch: binding.MembershipEpoch,
	}
	return Record{RKey: slotRKey(sequence), Value: value}, nil
}

func ReduceInventory(actorDID string, records []Record) (Inventory, error) {
	if !validActor(actorDID) || len(records) > MaxIdentityRecords {
		return Inventory{}, ErrInvalidRecord
	}
	ordered := append([]Record(nil), records...)
	sortRecords(ordered)
	result := Inventory{
		folders: make(map[string]FolderIdentity), messages: make(map[string]MessageIdentity),
		operations: make(map[string]MessageIdentity), subscriptionOperations: make(map[string]SubscriptionOperation),
		subscriptions: make(map[string]Subscription), lastUID: make(map[string]uint32), nextSlot: 1,
	}
	for index, entry := range ordered {
		sequence := uint64(index + 1)
		if !ValidRecord(actorDID, entry) || uint64(entry.Value.Sequence) != sequence || entry.RKey != slotRKey(sequence) {
			return Inventory{}, ErrInvalidRecord
		}
		switch entry.Value.Kind {
		case KindFolder:
			if _, exists := result.folders[entry.Value.FolderID]; exists {
				return Inventory{}, ErrInvalidRecord
			}
			result.folders[entry.Value.FolderID] = FolderIdentity{
				FolderID: entry.Value.FolderID, UIDValidity: entry.Value.UIDValidity,
			}
		case KindMessage:
			if _, exists := result.folders[entry.Value.FolderID]; !exists || entry.Value.UID != result.lastUID[entry.Value.FolderID]+1 {
				return Inventory{}, ErrInvalidRecord
			}
			identity := MessageIdentity{
				FolderID: entry.Value.FolderID, UID: entry.Value.UID,
				OperationID: entry.Value.OperationID, LogicalMessageID: entry.Value.LogicalMessageID,
				Version: entry.Value.Version, MembershipEpoch: entry.Value.MembershipEpoch,
			}
			key := messageKey(identity.FolderID, identity.MembershipEpoch)
			if _, exists := result.messages[key]; exists {
				return Inventory{}, ErrInvalidRecord
			}
			if _, exists := result.operations[identity.OperationID]; exists {
				return Inventory{}, ErrInvalidRecord
			}
			result.messages[key] = identity
			result.operations[identity.OperationID] = identity
			result.lastUID[identity.FolderID] = identity.UID
		case KindSubscribe, KindUnsubscribe:
			operationID := entry.Value.ClientOperationID
			if _, exists := result.subscriptionOperations[operationID]; exists {
				return Inventory{}, ErrInvalidRecord
			}
			subscribed := entry.Value.Kind == KindSubscribe
			operation := SubscriptionOperation{OperationID: entry.Value.ClientOperationID, Sequence: entry.Value.Sequence,
				MailboxName: entry.Value.MailboxName, Subscribed: subscribed}
			result.subscriptionOperations[operationID] = operation
			canonicalName := canonicalMailboxName(entry.Value.MailboxName)
			result.subscriptions[canonicalName] = Subscription{MailboxName: canonicalName, Subscribed: subscribed}
		default:
			return Inventory{}, ErrInvalidRecord
		}
		result.nextSlot = sequence + 1
	}
	return result, nil
}

func (inventory Inventory) Folder(folderID string) (FolderIdentity, bool) {
	identity, ok := inventory.folders[folderID]
	return identity, ok
}

func (inventory Inventory) Message(folderID, logicalMessageID, membershipEpoch string) (MessageIdentity, bool) {
	identity, ok := inventory.messages[messageKey(folderID, membershipEpoch)]
	if !ok || identity.LogicalMessageID != logicalMessageID {
		return MessageIdentity{}, false
	}
	return identity, true
}

func (inventory Inventory) Operation(operationID string) (MessageIdentity, bool) {
	identity, ok := inventory.operations[operationID]
	return identity, ok
}

func (inventory Inventory) SubscriptionOperation(operationID string) (SubscriptionOperation, bool) {
	operation, ok := inventory.subscriptionOperations[operationID]
	return operation, ok
}

func (inventory Inventory) Subscriptions() []Subscription {
	result := make([]Subscription, 0, len(inventory.subscriptions))
	for _, subscription := range inventory.subscriptions {
		if subscription.Subscribed {
			result = append(result, subscription)
		}
	}
	slices.SortFunc(result, func(left, right Subscription) int { return strings.Compare(left.MailboxName, right.MailboxName) })
	return result
}

func (inventory Inventory) UIDNext(folderID string) (uint32, error) {
	if _, ok := inventory.folders[folderID]; !ok {
		return 0, ErrInvalidRecord
	}
	last := inventory.lastUID[folderID]
	if last == MaxUID {
		return 0, ErrUIDExhausted
	}
	return last + 1, nil
}

func (inventory Inventory) NextSlot() (uint32, error) {
	if inventory.nextSlot == 0 || inventory.nextSlot > uint64(MaxUID) {
		return 0, ErrUIDExhausted
	}
	return uint32(inventory.nextSlot), nil
}

func ValidRecord(actorDID string, entry Record) bool {
	value := entry.Value
	if !validActor(actorDID) || value.Type != Collection || value.Sequence == 0 || entry.RKey != slotRKey(uint64(value.Sequence)) {
		return false
	}
	switch value.Kind {
	case KindFolder:
		return validFolderID(value.FolderID) && value.MailboxName == "" && value.ClientOperationID == "" && value.UIDValidity == value.Sequence && value.UID == 0 && value.OperationID == "" &&
			value.LogicalMessageID == "" && value.Version == "" && value.MembershipEpoch == ""
	case KindMessage:
		return validFolderID(value.FolderID) && value.MailboxName == "" && value.ClientOperationID == "" && value.UIDValidity == 0 && value.UID != 0 &&
			value.OperationID == messageOperationID(actorDID, value.FolderID, value.MembershipEpoch) &&
			validSHA256(value.LogicalMessageID) && validSHA256(value.Version) && validStateRKey(value.MembershipEpoch)
	case KindSubscribe, KindUnsubscribe:
		return value.FolderID == "" && value.UIDValidity == 0 && value.UID == 0 &&
			validOperationID(value.ClientOperationID) && value.OperationID == subscriptionOperationID(actorDID, value.ClientOperationID) &&
			validMailboxName(value.MailboxName) && value.MailboxName == canonicalMailboxName(value.MailboxName) &&
			value.LogicalMessageID == "" && value.Version == "" && value.MembershipEpoch == ""
	default:
		return false
	}
}

func NewSubscriptionRecord(actorDID string, sequence uint64, operationID, mailboxName string, subscribed bool) (Record, error) {
	if !validActor(actorDID) || !validOperationID(operationID) || !validMailboxName(mailboxName) || sequence == 0 || sequence > uint64(MaxUID) {
		return Record{}, ErrInvalidRecord
	}
	kind := KindUnsubscribe
	if subscribed {
		kind = KindSubscribe
	}
	value := IdentityRecord{Type: Collection, Sequence: uint32(sequence), Kind: kind,
		OperationID: subscriptionOperationID(actorDID, operationID), MailboxName: canonicalMailboxName(mailboxName), ClientOperationID: operationID}
	return Record{RKey: slotRKey(sequence), Value: value}, nil
}

func ValidSubscriptionInput(actorDID, operationID, mailboxName string) bool {
	return validActor(actorDID) && validOperationID(operationID) && validMailboxName(mailboxName)
}

func ValidSubscriptionName(mailboxName string) bool {
	return validMailboxName(mailboxName) && mailboxName == canonicalMailboxName(mailboxName)
}

func CanonicalMailboxName(value string) string { return canonicalMailboxName(value) }

func subscriptionOperationID(actorDID, operationID string) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("comail-imap-subscription-operation-v1\x00"))
	writeField(hash, actorDID)
	writeField(hash, operationID)
	return "imap-subscription:" + hex.EncodeToString(hash.Sum(nil))
}

func validOperationID(value string) bool {
	if value == "" || len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) || unicode.IsSpace(char) {
			return false
		}
	}
	return true
}

func validMailboxName(value string) bool {
	if value == "" || len(value) > 255 || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func canonicalMailboxName(value string) string {
	if len(value) == len("INBOX") {
		var canonical [5]byte
		for index := range value {
			char := value[index]
			if char >= 'a' && char <= 'z' {
				char -= 'a' - 'A'
			}
			canonical[index] = char
		}
		if string(canonical[:]) == "INBOX" {
			return "INBOX"
		}
	}
	return value
}

func messageOperationID(actorDID, folderID, membershipEpoch string) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("comail-imap-membership-uid-operation-v1\x00"))
	writeField(hash, actorDID)
	writeField(hash, folderID)
	writeField(hash, membershipEpoch)
	return "imap-" + hex.EncodeToString(hash.Sum(nil))
}

type byteWriter interface{ Write([]byte) (int, error) }

func writeField(writer byteWriter, value string) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = writer.Write(length[:])
	_, _ = writer.Write([]byte(value))
}

func slotRKey(sequence uint64) string {
	return "n" + fmt.Sprintf("%010d", sequence)
}

func messageKey(folderID, epoch string) string { return folderID + "\x00" + epoch }

func validActor(value string) bool {
	_, err := syntax.ParseDID(value)
	return err == nil
}

func validFolderID(value string) bool {
	if len(value) != len("folder-")+sha256.Size*2 || !strings.HasPrefix(value, "folder-") {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "folder-"))
	return err == nil && len(decoded) == sha256.Size && strings.ToLower(strings.TrimPrefix(value, "folder-")) == strings.TrimPrefix(value, "folder-")
}

func validSHA256(value string) bool {
	if len(value) != len("sha256-")+sha256.Size*2 || !strings.HasPrefix(value, "sha256-") {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256-"))
	return err == nil && len(decoded) == sha256.Size && strings.ToLower(strings.TrimPrefix(value, "sha256-")) == strings.TrimPrefix(value, "sha256-")
}

func validStateRKey(value string) bool {
	if len(value) != len("state-")+sha256.Size*2 || !strings.HasPrefix(value, "state-") {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "state-"))
	return err == nil && len(decoded) == sha256.Size && strings.ToLower(strings.TrimPrefix(value, "state-")) == strings.TrimPrefix(value, "state-")
}

func sortRecords(records []Record) {
	slices.SortFunc(records, func(left, right Record) int {
		return strings.Compare(left.RKey, right.RKey)
	})
}
