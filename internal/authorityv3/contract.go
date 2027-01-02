// Package authorityv3 defines the HTTP contract and mailbox operations for
// member-authored, append-only Spaces records. A message can belong to several
// folders, and concurrent revisions can leave more than one head.
package authorityv3

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/comail-atproto/space-host/internal/submissionstate"
)

const ProtocolVersion = 3

const AuthorityGeneration = "official-v3"

var ErrConflict = errors.New("authorityv3: concurrent append conflict")
var ErrSubmissionNotBefore = errors.New("authorityv3: submission is not due yet")
var ErrSubmissionGrantMissing = errors.New("authorityv3: mailbox grant lacks submission collections")

type Target struct {
	ProviderID                     string `json:"providerId"`
	Origin                         string `json:"origin"`
	SpaceURI                       string `json:"spaceUri"`
	RepoDID                        string `json:"repoDid"`
	Epoch                          string `json:"epoch"`
	AuthorityCertificateSHA256     string `json:"authorityCertificateSha256,omitempty"`
	AuthorityCertificateGeneration string `json:"authorityCertificateGeneration,omitempty"`
}

type Capabilities struct {
	NativeAtomicSend           bool   `json:"nativeAtomicSend,omitempty"`
	PrivateRecords             bool   `json:"privateRecords"`
	ReferencedBlobs            bool   `json:"referencedBlobs"`
	AtomicCreateBatch          bool   `json:"atomicCreateBatch"`
	IdempotentOperationClaims  bool   `json:"idempotentOperationClaims"`
	AuthenticatedStableRead    bool   `json:"authenticatedStableRead"`
	CompleteInventory          bool   `json:"completeInventory"`
	ConcurrentHeads            bool   `json:"concurrentHeads"`
	Tombstones                 bool   `json:"tombstones"`
	SourceVersioning           bool   `json:"sourceVersioning"`
	NativeInventoryLookup      bool   `json:"nativeInventoryLookup,omitempty"`
	NativeInventory            bool   `json:"nativeInventory,omitempty"`
	NativeIMAPMailbox          bool   `json:"nativeIMAPMailbox,omitempty"`
	NativeMessageRead          bool   `json:"nativeMessageRead,omitempty"`
	NativeDraftReplace         bool   `json:"nativeDraftReplace,omitempty"`
	NativeMessageCreate        bool   `json:"nativeMessageCreate,omitempty"`
	NativeDeletedMail          bool   `json:"nativeDeletedMail,omitempty"`
	AuthorityCertificateSHA256 string `json:"authorityCertificateSha256"`
	AuthorityGeneration        string `json:"authorityCertificateGeneration"`

	NativeInventorySummaryVersion int `json:"nativeInventorySummaryVersion,omitempty"`
}

type FolderState struct {
	FolderID      string   `json:"folderId"`
	SnapshotID    string   `json:"snapshotId"`
	Name          string   `json:"name"`
	Role          string   `json:"role,omitempty"`
	Tombstone     bool     `json:"tombstone"`
	Heads         []string `json:"heads"`
	HeadsDigest   string   `json:"headsDigest"`
	StateDigest   string   `json:"stateDigest"`
	Height        uint64   `json:"height"`
	RevisionCount int      `json:"revisionCount"`
	// Internal reservation data stays out of the existing HTTP response shape.
	InitialName           string `json:"-"`
	InitialNameGeneration uint64 `json:"-"`
}

type MessageVersion struct {
	blobCID string
	// Internal only: older Inbox clients reject unknown fields in HTTP responses.
	DeliveredAt      string `json:"-"`
	URI              string `json:"uri"`
	RKey             string `json:"rkey"`
	Fingerprint      string `json:"fingerprint"`
	LogicalMessageID string `json:"logicalMessageId"`
	SourceKey        string `json:"sourceKey,omitempty"`
	SHA256           string `json:"sha256"`
	Size             int64  `json:"size"`
	Raw              []byte `json:"raw"`
}

type MessageState struct {
	LogicalMessageID string   `json:"logicalMessageId"`
	SnapshotID       string   `json:"snapshotId"`
	Version          string   `json:"version"`
	MailboxIDs       []string `json:"mailboxIds"`
	Keywords         []string `json:"keywords"`
	DeletePending    bool     `json:"deletePending"`
	Tombstone        bool     `json:"tombstone"`
	Heads            []string `json:"heads"`
	HeadsDigest      string   `json:"headsDigest"`
	StateDigest      string   `json:"stateDigest"`
	Height           uint64   `json:"height"`
	RevisionCount    int      `json:"revisionCount"`
	// Older Inbox clients reject unknown fields in HTTP responses.
	DeletedAt        string            `json:"-"`
	MembershipEpochs map[string]string `json:"-"`
}

type Snapshot struct {
	submission     func(string) (submissionstate.Submission, bool)
	Version        int              `json:"version"`
	Target         Target           `json:"target"`
	Revision       string           `json:"revision"`
	SnapshotID     string           `json:"snapshotId"`
	ManifestSHA256 string           `json:"manifestSha256"`
	Folders        []FolderState    `json:"folders"`
	Messages       []MessageVersion `json:"messages"`
	States         []MessageState   `json:"states"`
	inventory      *inventorySource
}

type FolderSelection struct {
	SourceKey string `json:"sourceKey"`
	Name      string `json:"name"`
	Role      string `json:"role,omitempty"`
}

type Placement struct {
	SourceKey  string            `json:"sourceKey,omitempty"`
	Folders    []FolderSelection `json:"folders"`
	MailboxIDs []string          `json:"mailboxIds,omitempty"`
	Keywords   []string          `json:"keywords"`
}

type StateMutation struct {
	SnapshotID            string   `json:"snapshotId"`
	LogicalMessageID      string   `json:"logicalMessageId"`
	OperationID           string   `json:"operationId"`
	ExpectedHeads         []string `json:"expectedHeads"`
	ExpectedHeadsDigest   string   `json:"expectedHeadsDigest"`
	ExpectedStateDigest   string   `json:"expectedStateDigest"`
	ExpectedHeight        uint64   `json:"expectedHeight"`
	ExpectedRevisionCount int      `json:"expectedRevisionCount"`
	Version               string   `json:"version"`
	MailboxIDs            []string `json:"mailboxIds"`
	Keywords              []string `json:"keywords"`
	DeletePending         bool     `json:"deletePending"`
	Tombstone             bool     `json:"tombstone"`
}

// FolderMutation appends one custom-folder create, rename, or tombstone
// revision against one exact reduced folder snapshot.
type FolderMutation struct {
	FolderID              string   `json:"folderId"`
	SourceKey             string   `json:"sourceKey,omitempty"`
	OperationID           string   `json:"operationId"`
	SnapshotID            string   `json:"snapshotId"`
	ExpectedHeads         []string `json:"expectedHeads"`
	ExpectedHeadsDigest   string   `json:"expectedHeadsDigest"`
	ExpectedStateDigest   string   `json:"expectedStateDigest"`
	ExpectedHeight        uint64   `json:"expectedHeight"`
	ExpectedRevisionCount int      `json:"expectedRevisionCount"`
	Name                  string   `json:"name,omitempty"`
	Tombstone             bool     `json:"tombstone"`
}

type SubmissionIntentInput struct {
	OperationID      string   `json:"operationId"`
	LogicalMessageID string   `json:"logicalMessageId"`
	Fingerprint      string   `json:"fingerprint"`
	Sender           string   `json:"sender"`
	Recipients       []string `json:"recipients"`
	NotBefore        string   `json:"notBefore,omitempty"`
	DSNNotify        []string `json:"dsnNotify,omitempty"`
}

type SubmissionClaimInput struct {
	readback      *SubmissionMessage
	OperationID   string   `json:"operationId"`
	RequestDigest string   `json:"requestDigest"`
	Attempt       uint32   `json:"attempt"`
	ClaimToken    string   `json:"claimToken"`
	Recipients    []string `json:"recipients"`
	ClaimedAt     string   `json:"-"`
}

type SubmissionCancelInput struct {
	OperationID   string `json:"operationId"`
	RequestDigest string `json:"requestDigest"`
	Attempt       uint32 `json:"attempt"`
}

type SubmissionResultInput struct {
	OperationID   string                       `json:"operationId"`
	RequestDigest string                       `json:"requestDigest"`
	Attempt       uint32                       `json:"attempt"`
	ClaimToken    string                       `json:"claimToken"`
	Outcomes      []SubmissionRecipientOutcome `json:"outcomes"`
	ClaimedAt     string                       `json:"-"`
	CompletedAt   string                       `json:"-"`
}

type SubmissionMessageInput struct {
	snapshotID    string
	OperationID   string `json:"operationId"`
	RequestDigest string `json:"requestDigest"`
	Attempt       uint32 `json:"attempt"`
	ClaimToken    string `json:"claimToken"`
}

type SubmissionRecipientOutcome struct {
	Recipient string `json:"recipient"`
	Status    string `json:"status"`
	SMTPCode  int    `json:"smtpCode,omitempty"`
	Receipt   string `json:"receipt,omitempty"`
}

type SubmissionDecision struct {
	Attempt          uint32                       `json:"attempt"`
	Decision         string                       `json:"decision"`
	ClaimedAt        string                       `json:"claimedAt,omitempty"`
	CompletedAt      string                       `json:"completedAt,omitempty"`
	ClaimTokenSHA256 string                       `json:"claimTokenSha256,omitempty"`
	Recipients       []string                     `json:"recipients"`
	Result           []SubmissionRecipientOutcome `json:"result,omitempty"`
}

type SubmissionState struct {
	SubmissionID      string                       `json:"submissionId"`
	OperationID       string                       `json:"operationId"`
	RequestDigest     string                       `json:"requestDigest"`
	Intent            SubmissionIntentInput        `json:"intent"`
	Decisions         []SubmissionDecision         `json:"decisions"`
	Status            string                       `json:"status"`
	Attempt           uint32                       `json:"attempt"`
	LastResult        []SubmissionRecipientOutcome `json:"lastResult,omitempty"`
	PendingRecipients []string                     `json:"pendingRecipients,omitempty"`
}

type SubmissionPage struct {
	SnapshotID string            `json:"snapshotId"`
	Total      int               `json:"total"`
	Entries    []SubmissionState `json:"entries"`
	NextAfter  string            `json:"nextAfter,omitempty"`
}

type submissionIntentRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
	SubmissionIntentInput
}

type submissionClaimRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
	SubmissionClaimInput
}

type submissionCancelRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
	SubmissionCancelInput
}

type submissionResultRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
	SubmissionResultInput
}

type submissionMessageRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
	SubmissionMessageInput
}

type submissionInventoryRequest struct {
	Version     int             `json:"version"`
	Target      Target          `json:"target"`
	SnapshotID  string          `json:"snapshotId,omitempty"`
	After       string          `json:"after,omitempty"`
	Limit       int             `json:"limit"`
	OperationID json.RawMessage `json:"operationId,omitempty"`
}

type submissionResponse struct {
	Version    int             `json:"version"`
	ProviderID string          `json:"providerId"`
	Target     Target          `json:"target"`
	Result     SubmissionState `json:"result"`
}

type submissionClaimResponse struct {
	Message    *submissionMessageResponse `json:"message,omitempty"`
	Version    int                        `json:"version"`
	ProviderID string                     `json:"providerId"`
	Target     Target                     `json:"target"`
	Result     SubmissionState            `json:"result"`
	ClaimToken string                     `json:"claimToken"`
}

type submissionInventoryResponse struct {
	Version    int            `json:"version"`
	ProviderID string         `json:"providerId"`
	Target     Target         `json:"target"`
	Result     SubmissionPage `json:"result"`
}

type submissionMessageResponse struct {
	SnapshotID       string `json:"snapshotId,omitempty"`
	Version          int    `json:"version"`
	ProviderID       string `json:"providerId"`
	Target           Target `json:"target"`
	SubmissionID     string `json:"submissionId"`
	OperationID      string `json:"operationId"`
	Attempt          uint32 `json:"attempt"`
	Fingerprint      string `json:"fingerprint"`
	LogicalMessageID string `json:"logicalMessageId"`
	Raw              []byte `json:"raw"`
}

type submissionCapabilitiesRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
}

type submissionCapabilitiesResponse struct {
	Version                 int    `json:"version"`
	ProviderID              string `json:"providerId"`
	Target                  Target `json:"target"`
	Supported               bool   `json:"supported"`
	ReauthorizationRequired bool   `json:"reauthorizationRequired,omitempty"`
	MaxDelayedSendSeconds   int64  `json:"maxDelayedSendSeconds"`
}

type submissionTargetRequest struct {
	Version  int    `json:"version"`
	ActorDID string `json:"actorDid"`
}

type submissionTargetResponse struct {
	Version   int    `json:"version"`
	Target    Target `json:"target"`
	Supported bool   `json:"supported"`
}

type Receipt struct {
	Target      Target `json:"target"`
	Fingerprint string `json:"fingerprint"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	Verified    bool   `json:"verified"`
}

type StoreInput struct {
	submission    *storeSubmission
	readback      *MessageSelection
	RecipientDID  string
	Placement     Placement
	Raw           []byte
	DeliveredAt   time.Time
	DeletePending bool
}

// Engine owns all provider credentials and append-only repository mechanics.
// The HTTP handler has already authenticated and exact-target-validated every
// request before invoking it.
type Engine interface {
	Capabilities(context.Context) (Capabilities, error)
	Store(context.Context, StoreInput) (Receipt, error)
	Snapshot(context.Context) (Snapshot, error)
	AppendState(context.Context, StateMutation) (MessageState, error)
}

// FolderEngine is optional. An engine can support message operations
// without advertising support for folder revisions.
type FolderEngine interface {
	AppendFolder(context.Context, FolderMutation) (FolderState, error)
}

// SubmissionEngine stores every outbound intent and SMTP outcome in the PDS.
// It is optional so providers without the complete recovery contract do not
// advertise native send support.
type SubmissionEngine interface {
	CreateSubmission(context.Context, SubmissionIntentInput) (SubmissionState, error)
	ClaimSubmission(context.Context, SubmissionClaimInput) (SubmissionState, error)
	CancelSubmission(context.Context, SubmissionCancelInput) (SubmissionState, error)
	RecordSubmissionResult(context.Context, SubmissionResultInput) (SubmissionState, error)
	SubmissionInventory(context.Context, string, string, int) (SubmissionPage, error)
	SubmissionByOperation(context.Context, string) (SubmissionPage, error)
}

type SubmissionMessageEngine interface {
	ReadSubmissionMessage(context.Context, SubmissionMessageInput) (SubmissionMessage, error)
}

type SubmissionGrantEngine interface {
	SubmissionCollectionsGranted(context.Context) (bool, error)
}

type SubmissionReauthorizationEngine interface {
	SubmissionReauthorizationRequired(context.Context) (bool, error)
}

type SubmissionMessage struct {
	snapshotID       string
	SubmissionID     string
	OperationID      string
	Attempt          uint32
	Fingerprint      string
	LogicalMessageID string
	Raw              []byte
}

type capabilityRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
}

type capabilityResponse struct {
	Version      int          `json:"version"`
	ProviderID   string       `json:"providerId"`
	Target       Target       `json:"target"`
	Capabilities Capabilities `json:"capabilities"`
}

type protocolMessage struct {
	Raw []byte `json:"raw"`
}

type storeRequest struct {
	Submission    *SubmissionIntentInput `json:"submission,omitempty"`
	Version       int                    `json:"version"`
	Target        Target                 `json:"target"`
	RecipientDID  string                 `json:"recipientDid"`
	DeliveredAt   string                 `json:"deliveredAt,omitempty"`
	DeletePending bool                   `json:"deletePending,omitempty"`
	Placement     Placement              `json:"placement"`
	Message       protocolMessage        `json:"message"`
}

type storeResponse struct {
	Submission *SubmissionState  `json:"submission,omitempty"`
	Readback   *MessageSelection `json:"readback,omitempty"`
	Version    int               `json:"version"`
	ProviderID string            `json:"providerId"`
	Target     Target            `json:"target"`
	Receipt    Receipt           `json:"receipt"`
}

type snapshotRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
}

type snapshotResponse struct {
	Version    int      `json:"version"`
	ProviderID string   `json:"providerId"`
	Target     Target   `json:"target"`
	Snapshot   Snapshot `json:"snapshot"`
}

type stateRequest struct {
	Version  int           `json:"version"`
	Target   Target        `json:"target"`
	Mutation StateMutation `json:"mutation"`
}

type stateResponse struct {
	Version     int          `json:"version"`
	ProviderID  string       `json:"providerId"`
	Target      Target       `json:"target"`
	OperationID string       `json:"operationId"`
	State       MessageState `json:"state"`
}

type folderRequest struct {
	Version  int            `json:"version"`
	Target   Target         `json:"target"`
	Mutation FolderMutation `json:"mutation"`
}

type folderResponse struct {
	Version     int         `json:"version"`
	ProviderID  string      `json:"providerId"`
	Target      Target      `json:"target"`
	OperationID string      `json:"operationId"`
	Folder      FolderState `json:"folder"`
}

// DraftInput replaces content and state in one atomic create batch.
type DraftInput struct {
	RecipientDID string
	SourceKey    string
	Raw          []byte
	Mutation     StateMutation
}

type DraftEngine interface {
	ReplaceDraft(context.Context, DraftInput) (Receipt, MessageState, error)
}

type draftRequest struct {
	Version      int             `json:"version"`
	Target       Target          `json:"target"`
	RecipientDID string          `json:"recipientDid"`
	SourceKey    string          `json:"sourceKey"`
	Message      protocolMessage `json:"message"`
	Mutation     StateMutation   `json:"mutation"`
}

type draftResponse struct {
	Version     int          `json:"version"`
	ProviderID  string       `json:"providerId"`
	Target      Target       `json:"target"`
	OperationID string       `json:"operationId"`
	Receipt     Receipt      `json:"receipt"`
	State       MessageState `json:"state"`
}

// MessageSelection is a partial verified read, not a complete inventory.
type MessageSelection struct {
	SnapshotID  string         `json:"snapshotId"`
	DeliveredAt string         `json:"deliveredAt,omitempty"`
	Message     MessageVersion `json:"message"`
	State       MessageState   `json:"state"`
	Folders     []FolderState  `json:"folders"`
}
type MessageReadEngine interface {
	ReadMessage(context.Context, string, string) (MessageSelection, error)
}

// DeletedMailEngine lists and reads deleted mail that the PDS still holds.
type DeletedMailEngine interface {
	DeletedInventory(context.Context, inventoryRequest) (DeletedPage, error)
	ReadDeletedMessage(context.Context, string, string) (MessageSelection, error)
}
type messageReadRequest struct {
	Version          int    `json:"version"`
	Target           Target `json:"target"`
	LogicalMessageID string `json:"logicalMessageId"`
	Fingerprint      string `json:"fingerprint"`
	// Deleted reads a deleted message. Its folders are the ones that still exist.
	Deleted bool `json:"deleted,omitempty"`
}
type messageReadResponse struct {
	Version    int              `json:"version"`
	ProviderID string           `json:"providerId"`
	Target     Target           `json:"target"`
	Result     MessageSelection `json:"result"`
}

// InventoryMessage is authenticated metadata; its blob bytes have not been verified.
type InventoryMessage struct {
	URI              string `json:"uri"`
	RKey             string `json:"rkey"`
	Fingerprint      string `json:"fingerprint"`
	LogicalMessageID string `json:"logicalMessageId"`
	SourceKey        string `json:"sourceKey,omitempty"`
	SHA256           string `json:"sha256"`
	Size             int64  `json:"size"`
}
type InventoryEntry struct {
	Message      InventoryMessage `json:"message"`
	State        MessageState     `json:"state"`
	DeliveredAt  string           `json:"deliveredAt,omitempty"`
	EmailSummary *EmailSummary    `json:"emailSummary,omitempty"`
	// DeletedAt is set only in a list of deleted mail.
	DeletedAt string `json:"deletedAt,omitempty"`
}
type EmailSummary struct {
	ThreadID      string              `json:"threadId"`
	SentAt        string              `json:"sentAt,omitempty"`
	From          []EmailAddress      `json:"from"`
	To            []EmailAddress      `json:"to"`
	Cc            []EmailAddress      `json:"cc"`
	Bcc           []EmailAddress      `json:"bcc"`
	Subject       string              `json:"subject"`
	Preview       string              `json:"preview"`
	HasAttachment bool                `json:"hasAttachment"`
	Headers       map[string][]string `json:"headers"`
}
type EmailAddress struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}
type InventoryPage struct {
	SnapshotID string           `json:"snapshotId"`
	Folders    []FolderState    `json:"folders"`
	Entries    []InventoryEntry `json:"entries"`
	Total      int              `json:"total"`
	NextAfter  string           `json:"nextAfter,omitempty"`
}

// DeletedPage lists deleted mail, the last deleted first.
type DeletedPage struct {
	SnapshotID string           `json:"snapshotId"`
	Entries    []InventoryEntry `json:"entries"`
	Total      int              `json:"total"`
}
type InventoryEngine interface {
	Inventory(context.Context, inventoryRequest) (InventoryPage, error)
}
type inventoryRequest struct {
	LogicalMessageID string `json:"logicalMessageId,omitempty"`
	Version          int    `json:"version"`
	Target           Target `json:"target"`
	SnapshotID       string `json:"snapshotId,omitempty"`
	After            string `json:"after,omitempty"`
	Limit            int    `json:"limit"`

	EmailSummaryVersion *int `json:"emailSummaryVersion,omitempty"`
	// NewestInbox asks for only the newest Limit messages of the inbox folder.
	NewestInbox bool `json:"newestInbox,omitempty"`
	// Deleted asks for deleted mail instead.
	Deleted *deletedQuery `json:"deleted,omitempty"`
}
type deletedQuery struct {
	Days     int `json:"days"`
	Position int `json:"position"`
}
type deletedInventoryResponse struct {
	Version    int         `json:"version"`
	ProviderID string      `json:"providerId"`
	Target     Target      `json:"target"`
	Result     DeletedPage `json:"result"`
}
type inventoryResponse struct {
	Version    int           `json:"version"`
	ProviderID string        `json:"providerId"`
	Target     Target        `json:"target"`
	Result     InventoryPage `json:"result"`
}
