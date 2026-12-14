package authorityv3

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

const (
	maxRequestBytes  = 14 * 1024 * 1024
	maxSnapshotBytes = 64 * 1024 * 1024
	// maxSnapshotResponseBytes is the official-v3 whole-response cap shared
	// with the relay client. It fits the base64 expansion of the raw-byte
	// ceiling plus 42.66 MiB of metadata. Larger inventories fail closed
	// until the protocol grows pagination.
	maxSnapshotResponseBytes = 128 << 20
	maxFolders               = 4096
	maxMessages              = 100_000
	maxStateMailboxIDs       = 32
	maxStateKeywords         = 128
	maxStateRevisions        = 4096
)

type Config struct {
	Token                string
	SubmissionInboxToken string
	SubmissionRelayToken string
	Target               Target
	Engine               Engine
}

type Handler struct {
	tokenHash           [sha256.Size]byte
	submissionInboxHash [sha256.Size]byte
	submissionRelayHash [sha256.Size]byte
	target              Target
	engine              Engine
	logger              *slog.Logger
	bindingID           string
	lastSnapshotSuccess atomic.Int64
	pdsMovedLogged      atomic.Bool
}

func NewHandler(config Config) (*Handler, error) {
	if !validBearer(config.Token) || (config.SubmissionInboxToken != "" && !validBearer(config.SubmissionInboxToken)) ||
		(config.SubmissionRelayToken != "" && !validBearer(config.SubmissionRelayToken)) ||
		(config.SubmissionInboxToken != "" && config.SubmissionInboxToken == config.Token) ||
		(config.SubmissionRelayToken != "" && (config.SubmissionRelayToken == config.Token || config.SubmissionRelayToken == config.SubmissionInboxToken)) {
		return nil, errors.New("authorityv3: exact bearer token is required")
	}
	return newHandlerWithTokenHashes(sha256.Sum256([]byte(config.Token)), optionalTokenHash(config.SubmissionInboxToken), optionalTokenHash(config.SubmissionRelayToken), config.Target, config.Engine)
}

func newHandlerWithTokenHashes(tokenHash, submissionInboxHash, submissionRelayHash [sha256.Size]byte, target Target, engine Engine) (*Handler, error) {
	if engine == nil {
		return nil, errors.New("authorityv3: engine is required")
	}
	if !validTarget(target) {
		return nil, errors.New("authorityv3: exact official-v3 target is required")
	}
	return &Handler{
		tokenHash: tokenHash, submissionInboxHash: submissionInboxHash, submissionRelayHash: submissionRelayHash,
		target: target, engine: engine, logger: slog.Default(), bindingID: rand.Text(),
	}, nil
}

func (handler *Handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	spacesdk.AdmissionHandler(requestClass(request), http.HandlerFunc(handler.serveHTTP)).ServeHTTP(response, request)
}

func requestClass(request *http.Request) spacesdk.Class {
	class := spacesdk.Interactive
	switch {
	case request.URL.Path == "/v3/messages/store":
		class = spacesdk.Delivery
	case request.URL.Path == "/v3/snapshot", submissionRouteRole(request.URL.Path) == "relay", request.URL.Path == "/v3/submissions/resolve":
		class = spacesdk.Background
	}
	switch request.Header.Get("X-Comail-Work-Class") {
	case string(spacesdk.Interactive):
		class = spacesdk.Interactive
	case string(spacesdk.Background):
		class = spacesdk.Background
	case string(spacesdk.Delivery):
		class = spacesdk.Delivery
	}
	// The class is only a scheduling hint. serveHTTP still authenticates the
	// exact bearer and target before any SDK work can run.
	return class
}

func (handler *Handler) serveHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	if request.Method != http.MethodPost {
		response.Header().Set("Allow", http.MethodPost)
		writeError(response, http.StatusMethodNotAllowed, "MethodNotAllowed")
		return
	}
	role := submissionRouteRole(request.URL.Path)
	if (role == "inbox" && !handler.authorizedWithHash(request.Header.Get("Authorization"), handler.submissionInboxHash)) ||
		(role == "relay" && !handler.authorizedWithHash(request.Header.Get("Authorization"), handler.submissionRelayHash)) ||
		(role == "" && !handler.authorized(request.Header.Get("Authorization"))) {
		writeError(response, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if request.URL.RawQuery != "" || !isJSONContentType(request.Header.Get("Content-Type")) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	request.Body = http.MaxBytesReader(response, request.Body, maxRequestBytes)
	switch request.URL.Path {
	case "/v3/capabilities":
		handler.capabilities(response, request)
	case "/v3/inventory":
		handler.inventory(response, request)
	case "/v3/imap/mailbox":
		handler.imapMailbox(response, request)
	case "/v3/imap/subscriptions/read":
		handler.imapSubscriptions(response, request)
	case "/v3/imap/subscriptions/set":
		handler.imapSubscriptionSet(response, request)
	case "/v3/imap/copy":
		handler.imapCopy(response, request)
	case "/v3/messages/read", "/v3/imap/messages/read":
		handler.readMessage(response, request)
	case "/v3/messages/store":
		handler.store(response, request)
	case "/v3/snapshot":
		handler.snapshot(response, request)
	case "/v3/state/append":
		handler.appendState(response, request)
	case "/v3/drafts":
		handler.replaceDraft(response, request)
	case "/v3/folders/append":
		handler.appendFolder(response, request)
	case "/v3/submissions/intent":
		handler.createSubmission(response, request)
	case "/v3/submissions/claim":
		handler.claimSubmission(response, request)
	case "/v3/submissions/cancel":
		handler.cancelSubmission(response, request)
	case "/v3/submissions/result":
		handler.recordSubmissionResult(response, request)
	case "/v3/submissions/message":
		handler.readSubmissionMessage(response, request)
	case "/v3/submissions/inventory":
		handler.submissionInventory(response, request)
	case "/v3/submissions/capabilities":
		handler.submissionCapabilities(response, request)
	default:
		writeError(response, http.StatusNotFound, "NotFound")
	}
}

func (handler *Handler) capabilities(response http.ResponseWriter, request *http.Request) {
	var input capabilityRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidTarget")
		return
	}
	capabilities, err := handler.engine.Capabilities(request.Context())
	if err != nil || !capabilities.supports(handler.target) {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "ProviderUnavailable", err)
		return
	}
	// Previous Inbox releases reject unknown JSON fields. Advertise each
	// extension only to clients that opt in via its request header.
	capabilities.NativeMessageCreate = capabilities.NativeMessageCreate && request.Header.Get("X-Comail-Native-Mail") == "1"
	capabilities.NativeAtomicSend = capabilities.NativeAtomicSend && handler.hasSubmissionTokens() && request.Header.Get("X-Comail-Atomic-Send") == "1"
	capabilities.NativeDraftReplace = capabilities.NativeDraftReplace && request.Header.Get("X-Comail-Native-Drafts") == "1"
	capabilities.NativeMessageRead = capabilities.NativeMessageRead && request.Header.Get("X-Comail-Native-Message-Read") == "1"
	capabilities.NativeInventory = capabilities.NativeInventory && request.Header.Get("X-Comail-Native-Inventory") == "1"
	capabilities.NativeInventoryLookup = capabilities.NativeInventory && capabilities.NativeInventoryLookup && request.Header.Get("X-Comail-Inventory-Lookup") == "1"
	if !capabilities.NativeInventory || request.Header.Get("X-Comail-Inventory-Summary") != "1" {
		capabilities.NativeInventorySummaryVersion = 0
	}
	capabilities.NativeIMAPMailbox = capabilities.NativeIMAPMailbox && request.Header.Get("X-Comail-Native-IMAP") == "1"
	writeJSON(response, capabilityResponse{
		Version: ProtocolVersion, ProviderID: handler.target.ProviderID,
		Target: handler.target, Capabilities: capabilities,
	})
}

func (handler *Handler) submissionEngine(request *http.Request) (SubmissionEngine, bool) {
	capabilities, err := handler.engine.Capabilities(request.Context())
	engine, ok := handler.engine.(SubmissionEngine)
	_, supportsMessageRead := handler.engine.(SubmissionMessageEngine)
	grant, grantErr := handler.submissionGrant(request.Context())
	if err != nil || !ok || !supportsMessageRead || !capabilities.supports(handler.target) || !handler.hasSubmissionTokens() || grantErr != nil || !grant {
		return nil, false
	}
	return engine, true
}

func (handler *Handler) submissionCapabilities(response http.ResponseWriter, request *http.Request) {
	var input submissionCapabilitiesRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidTarget")
		return
	}
	_, supportsSubmission := handler.engine.(SubmissionEngine)
	_, supportsMessageRead := handler.engine.(SubmissionMessageEngine)
	capabilities, err := handler.engine.Capabilities(request.Context())
	baseSupported := supportsSubmission && supportsMessageRead && err == nil && capabilities.supports(handler.target) && handler.hasSubmissionTokens()
	grant, grantErr := handler.submissionGrant(request.Context())
	supported := baseSupported && grantErr == nil && grant
	reauthorizationRequired := baseSupported && grantErr == nil && !grant && handler.needsSubmissionReauthorization(request.Context())
	maxDelayed := int64(0)
	if supported {
		maxDelayed = int64(submissionstate.MaxDelayedSend.Seconds())
	}
	writeJSON(response, submissionCapabilitiesResponse{
		Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Supported: supported,
		ReauthorizationRequired: reauthorizationRequired, MaxDelayedSendSeconds: maxDelayed,
	})
}

func (handler *Handler) submissionGrant(ctx context.Context) (bool, error) {
	engine, ok := handler.engine.(SubmissionGrantEngine)
	if !ok {
		return false, nil
	}
	return engine.SubmissionCollectionsGranted(ctx)
}

func (handler *Handler) needsSubmissionReauthorization(ctx context.Context) bool {
	engine, ok := handler.engine.(SubmissionReauthorizationEngine)
	if !ok {
		return false
	}
	required, err := engine.SubmissionReauthorizationRequired(ctx)
	return err == nil && required
}

func (handler *Handler) createSubmission(response http.ResponseWriter, request *http.Request) {
	var input submissionIntentRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.submissionEngine(request)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
		return
	}
	result, err := engine.CreateSubmission(request.Context(), input.SubmissionIntentInput)
	if handler.writeSubmissionError(response, request, err) {
		return
	}
	writeJSON(response, submissionResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: safeSubmissionState(result)})
}

func (handler *Handler) claimSubmission(response http.ResponseWriter, request *http.Request) {
	var input submissionClaimRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.submissionEngine(request)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
		return
	}
	var message SubmissionMessage
	mode := request.Header.Get("X-Comail-Claim-Message")
	if mode == "1" || mode == "revalidate" {
		input.readback = &message
	}
	result, err := engine.ClaimSubmission(request.Context(), input.SubmissionClaimInput)
	defer clear(message.Raw)
	if handler.writeSubmissionError(response, request, err) {
		return
	}
	reply := submissionClaimResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: safeSubmissionState(result), ClaimToken: input.ClaimToken}
	if len(message.Raw) != 0 {
		reply.Message = handler.messageResponse(message)
		if mode == "revalidate" {
			reply.Message.SnapshotID = message.snapshotID
		}
	}
	writeJSON(response, reply)
}

func (handler *Handler) cancelSubmission(response http.ResponseWriter, request *http.Request) {
	var input submissionCancelRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.submissionEngine(request)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
		return
	}
	result, err := engine.CancelSubmission(request.Context(), input.SubmissionCancelInput)
	if handler.writeSubmissionError(response, request, err) {
		return
	}
	writeJSON(response, submissionResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: safeSubmissionState(result)})
}

func (handler *Handler) recordSubmissionResult(response http.ResponseWriter, request *http.Request) {
	var input submissionResultRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.submissionEngine(request)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
		return
	}
	result, err := engine.RecordSubmissionResult(request.Context(), input.SubmissionResultInput)
	if handler.writeSubmissionError(response, request, err) {
		return
	}
	writeJSON(response, submissionResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: safeSubmissionState(result)})
}

func (handler *Handler) readSubmissionMessage(response http.ResponseWriter, request *http.Request) {
	var input submissionMessageRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	if _, ok := handler.submissionEngine(request); !ok {
		writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
		return
	}
	engine, ok := handler.engine.(SubmissionMessageEngine)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
		return
	}
	input.snapshotID = request.Header.Get("X-Comail-Claim-Snapshot")
	result, err := engine.ReadSubmissionMessage(request.Context(), input.SubmissionMessageInput)
	defer clear(result.Raw)
	if handler.writeSubmissionError(response, request, err) {
		return
	}
	reply := handler.messageResponse(result)
	reply.SnapshotID = result.snapshotID
	encoded, err := json.Marshal(reply)
	if err != nil || len(encoded) > maxRequestBytes {
		writeError(response, http.StatusBadGateway, "SubmissionReadFailed")
		return
	}
	_, _ = response.Write(append(encoded, '\n'))
}

func (handler *Handler) messageResponse(result SubmissionMessage) *submissionMessageResponse {
	return &submissionMessageResponse{
		Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target,
		SubmissionID: result.SubmissionID, OperationID: result.OperationID, Attempt: result.Attempt,
		Fingerprint: result.Fingerprint, LogicalMessageID: result.LogicalMessageID, Raw: result.Raw,
	}
}

func (handler *Handler) submissionInventory(response http.ResponseWriter, request *http.Request) {
	var input submissionInventoryRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target || input.Limit < 1 || input.Limit > maxInventoryPageEntries || input.After != "" && input.SnapshotID == "" {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	var operationID string
	if input.OperationID != nil && (input.Limit != 1 || input.After != "" || input.SnapshotID != "" ||
		json.Unmarshal(input.OperationID, &operationID) != nil || !submissionstate.ValidOperationID(operationID)) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.submissionEngine(request)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
		return
	}
	var page SubmissionPage
	var err error
	if operationID != "" {
		page, err = engine.SubmissionByOperation(request.Context(), operationID)
	} else {
		page, err = engine.SubmissionInventory(request.Context(), input.SnapshotID, input.After, input.Limit)
	}
	if handler.writeSubmissionError(response, request, err) {
		return
	}
	if !validSubmissionPage(page, input, operationID) {
		writeError(response, http.StatusBadGateway, "SubmissionInventoryFailed")
		return
	}
	for i := range page.Entries {
		page.Entries[i] = safeSubmissionState(page.Entries[i])
	}
	writeJSON(response, submissionInventoryResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: page})
}

func (handler *Handler) writeSubmissionError(response http.ResponseWriter, request *http.Request, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, ErrSubmissionNotBefore):
		writeError(response, http.StatusTooEarly, "SubmissionNotDue")
	case errors.Is(err, officialspaces.ErrReauthorizationRequired):
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
	case errors.Is(err, ErrConflict), errors.Is(err, submissionstate.ErrDecisionConflict):
		writeError(response, http.StatusConflict, "Conflict")
	case errors.Is(err, submissionstate.ErrInvalidRecord), errors.Is(err, mailbox.ErrInvalidRecord):
		writeError(response, http.StatusBadRequest, "InvalidRequest")
	default:
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "SubmissionFailed", err)
	}
	return true
}

func validSubmissionPage(page SubmissionPage, input submissionInventoryRequest, operationID string) bool {
	if !validPrefixedSHA256(page.SnapshotID, "sha256-") || input.SnapshotID != "" && page.SnapshotID != input.SnapshotID ||
		page.Total < 0 || len(page.Entries) > input.Limit || len(page.Entries) > page.Total {
		return false
	}
	if operationID != "" && (page.NextAfter != "" || page.Total != len(page.Entries) || page.Entries == nil || len(page.Entries) == 1 && page.Entries[0].OperationID != operationID) {
		return false
	}
	previous := input.After
	for _, entry := range page.Entries {
		if entry.OperationID == "" || previous != "" && entry.OperationID <= previous ||
			entry.SubmissionID == "" || entry.Status == "" || entry.Intent.OperationID != entry.OperationID ||
			entry.RequestDigest == "" || entry.Intent.LogicalMessageID == "" || entry.Intent.Fingerprint == "" {
			return false
		}
		previous = entry.OperationID
	}
	if page.NextAfter != "" && (len(page.Entries) != input.Limit || page.NextAfter != page.Entries[len(page.Entries)-1].OperationID || page.NextAfter <= input.After) {
		return false
	}
	return page.NextAfter == "" || len(page.Entries) > 0
}

func safeSubmissionState(value SubmissionState) SubmissionState {
	value.Intent.Recipients = append([]string(nil), value.Intent.Recipients...)
	value.Intent.DSNNotify = append([]string(nil), value.Intent.DSNNotify...)
	value.Decisions = append([]SubmissionDecision(nil), value.Decisions...)
	for index := range value.Decisions {
		value.Decisions[index].Recipients = append([]string(nil), value.Decisions[index].Recipients...)
		value.Decisions[index].Result = append([]SubmissionRecipientOutcome(nil), value.Decisions[index].Result...)
	}
	value.LastResult = append([]SubmissionRecipientOutcome(nil), value.LastResult...)
	value.PendingRecipients = append([]string(nil), value.PendingRecipients...)
	return value
}

func (handler *Handler) store(response http.ResponseWriter, request *http.Request) {
	var input storeRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion ||
		input.Target != handler.target || input.RecipientDID != handler.target.RepoDID ||
		len(input.Message.Raw) == 0 || len(input.Message.Raw) > mailbox.MaxRawMessageBytes ||
		!validPlacement(input.Placement) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	var send *storeSubmission
	if input.Submission != nil {
		if !handler.authorizedWithHash(request.Header.Get("X-Comail-Submission-Authorization"), handler.submissionInboxHash) {
			writeError(response, http.StatusUnauthorized, "Unauthorized")
			return
		}
		if len(input.Placement.MailboxIDs) != 1 || input.DeliveredAt != "" || input.DeletePending || request.Header.Get("X-Comail-Store-Readback") != "1" {
			writeError(response, http.StatusBadRequest, "InvalidRequest")
			return
		}
		if _, ok := handler.submissionEngine(request); !ok {
			writeError(response, http.StatusNotImplemented, "NativeSubmissionUnsupported")
			return
		}
		send = &storeSubmission{input: *input.Submission}
	}
	var deliveredAt time.Time
	if input.DeliveredAt != "" {
		var err error
		deliveredAt, err = time.Parse(time.RFC3339Nano, input.DeliveredAt)
		if err != nil || deliveredAt.IsZero() || len(input.DeliveredAt) > 64 {
			writeError(response, http.StatusBadRequest, "InvalidRequest")
			return
		}
		deliveredAt = deliveredAt.UTC()
	}
	var readback *MessageSelection
	if len(input.Placement.MailboxIDs) > 0 || !deliveredAt.IsZero() || input.DeletePending {
		capabilities, err := handler.engine.Capabilities(request.Context())
		if err != nil || !capabilities.NativeMessageCreate ||
			(send != nil && (!capabilities.NativeAtomicSend || !capabilities.NativeMessageRead)) ||
			((!deliveredAt.IsZero() || input.DeletePending) && !capabilities.NativeIMAPMailbox) {
			writeError(response, http.StatusNotImplemented, "NativeCreateUnsupported")
			return
		}
		if capabilities.NativeMessageRead && deliveredAt.IsZero() && !input.DeletePending && request.Header.Get("X-Comail-Store-Readback") == "1" {
			readback = &MessageSelection{}
			defer func() { clear(readback.Message.Raw) }()
		}
	}
	started := time.Now()
	observation := &storeObservation{stage: "backend", commitOutcome: "unknown"}
	ctx := context.WithValue(request.Context(), storeObservationKey{}, observation)
	receipt, err := handler.engine.Store(ctx, StoreInput{
		readback:      readback,
		submission:    send,
		RecipientDID:  input.RecipientDID,
		Placement:     clonePlacement(input.Placement),
		Raw:           bytes.Clone(input.Message.Raw),
		DeliveredAt:   deliveredAt,
		DeletePending: input.DeletePending,
	})
	if send != nil && (errors.Is(err, submissionstate.ErrInvalidRecord) || errors.Is(err, mailbox.ErrInvalidRecord)) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	if errors.Is(err, ErrConflict) {
		writeError(response, http.StatusConflict, "Conflict")
		return
	}
	if _, moved := handler.writePDSMoved(response, request, http.StatusBadGateway, "StoreFailed", err); moved {
		return
	}
	if err != nil {
		status := handler.writeErrorWithCause(response, request, http.StatusBadGateway, "StoreFailed", err)
		observation.log(ctx, handler.logger, started, status, err)
		return
	}
	wantFingerprint := sourceFingerprint(input.RecipientDID, input.Placement.SourceKey, input.Message.Raw)
	if receipt.Target != handler.target || !receipt.Verified ||
		receipt.Fingerprint != wantFingerprint || receipt.SHA256 != rawSHA256(input.Message.Raw) ||
		receipt.Size != int64(len(input.Message.Raw)) {
		observation.stage, observation.commitOutcome = "receipt_verification", "unknown"
		status := handler.writeErrorWithCause(response, request, http.StatusBadGateway, "StoreFailed", inventoryValidationError("store_receipt"))
		observation.log(ctx, handler.logger, started, status, nil)
		return
	}
	result := storeResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Receipt: receipt}
	// A replay may have only a receipt. Clients then read the current selection separately.
	if readback != nil && readback.SnapshotID != "" {
		want := messageReadRequest{
			Target: handler.target, Fingerprint: wantFingerprint,
			LogicalMessageID: logicalMessageID(input.RecipientDID, input.Placement.SourceKey, wantFingerprint),
		}
		if !validMessageSelection(handler.target, want, *readback, false) {
			handler.writeErrorWithCause(response, request, http.StatusBadGateway, "StoreFailed", inventoryValidationError("store_readback"))
			return
		}
		result.Readback = readback
	}
	if send != nil {
		if result.Readback == nil || send.result.SubmissionID == "" || send.result.OperationID != send.input.OperationID || !hasSentFolder(result.Readback.Folders) {
			writeError(response, http.StatusBadGateway, "StoreFailed")
			return
		}
		submission := safeSubmissionState(send.result)
		result.Submission = &submission
	}
	observation.log(ctx, handler.logger, started, http.StatusOK, nil)
	writeJSON(response, result)
}

func boundedReadContext(response http.ResponseWriter, request *http.Request) (context.Context, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(request.Context(), 2*time.Minute)
	deadline, _ := ctx.Deadline()
	if err := http.NewResponseController(response).SetWriteDeadline(deadline.Add(15 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		cancel()
		return nil, nil, err
	}
	return ctx, cancel, nil
}

func (handler *Handler) snapshot(response http.ResponseWriter, request *http.Request) {
	var input snapshotRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidTarget")
		return
	}
	// A complete read fetches every blob and can exceed the server's
	// ordinary write timeout. Keep provider work and response transfer bounded.
	ctx, cancel, err := boundedReadContext(response, request)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "SnapshotFailed")
		return
	}
	defer cancel()
	requestID := rand.Text()
	response.Header().Set("X-Request-ID", requestID)
	started := time.Now()
	observation := &snapshotObservation{}
	ctx = context.WithValue(ctx, snapshotObservationKey{}, observation)
	stage, category, upstreamStatus, status := "complete", "ok", 0, http.StatusOK
	moved := false
	defer func() {
		if !moved { // writePDSMoved already logged this binding once
			handler.logSnapshot(request, requestID, started, stage, category, upstreamStatus, status, observation)
		}
	}()
	snapshot, err := handler.engine.Snapshot(ctx)
	if observation.attempts == 0 {
		observation.attempts = 1
	}
	defer clearSnapshot(&snapshot)
	if err != nil {
		stage, category, upstreamStatus = snapshotFailureDetails(err)
		status = http.StatusBadGateway
		code := "SnapshotFailed"
		if category == "reauthorization_required" {
			status = http.StatusConflict
			code = "ReauthorizationRequired"
			writeError(response, status, code)
			return
		}
		status, moved = handler.writePDSMoved(response, request, http.StatusBadGateway, code, err)
		if moved {
			return
		}
		status = handler.writeErrorWithCause(response, request, http.StatusBadGateway, code, err)
		return
	}
	if !validSnapshot(snapshot, handler.target) {
		stage, category, status = "validation", "integrity", http.StatusBadGateway
		status = handler.writeErrorWithCause(response, request, http.StatusBadGateway, "SnapshotFailed", inventoryValidationError("snapshot"))
		return
	}
	payload := snapshotResponse{
		Version: ProtocolVersion, ProviderID: handler.target.ProviderID,
		Target: handler.target, Snapshot: snapshot,
	}
	encoded, err := encodeBoundedSnapshotJSON(payload, maxSnapshotResponseBytes)
	if err != nil {
		stage, category, status = "encoding", "resource_limit", http.StatusBadGateway
		writeError(response, status, "SnapshotTooLarge")
		return
	}
	handler.lastSnapshotSuccess.Store(time.Now().UnixMilli())
	response.WriteHeader(http.StatusOK)
	_ = encoded.writeTo(response)
}

func (handler *Handler) appendState(response http.ResponseWriter, request *http.Request) {
	var input stateRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion ||
		input.Target != handler.target || !validMutation(input.Mutation) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	state, err := handler.engine.AppendState(request.Context(), cloneMutation(input.Mutation))
	if errors.Is(err, ErrConflict) {
		writeError(response, http.StatusConflict, "Conflict")
		return
	}
	if err != nil || !validMutationResult(input.Mutation, state) {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "AppendFailed", failureCause(err, "message_state"))
		return
	}
	writeJSON(response, stateResponse{
		Version: ProtocolVersion, ProviderID: handler.target.ProviderID,
		Target: handler.target, OperationID: input.Mutation.OperationID, State: state,
	})
}

func (handler *Handler) replaceDraft(response http.ResponseWriter, request *http.Request) {
	engine, ok := handler.engine.(DraftEngine)
	if !ok {
		writeError(response, http.StatusNotFound, "NotFound")
		return
	}
	capabilities, err := handler.engine.Capabilities(request.Context())
	if err != nil || !capabilities.NativeDraftReplace {
		writeError(response, http.StatusNotImplemented, "NativeDraftUnsupported")
		return
	}
	var input draftRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target ||
		input.RecipientDID != handler.target.RepoDID || !validText(input.SourceKey, 512) || len(input.Message.Raw) == 0 || len(input.Message.Raw) > mailbox.MaxRawMessageBytes ||
		!validMutation(input.Mutation) || input.Mutation.Version != sourceFingerprint(input.RecipientDID, input.SourceKey, input.Message.Raw) ||
		input.Mutation.DeletePending || input.Mutation.Tombstone || !slices.Contains(input.Mutation.Keywords, "$draft") {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	defer clear(input.Message.Raw)
	raw := bytes.Clone(input.Message.Raw)
	defer clear(raw)
	receipt, state, err := engine.ReplaceDraft(request.Context(), DraftInput{RecipientDID: input.RecipientDID, SourceKey: input.SourceKey, Raw: raw, Mutation: cloneMutation(input.Mutation)})
	if errors.Is(err, ErrConflict) {
		writeError(response, http.StatusConflict, "Conflict")
		return
	}
	if err != nil || receipt.Target != handler.target || !receipt.Verified || receipt.Fingerprint != input.Mutation.Version || receipt.SHA256 != rawSHA256(input.Message.Raw) || receipt.Size != int64(len(input.Message.Raw)) || !validMutationResult(input.Mutation, state) {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "AppendFailed", failureCause(err, "draft_result"))
		return
	}
	writeJSON(response, draftResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, OperationID: input.Mutation.OperationID, Receipt: receipt, State: state})
}

func (handler *Handler) appendFolder(response http.ResponseWriter, request *http.Request) {
	engine, supported := handler.engine.(FolderEngine)
	if !supported {
		writeError(response, http.StatusNotFound, "NotFound")
		return
	}
	var input folderRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion ||
		input.Target != handler.target || !validFolderMutation(handler.target, input.Mutation) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	folder, err := engine.AppendFolder(request.Context(), cloneFolderMutation(input.Mutation))
	if errors.Is(err, officialspaces.ErrReaderCompatibilityRequired) {
		writeError(response, http.StatusConflict, "ReaderCompatibilityRequired")
		return
	}
	if errors.Is(err, ErrConflict) {
		writeError(response, http.StatusConflict, "Conflict")
		return
	}
	if err != nil || !validFolderMutationResult(handler.target, input.Mutation, folder) {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "AppendFailed", failureCause(err, "folder_state"))
		return
	}
	writeJSON(response, folderResponse{
		Version: ProtocolVersion, ProviderID: handler.target.ProviderID,
		Target: handler.target, OperationID: input.Mutation.OperationID, Folder: folder,
	})
}

func (handler *Handler) authorized(header string) bool {
	return handler.authorizedWithHash(header, handler.tokenHash)
}

func (handler *Handler) authorizedWithHash(header string, tokenHash [sha256.Size]byte) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) || len(header) <= len(prefix) || len(header) > len(prefix)+16*1024 {
		return false
	}
	presented := sha256.Sum256([]byte(strings.TrimPrefix(header, prefix)))
	return subtle.ConstantTimeCompare(presented[:], tokenHash[:]) == 1 && tokenHash != [sha256.Size]byte{}
}

func validBearer(value string) bool {
	return value != "" && len(value) <= 16*1024 && !strings.ContainsAny(value, "\r\n\x00")
}
func optionalTokenHash(value string) [sha256.Size]byte {
	if value == "" {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256([]byte(value))
}
func (handler *Handler) hasSubmissionTokens() bool {
	return handler.submissionInboxHash != [sha256.Size]byte{} && handler.submissionRelayHash != [sha256.Size]byte{}
}

func submissionRouteRole(path string) string {
	switch path {
	case "/v3/submissions/intent", "/v3/submissions/cancel", "/v3/submissions/inventory", "/v3/submissions/capabilities":
		return "inbox"
	case "/v3/submissions/claim", "/v3/submissions/result", "/v3/submissions/message":
		return "relay"
	default:
		return ""
	}
}

func (capabilities Capabilities) supports(target Target) bool {
	return capabilities.PrivateRecords && capabilities.ReferencedBlobs && capabilities.AtomicCreateBatch &&
		capabilities.IdempotentOperationClaims && capabilities.AuthenticatedStableRead && capabilities.CompleteInventory &&
		capabilities.ConcurrentHeads && capabilities.Tombstones && capabilities.SourceVersioning &&
		capabilities.AuthorityGeneration == AuthorityGeneration &&
		capabilities.AuthorityCertificateSHA256 == target.AuthorityCertificateSHA256
}

func validTarget(target Target) bool {
	if target.ProviderID == "" || target.Origin == "" || target.SpaceURI == "" || target.RepoDID == "" ||
		target.Epoch == "" || target.AuthorityCertificateGeneration != AuthorityGeneration ||
		(target.AuthorityCertificateSHA256 != "" && !validRawSHA256(target.AuthorityCertificateSHA256)) ||
		strings.ContainsAny(target.ProviderID+target.RepoDID+target.Epoch, " \t\r\n\x00") {
		return false
	}
	if _, err := syntax.ParseDID(target.RepoDID); err != nil {
		return false
	}
	origin, err := url.Parse(target.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.RawQuery != "" || origin.Fragment != "" || origin.RawPath != "" ||
		(origin.Path != "" && (origin.Path == "/" || path.Clean(origin.Path) != origin.Path || strings.HasSuffix(origin.Path, "/"))) {
		return false
	}
	if !strings.HasPrefix(target.SpaceURI, "at://") {
		return false
	}
	authority, spacePath, found := strings.Cut(strings.TrimPrefix(target.SpaceURI, "at://"), "/")
	if !found {
		return false
	}
	if _, err := syntax.ParseDID(authority); err != nil {
		return false
	}
	segments := strings.Split(spacePath, "/")
	if len(segments) != 3 || segments[0] != "space" || segments[1] != "email.atmos.mailbox" || strings.ContainsAny(spacePath, "?#") {
		return false
	}
	if _, err := syntax.ParseNSID(segments[1]); err != nil {
		return false
	}
	if _, err := syntax.ParseRecordKey(segments[2]); err != nil {
		return false
	}
	return true
}

func validPlacement(placement Placement) bool {
	if len(placement.SourceKey) > 512 || strings.ContainsAny(placement.SourceKey, "\r\n\x00") ||
		len(placement.Keywords) > maxStateKeywords ||
		!validSortedUnique(placement.Keywords, func(value string) bool { return validText(value, 255) }) {
		return false
	}
	if len(placement.MailboxIDs) > 0 {
		return validText(placement.SourceKey, 512) && len(placement.Folders) == 0 &&
			len(placement.MailboxIDs) <= maxStateMailboxIDs && validSortedUnique(placement.MailboxIDs, func(id string) bool { return validPrefixedSHA256(id, "folder-") })
	}
	if len(placement.Folders) == 0 || len(placement.Folders) > maxStateMailboxIDs {
		return false
	}
	seen := make(map[string]struct{}, len(placement.Folders))
	for _, folder := range placement.Folders {
		if !validText(folder.SourceKey, 512) || !validText(folder.Name, 255) || !validRole(folder.Role) ||
			(folder.Role != "" && folder.Name != standardFolderName(folder.Role)) {
			return false
		}
		if _, exists := seen[folder.SourceKey]; exists {
			return false
		}
		seen[folder.SourceKey] = struct{}{}
	}
	return true
}

func validMutation(mutation StateMutation) bool {
	return validPrefixedSHA256(mutation.SnapshotID, "sha256-") &&
		validPrefixedSHA256(mutation.LogicalMessageID, "sha256-") && validText(mutation.OperationID, 128) &&
		validHeadSet(mutation.ExpectedHeads, "state-") &&
		mutation.ExpectedHeadsDigest == headsDigest("comail-message-state-heads-v1\x00", mutation.ExpectedHeads) &&
		validPrefixedSHA256(mutation.ExpectedStateDigest, "sha256-") && mutation.ExpectedHeight > 0 &&
		mutation.ExpectedRevisionCount >= len(mutation.ExpectedHeads) && mutation.ExpectedRevisionCount < maxStateRevisions &&
		uint64(mutation.ExpectedRevisionCount) >= mutation.ExpectedHeight &&
		validPrefixedSHA256(mutation.Version, "sha256-") &&
		len(mutation.MailboxIDs) <= maxStateMailboxIDs &&
		validSortedUnique(mutation.MailboxIDs, func(value string) bool { return validPrefixedSHA256(value, "folder-") }) &&
		len(mutation.Keywords) <= maxStateKeywords &&
		validSortedUnique(mutation.Keywords, func(value string) bool { return validText(value, 255) }) &&
		(mutation.Tombstone || len(mutation.MailboxIDs) > 0)
}

func validFolderMutation(target Target, mutation FolderMutation) bool {
	if !validPrefixedSHA256(mutation.SnapshotID, "sha256-") || !validText(mutation.OperationID, 128) ||
		mutation.ExpectedHeads == nil || (len(mutation.ExpectedHeads) != 0 && !validHeadSet(mutation.ExpectedHeads, "folder-state-")) ||
		mutation.ExpectedHeadsDigest != headsDigest("comail-folder-state-heads-v1\x00", mutation.ExpectedHeads) {
		return false
	}
	creating := mutation.ExpectedHeight == 0 && mutation.ExpectedRevisionCount == 0
	if creating {
		if mutation.Tombstone || mutation.ExpectedStateDigest != "" || len(mutation.ExpectedHeads) != 0 ||
			!validText(mutation.SourceKey, 512) || !validText(mutation.Name, 255) {
			return false
		}
		folderID, err := folderIDFor(target.RepoDID, FolderSelection{SourceKey: mutation.SourceKey, Name: mutation.Name})
		operationID, operationErr := mailboxstate.CustomFolderInitialOperationID(mutation.Name)
		return err == nil && operationErr == nil && mutation.OperationID == operationID &&
			(mutation.FolderID == "" || mutation.FolderID == folderID)
	}
	return mutation.SourceKey == "" && validPrefixedSHA256(mutation.FolderID, "folder-") &&
		validPrefixedSHA256(mutation.ExpectedStateDigest, "sha256-") && mutation.ExpectedHeight > 0 &&
		mutation.ExpectedRevisionCount >= len(mutation.ExpectedHeads) && mutation.ExpectedRevisionCount < maxStateRevisions &&
		uint64(mutation.ExpectedRevisionCount) >= mutation.ExpectedHeight &&
		((mutation.Tombstone && mutation.Name == "") || (!mutation.Tombstone && validText(mutation.Name, 255)))
}

func validFolderMutationResult(target Target, mutation FolderMutation, state FolderState) bool {
	folderID := mutation.FolderID
	if mutation.ExpectedHeight == 0 {
		var err error
		folderID, err = folderIDFor(target.RepoDID, FolderSelection{SourceKey: mutation.SourceKey, Name: mutation.Name})
		if err != nil {
			return false
		}
	}
	if state.SnapshotID == mutation.SnapshotID || !validPrefixedSHA256(state.SnapshotID, "sha256-") ||
		state.FolderID != folderID || !validText(state.Name, 255) ||
		state.Role != "" || len(state.Heads) != 1 || !validHeadSet(state.Heads, "folder-state-") ||
		state.HeadsDigest != headsDigest("comail-folder-state-heads-v1\x00", state.Heads) ||
		state.StateDigest != folderStateDigest(state) || state.Height != mutation.ExpectedHeight+1 ||
		state.RevisionCount != mutation.ExpectedRevisionCount+1 || state.RevisionCount > maxStateRevisions {
		return false
	}
	if mutation.Tombstone {
		return state.Tombstone
	}
	return !state.Tombstone && state.Name == mutation.Name
}

func validMutationResult(mutation StateMutation, state MessageState) bool {
	return state.SnapshotID != mutation.SnapshotID && validPrefixedSHA256(state.SnapshotID, "sha256-") &&
		state.LogicalMessageID == mutation.LogicalMessageID && state.Version == mutation.Version &&
		slices.Equal(state.MailboxIDs, mutation.MailboxIDs) && slices.Equal(state.Keywords, mutation.Keywords) &&
		state.DeletePending == mutation.DeletePending && state.Tombstone == mutation.Tombstone &&
		state.Height == mutation.ExpectedHeight+1 && state.RevisionCount == mutation.ExpectedRevisionCount+1 &&
		state.RevisionCount <= maxStateRevisions &&
		len(state.Heads) == 1 && validPrefixedSHA256(state.Heads[0], "state-") &&
		state.HeadsDigest == headsDigest("comail-message-state-heads-v1\x00", state.Heads) &&
		state.StateDigest == messageStateDigest(state)
}

func validSnapshot(snapshot Snapshot, target Target) bool {
	if snapshot.Version != ProtocolVersion || snapshot.Target != target || !validText(snapshot.Revision, 512) ||
		!validPrefixedSHA256(snapshot.SnapshotID, "sha256-") || !validPrefixedSHA256(snapshot.ManifestSHA256, "sha256-") ||
		len(snapshot.Folders) > maxFolders || len(snapshot.Messages) > maxMessages || len(snapshot.States) > maxMessages {
		return false
	}
	folders := make(map[string]FolderState, len(snapshot.Folders))
	standardRoles := make(map[string]struct{}, 7)
	var total int64
	for _, folder := range snapshot.Folders {
		if !validSnapshotFolder(target, snapshot.SnapshotID, folder) {
			return false
		}
		if _, duplicate := folders[folder.FolderID]; duplicate {
			return false
		}
		folders[folder.FolderID] = folder
		if folder.Role != "" {
			if _, duplicate := standardRoles[folder.Role]; duplicate {
				return false
			}
			standardRoles[folder.Role] = struct{}{}
		}
	}
	if len(standardRoles) != 7 {
		return false
	}
	versions := make(map[string]MessageVersion, len(snapshot.Messages))
	logicalVersions := make(map[string]int, len(snapshot.Messages))
	for _, message := range snapshot.Messages {
		if !validSnapshotMessage(target, message) || int64(len(message.Raw)) > maxSnapshotBytes-total {
			return false
		}
		if _, duplicate := versions[message.RKey]; duplicate {
			return false
		}
		total += int64(len(message.Raw))
		versions[message.RKey] = message
		logicalVersions[message.LogicalMessageID]++
	}
	states := make(map[string]struct{}, len(snapshot.States))
	for _, state := range snapshot.States {
		selected, exists := versions[state.Version]
		if !exists || selected.LogicalMessageID != state.LogicalMessageID || !validSnapshotState(snapshot.SnapshotID, state) {
			return false
		}
		if _, duplicate := states[state.LogicalMessageID]; duplicate {
			return false
		}
		states[state.LogicalMessageID] = struct{}{}
		if !state.Tombstone {
			for _, folderID := range state.MailboxIDs {
				folder, exists := folders[folderID]
				if !exists || folder.Tombstone {
					return false
				}
			}
		}
	}
	if len(states) != len(logicalVersions) {
		return false
	}
	for logicalID := range logicalVersions {
		if _, exists := states[logicalID]; !exists {
			return false
		}
	}
	return true
}

func validRole(role string) bool {
	if role == "" {
		return true
	}
	switch role {
	case "archive", "drafts", "important", "inbox", "junk", "sent", "trash":
		return true
	default:
		return false
	}
}

func validText(value string, limit int) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsAny(value, "\r\n\x00")
}

func validOptionalText(value string, limit int) bool {
	return value == "" || validText(value, limit)
}

func standardFolderName(role string) string {
	switch role {
	case "archive":
		return "Archive"
	case "drafts":
		return "Drafts"
	case "important":
		return "Important"
	case "inbox":
		return "Inbox"
	case "junk":
		return "Junk"
	case "sent":
		return "Sent"
	case "trash":
		return "Trash"
	default:
		return ""
	}
}

func validSortedUnique(values []string, validate func(string) bool) bool {
	for index, value := range values {
		if !validate(value) || (index > 0 && strings.Compare(values[index-1], value) >= 0) {
			return false
		}
	}
	return true
}

func validHeadSet(values []string, prefix string) bool {
	return len(values) > 0 && len(values) <= 64 && validSortedUnique(values, func(value string) bool {
		return validPrefixedSHA256(value, prefix)
	})
}

func validRawSHA256(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && value == strings.ToLower(value)
}

func validPrefixedSHA256(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	return validRawSHA256(strings.TrimPrefix(value, prefix))
}

func sourceFingerprint(recipient, sourceKey string, raw []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("comail-habitat-delivery-v2\x00"))
	_, _ = hash.Write([]byte(recipient))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(sourceKey))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(raw)
	return "sha256-" + hex.EncodeToString(hash.Sum(nil))
}

func logicalMessageID(recipient, sourceKey, fingerprint string) string {
	if sourceKey == "" {
		return fingerprint
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("comail-logical-message-v1\x00"))
	_, _ = hash.Write([]byte(recipient))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(sourceKey))
	return "sha256-" + hex.EncodeToString(hash.Sum(nil))
}

func rawSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func headsDigest(domain string, heads []string) string {
	var encoded canonicalWriter
	encoded.raw(domain)
	encoded.strings(heads)
	return prefixedDigest(encoded.bytes)
}

func messageStateDigest(state MessageState) string {
	var encoded canonicalWriter
	encoded.raw("comail-message-state-reduced-v1\x00")
	encoded.string(state.LogicalMessageID)
	encoded.string(state.Version)
	encoded.strings(state.MailboxIDs)
	encoded.strings(state.Keywords)
	encoded.boolean(state.DeletePending)
	encoded.boolean(state.Tombstone)
	encoded.strings(state.Heads)
	encoded.string(state.HeadsDigest)
	encoded.uint64(state.Height)
	encoded.uint64(uint64(state.RevisionCount))
	return prefixedDigest(encoded.bytes)
}

func folderStateDigest(state FolderState) string {
	var encoded canonicalWriter
	encoded.raw("comail-folder-state-reduced-v1\x00")
	encoded.string(state.FolderID)
	encoded.string(state.Name)
	encoded.string(state.Role)
	encoded.boolean(state.Tombstone)
	encoded.strings(state.Heads)
	encoded.string(state.HeadsDigest)
	encoded.uint64(state.Height)
	encoded.uint64(uint64(state.RevisionCount))
	return prefixedDigest(encoded.bytes)
}

func standardFolderID(repoDID, role string) string {
	var encoded canonicalWriter
	encoded.raw("comail-standard-folder-v1\x00")
	encoded.string(repoDID)
	encoded.string(role)
	return "folder-" + strings.TrimPrefix(prefixedDigest(encoded.bytes), "sha256-")
}

func prefixedDigest(encoded []byte) string {
	sum := sha256.Sum256(encoded)
	return "sha256-" + hex.EncodeToString(sum[:])
}

type canonicalWriter struct{ bytes []byte }

func (writer *canonicalWriter) raw(value string) {
	writer.bytes = append(writer.bytes, value...)
}

func (writer *canonicalWriter) boolean(value bool) {
	if value {
		writer.bytes = append(writer.bytes, 1)
		return
	}
	writer.bytes = append(writer.bytes, 0)
}

func (writer *canonicalWriter) uint64(value uint64) {
	var scratch [binary.MaxVarintLen64]byte
	length := binary.PutUvarint(scratch[:], value)
	writer.bytes = append(writer.bytes, scratch[:length]...)
}

func (writer *canonicalWriter) string(value string) {
	writer.uint64(uint64(len(value)))
	writer.bytes = append(writer.bytes, value...)
}

func (writer *canonicalWriter) strings(values []string) {
	writer.uint64(uint64(len(values)))
	for _, value := range values {
		writer.string(value)
	}
}

func clonePlacement(placement Placement) Placement {
	result := placement
	result.MailboxIDs = slices.Clone(placement.MailboxIDs)
	result.Folders = append([]FolderSelection(nil), placement.Folders...)
	result.Keywords = append([]string(nil), placement.Keywords...)
	return result
}

func cloneMutation(mutation StateMutation) StateMutation {
	result := mutation
	result.ExpectedHeads = append([]string(nil), mutation.ExpectedHeads...)
	result.MailboxIDs = append([]string(nil), mutation.MailboxIDs...)
	result.Keywords = append([]string(nil), mutation.Keywords...)
	return result
}

func cloneFolderMutation(mutation FolderMutation) FolderMutation {
	result := mutation
	// Root creates require a non-nil empty heads array.
	result.ExpectedHeads = append([]string{}, mutation.ExpectedHeads...)
	return result
}

func decodeStrict(reader io.Reader, output any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("authorityv3: trailing JSON")
	}
	return nil
}

func isJSONContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}

func writeJSON(response http.ResponseWriter, value any) {
	if err := json.NewEncoder(response).Encode(value); err != nil {
		return
	}
}

var errSnapshotResponseTooLarge = errors.New("authorityv3: JSON response exceeded transport limit")

// boundedSnapshotJSON holds independently bounded JSON fragments. Snapshot
// arrays are encoded one item at a time, so preflighting an oversized inventory
// cannot first allocate an unbounded whole-response buffer. Nothing is written
// to the HTTP response until every fragment fits the shared transport cap.
type boundedSnapshotJSON struct {
	chunks [][]byte
	size   int
	limit  int
}

func encodeBoundedSnapshotJSON(value snapshotResponse, limit int) (*boundedSnapshotJSON, error) {
	if limit <= 0 {
		return nil, errSnapshotResponseTooLarge
	}
	encoded := &boundedSnapshotJSON{limit: limit}
	outerHeader := struct {
		Version    int    `json:"version"`
		ProviderID string `json:"providerId"`
		Target     Target `json:"target"`
	}{Version: value.Version, ProviderID: value.ProviderID, Target: value.Target}
	if err := encoded.appendObjectPrefix(outerHeader); err != nil {
		return nil, err
	}
	if err := encoded.appendLiteral(`,"snapshot":`); err != nil {
		return nil, err
	}
	snapshotHeader := struct {
		Version        int    `json:"version"`
		Target         Target `json:"target"`
		Revision       string `json:"revision"`
		SnapshotID     string `json:"snapshotId"`
		ManifestSHA256 string `json:"manifestSha256"`
	}{
		Version: value.Snapshot.Version, Target: value.Snapshot.Target,
		Revision: value.Snapshot.Revision, SnapshotID: value.Snapshot.SnapshotID,
		ManifestSHA256: value.Snapshot.ManifestSHA256,
	}
	if err := encoded.appendObjectPrefix(snapshotHeader); err != nil {
		return nil, err
	}
	if err := encoded.appendLiteral(`,"folders":`); err != nil {
		return nil, err
	}
	if err := appendSnapshotArray(encoded, value.Snapshot.Folders); err != nil {
		return nil, err
	}
	if err := encoded.appendLiteral(`,"messages":`); err != nil {
		return nil, err
	}
	if err := appendSnapshotArray(encoded, value.Snapshot.Messages); err != nil {
		return nil, err
	}
	if err := encoded.appendLiteral(`,"states":`); err != nil {
		return nil, err
	}
	if err := appendSnapshotArray(encoded, value.Snapshot.States); err != nil {
		return nil, err
	}
	if err := encoded.appendLiteral("}}\n"); err != nil {
		return nil, err
	}
	return encoded, nil
}

func (encoded *boundedSnapshotJSON) appendObjectPrefix(value any) error {
	chunk, err := json.Marshal(value)
	if err != nil || len(chunk) < 2 || chunk[0] != '{' || chunk[len(chunk)-1] != '}' {
		if err != nil {
			return err
		}
		return errors.New("authorityv3: invalid JSON object prefix")
	}
	return encoded.appendChunk(chunk[:len(chunk)-1])
}

func appendSnapshotArray[T any](encoded *boundedSnapshotJSON, values []T) error {
	if values == nil {
		return encoded.appendLiteral("null")
	}
	if err := encoded.appendLiteral("["); err != nil {
		return err
	}
	for index, value := range values {
		if index > 0 {
			if err := encoded.appendLiteral(","); err != nil {
				return err
			}
		}
		chunk, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if err := encoded.appendChunk(chunk); err != nil {
			return err
		}
	}
	return encoded.appendLiteral("]")
}

func (encoded *boundedSnapshotJSON) appendLiteral(value string) error {
	return encoded.appendChunk([]byte(value))
}

func (encoded *boundedSnapshotJSON) appendChunk(chunk []byte) error {
	if len(chunk) > encoded.limit-encoded.size {
		return errSnapshotResponseTooLarge
	}
	encoded.chunks = append(encoded.chunks, chunk)
	encoded.size += len(chunk)
	return nil
}

func (encoded *boundedSnapshotJSON) writeTo(writer io.Writer) error {
	for _, chunk := range encoded.chunks {
		if _, err := writer.Write(chunk); err != nil {
			return err
		}
	}
	return nil
}

// statusClientClosedRequest is the common nginx status for a request whose
// caller disconnected first. It is not a server failure.
const statusClientClosedRequest = 499

func writeError(response http.ResponseWriter, status int, code string) {
	writeFailure(response, status, code, nil, "")
}

// writeErrorWithCause returns the status it wrote, which is 499 when the caller left.
func (handler *Handler) writeErrorWithCause(response http.ResponseWriter, request *http.Request, status int, code string, cause error) int {
	if moved, ok := handler.writePDSMoved(response, request, status, code, cause); ok {
		return moved
	}
	if request.Context().Err() != nil {
		slog.Info("authority request canceled by caller", "code", code, "binding_id", handler.bindingID)
		status = statusClientClosedRequest
	}
	if status >= http.StatusInternalServerError {
		if limited := repository.RateLimit(cause); limited != nil {
			// The member's PDS is limiting us; that is not a broker fault.
			seconds, _ := limited.RetryAfterSeconds()
			response.Header().Set("Retry-After", strconv.Itoa(seconds))
			status = http.StatusTooManyRequests
		}
	}
	writeFailure(response, status, code, cause, handler.bindingID)
	return status
}

// writePDSMoved answers a read refused because the member's DID document now
// names another PDS. Retrying cannot help, so it logs once per binding. Only
// clients that send X-Comail-PDS-Moved get 409 PDSMoved; older Inbox releases
// read any 409 on the outgoing queue as "sign in again", so they keep status.
func (handler *Handler) writePDSMoved(response http.ResponseWriter, request *http.Request, status int, code string, cause error) (int, bool) {
	var mismatch *repository.TargetMismatchError
	if !errors.As(cause, &mismatch) || mismatch.Reason() != "repo_pds_origin" {
		return 0, false
	}
	if !handler.pdsMovedLogged.Swap(true) {
		slog.Warn("member PDS moved; reads refused until an operator rebinds", "binding_id", handler.bindingID)
	}
	if request.Header.Get("X-Comail-PDS-Moved") == "1" {
		status, code = http.StatusConflict, "PDSMoved"
	}
	response.WriteHeader(status) // writeError would log every 5xx again
	_ = json.NewEncoder(response).Encode(map[string]string{"error": code})
	return status, true
}

// failureCause keeps the engine error, or names the response check that failed.
func failureCause(err error, reason string) error {
	if err != nil {
		return err
	}
	return inventoryValidationError(reason)
}

func writeFailure(response http.ResponseWriter, status int, code string, cause error, bindingID string) {
	if status == http.StatusNotImplemented && code == "NativeSubmissionUnsupported" {
		// The member's Space Host cannot send, which Inbox expects and checks
		// for regularly. It is not a broker fault.
		slog.Info("authority request refused: sending unsupported", "status", status, "code", code, "binding_id", bindingID)
	} else if status >= http.StatusInternalServerError || status == http.StatusTooManyRequests {
		stage, category, upstreamStatus := snapshotFailureDetails(cause)
		if stage == "snapshot" {
			stage = "handler"
		}
		rootCause := cause
		var inventoryFailure *inventoryReadError
		if errors.As(cause, &inventoryFailure) {
			if stage == "handler" {
				stage = inventoryFailure.stage
			}
			rootCause = inventoryFailure.cause
		}
		reason, upstreamError, challenge := "", "", ""
		var acquisition *spacecredential.AcquisitionError
		if errors.As(cause, &acquisition) {
			reason, upstreamError, challenge = acquisition.Reason(), acquisition.UpstreamError(), acquisition.UpstreamChallenge()
		}
		var transport *officialspaces.TransportError
		if errors.As(cause, &transport) {
			reason = transport.Reason()
		}
		var mismatch *repository.TargetMismatchError
		if errors.As(cause, &mismatch) {
			reason = mismatch.Reason()
		}
		blobReason, blobFields := blobCheckDetails(cause)
		if blobReason != "" {
			reason = blobReason
		}
		var invalid inventoryValidationError
		if errors.As(cause, &invalid) {
			stage, category, reason = "validation", "invalid_response", string(invalid)
		}
		causeType := "none"
		if rootCause != nil {
			causeType = fmt.Sprintf("%T", rootCause)
		}
		// Codes, stages, validation reasons and Go types contain no request or error text.
		// Binding IDs are random and process-local, as in the snapshot log.
		fields := []any{"status", status, "code", code, "binding_id", bindingID,
			"category", category, "upstream_status", upstreamStatus,
			"stage", stage, "reason", reason, "cause_type", causeType}
		var provider *officialspaces.ProviderError
		if errors.As(cause, &provider) && upstreamError == "" {
			upstreamError = provider.KnownCode()
		}
		if upstreamError != "" {
			fields = append(fields, "upstream_error", upstreamError)
		}
		if challenge != "" {
			fields = append(fields, "upstream_challenge", challenge)
		}
		if acquisition != nil && acquisition.Transport() != "" {
			fields = append(fields, "transport", acquisition.Transport())
		}
		if acquisition != nil {
			if seconds, ok := acquisition.RetryAfterSeconds(); ok {
				fields = append(fields, "retry_after_s", seconds)
			}
			if seconds, ok := acquisition.RateLimitWindowSeconds(); ok {
				fields = append(fields, "ratelimit_window_s", seconds)
			}
		}
		if provider != nil && provider.Method != "" {
			fields = append(fields, "upstream_method", provider.Method)
		}
		fields = append(fields, blobFields...)
		slog.Warn("authority request failed", fields...)
	}
	response.WriteHeader(status)
	body := map[string]string{"error": code}
	if category := responseFailureCategory(status, cause); category != "" {
		body["category"] = category
	}
	_ = json.NewEncoder(response).Encode(body)
}

func responseFailureCategory(status int, cause error) string {
	if status != http.StatusBadGateway || repository.RateLimit(cause) != nil {
		return ""
	}
	// Joined causes can describe a write and its verification read. Neither
	// branch alone establishes why the whole operation failed.
	for err := cause; err != nil; err = errors.Unwrap(err) {
		if _, joined := err.(interface{ Unwrap() []error }); joined {
			return ""
		}
	}
	_, category, _ := snapshotFailureDetails(cause)
	// Disclose only fixed categories, never upstream text or target details.
	switch category {
	case "target":
		if errors.Is(cause, repository.ErrConfirmedTargetMismatch) {
			return category
		}
	case "revoked", "reauthorization_required":
		return category
	}
	return ""
}

var _ http.Handler = (*Handler)(nil)
