package authorityv3

import (
	"bytes"
	"context"
	"errors"
	"net/http"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

func (engine *OfficialEngine) ReadMessage(ctx context.Context, logicalID, fingerprint string) (MessageSelection, error) {
	return engine.readMessage(officialspaces.WithMessageDisplay(ctx), logicalID, fingerprint, false)
}

func (engine *OfficialEngine) ReadIMAPMessage(ctx context.Context, logicalID, fingerprint string) (MessageSelection, error) {
	return engine.readMessage(ctx, logicalID, fingerprint, true)
}

func (engine *OfficialEngine) readMessage(ctx context.Context, logicalID, fingerprint string, includeDeleted bool) (MessageSelection, error) {
	if engine == nil || engine.readStoreSnapshot == nil || !validPrefixedSHA256(logicalID, "sha256-") || !validPrefixedSHA256(fingerprint, "sha256-") {
		return MessageSelection{}, mailbox.ErrInvalidRecord
	}
	ctx, endLease := spacesdk.WithLease(ctx, engine.target.RepoDID, engine.target.SpaceURI)
	defer endLease()
	snapshot, err := engine.snapshot(ctx, func(ctx context.Context) (Snapshot, error) { return engine.readStoreSnapshot(ctx, fingerprint) })
	if err != nil {
		return MessageSelection{}, err
	}
	defer clearSnapshot(&snapshot)
	return selectMessage(snapshot, logicalID, fingerprint, includeDeleted)
}

func selectMessage(snapshot Snapshot, logicalID, fingerprint string, includeDeleted bool) (MessageSelection, error) {
	state, found := findState(snapshot, logicalID)
	message, exists := findVersion(snapshot, fingerprint)
	if !found || !exists || state.Tombstone || (state.DeletePending && !includeDeleted) || state.Version != fingerprint || message.LogicalMessageID != logicalID || state.SnapshotID != snapshot.SnapshotID || !liveFolderSet(snapshot.Folders, state.MailboxIDs) {
		return MessageSelection{}, ErrConflict
	}
	result := MessageSelection{SnapshotID: snapshot.SnapshotID, DeliveredAt: message.DeliveredAt, Message: message, State: state, Folders: make([]FolderState, 0, len(state.MailboxIDs))}
	result.Message.Raw = bytes.Clone(message.Raw)
	for _, id := range state.MailboxIDs {
		for _, folder := range snapshot.Folders {
			if folder.FolderID == id {
				result.Folders = append(result.Folders, folder)
				break
			}
		}
	}
	return result, nil
}

func (handler *Handler) readMessage(response http.ResponseWriter, request *http.Request) {
	engine, ok := handler.engine.(MessageReadEngine)
	if !ok {
		writeError(response, http.StatusNotFound, "NotFound")
		return
	}
	readMessage := engine.ReadMessage
	imapRead := request.URL.Path == "/v3/imap/messages/read"
	if imapRead {
		imapEngine, ok := handler.engine.(interface {
			ReadIMAPMessage(context.Context, string, string) (MessageSelection, error)
		})
		if !ok {
			writeError(response, http.StatusNotFound, "NotFound")
			return
		}
		readMessage = imapEngine.ReadIMAPMessage
	}
	capabilities, err := handler.engine.Capabilities(request.Context())
	if err != nil || !capabilities.NativeMessageRead || (imapRead && !capabilities.NativeIMAPMailbox) {
		writeError(response, http.StatusNotImplemented, "NativeReadUnsupported")
		return
	}
	var input messageReadRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target ||
		!validPrefixedSHA256(input.LogicalMessageID, "sha256-") || !validPrefixedSHA256(input.Fingerprint, "sha256-") {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	valid := func(result MessageSelection) bool {
		return validMessageSelection(handler.target, input, result, imapRead)
	}
	if input.Deleted {
		deleted, ok := handler.engine.(DeletedMailEngine)
		if !ok || !capabilities.NativeDeletedMail || imapRead {
			writeError(response, http.StatusNotImplemented, "NativeReadUnsupported")
			return
		}
		readMessage = deleted.ReadDeletedMessage
		valid = func(result MessageSelection) bool { return validDeletedSelection(handler.target, input, result) }
	}
	ctx, cancel, err := boundedReadContext(response, request)
	if err != nil {
		handler.writeErrorWithCause(response, request, http.StatusInternalServerError, "ReadFailed", err)
		return
	}
	defer cancel()
	result, err := readMessage(ctx, input.LogicalMessageID, input.Fingerprint)
	defer clear(result.Message.Raw)
	if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
		return
	}
	if errors.Is(err, ErrConflict) {
		writeError(response, http.StatusConflict, "Conflict")
		return
	}
	if err != nil || !valid(result) {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "ReadFailed", err)
		return
	}
	// Older Inbox builds reject unknown response fields.
	if request.Header.Get("X-Comail-Mail-Delivery-Time") != "1" {
		result.DeliveredAt = ""
	}
	writeJSON(response, messageReadResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: result})
}

func validMessageSelection(target Target, input messageReadRequest, result MessageSelection, includeDeleted bool) bool {
	message, state := result.Message, result.State
	if includeDeleted && result.DeliveredAt != message.DeliveredAt {
		return false
	}
	if !validPrefixedSHA256(result.SnapshotID, "sha256-") ||
		!validSnapshotMessage(target, message) || !validSnapshotState(result.SnapshotID, state) ||
		state.LogicalMessageID != input.LogicalMessageID || state.Version != input.Fingerprint ||
		state.Tombstone || (state.DeletePending && !includeDeleted) || message.LogicalMessageID != input.LogicalMessageID ||
		message.RKey != input.Fingerprint || len(result.Folders) != len(state.MailboxIDs) {
		return false
	}
	for i, folder := range result.Folders {
		if folder.FolderID != state.MailboxIDs[i] || folder.Tombstone || !validSnapshotFolder(target, result.SnapshotID, folder) {
			return false
		}
	}
	return true
}

func validSnapshotFolder(target Target, snapshotID string, folder FolderState) bool {
	return folder.SnapshotID == snapshotID && validPrefixedSHA256(folder.FolderID, "folder-") &&
		validText(folder.Name, 255) && validRole(folder.Role) && validHeadSet(folder.Heads, "folder-state-") &&
		folder.HeadsDigest == headsDigest("comail-folder-state-heads-v1\x00", folder.Heads) && folder.StateDigest == folderStateDigest(folder) &&
		folder.Height > 0 && folder.RevisionCount >= len(folder.Heads) && folder.RevisionCount <= maxStateRevisions && uint64(folder.RevisionCount) >= folder.Height &&
		(folder.Role == "" || folder.FolderID == standardFolderID(target.RepoDID, folder.Role) && folder.Name == standardFolderName(folder.Role))
}

func validSnapshotMessage(target Target, message MessageVersion) bool {
	return validPrefixedSHA256(message.RKey, "sha256-") && message.Fingerprint == message.RKey &&
		message.URI == target.SpaceURI+"/"+target.RepoDID+"/email.atmos.message/"+message.RKey &&
		validPrefixedSHA256(message.LogicalMessageID, "sha256-") && validOptionalText(message.SourceKey, 512) &&
		len(message.Raw) > 0 && len(message.Raw) <= mailbox.MaxRawMessageBytes && message.Size == int64(len(message.Raw)) &&
		message.SHA256 == rawSHA256(message.Raw) && message.Fingerprint == sourceFingerprint(target.RepoDID, message.SourceKey, message.Raw) &&
		message.LogicalMessageID == logicalMessageID(target.RepoDID, message.SourceKey, message.Fingerprint)
}

func validSnapshotState(snapshotID string, state MessageState) bool {
	return state.SnapshotID == snapshotID && validPrefixedSHA256(state.LogicalMessageID, "sha256-") &&
		len(state.MailboxIDs) <= maxStateMailboxIDs && validSortedUnique(state.MailboxIDs, func(v string) bool { return validPrefixedSHA256(v, "folder-") }) &&
		len(state.Keywords) <= maxStateKeywords && validSortedUnique(state.Keywords, func(v string) bool { return validText(v, 255) }) &&
		validHeadSet(state.Heads, "state-") && state.HeadsDigest == headsDigest("comail-message-state-heads-v1\x00", state.Heads) && state.StateDigest == messageStateDigest(state) &&
		state.Height > 0 && state.RevisionCount >= len(state.Heads) && state.RevisionCount <= maxStateRevisions && uint64(state.RevisionCount) >= state.Height &&
		(state.Tombstone || len(state.MailboxIDs) > 0)
}
