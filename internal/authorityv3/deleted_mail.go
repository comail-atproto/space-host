package authorityv3

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

const (
	// The mailbox grant lets Comail read and create records, never remove them.
	// So deleted mail stays on the member's PDS, and only its state says that it
	// is gone. Members can bring it back for this long.
	maxDeletedDays = 30
	// Each new row can download one message.
	maxDeletedEntries = 100
)

// DeletedInventory lists the mail that the member deleted in the last days.
func (engine *OfficialEngine) DeletedInventory(ctx context.Context, query inventoryRequest) (DeletedPage, error) {
	if engine == nil || engine.readInventory == nil || query.Deleted == nil || !query.validQuery() {
		return DeletedPage{}, mailbox.ErrInvalidRecord
	}
	scope := inventorySummaryScope{engine.target, engine.inventoryReaderDID}
	release, err := inventorySummaries.acquire(ctx, inventorySummaryRead{scope: scope, deleted: true})
	if err != nil {
		return DeletedPage{}, err
	}
	defer release()
	snapshot, err := engine.snapshot(ctx, engine.readInventory)
	if err != nil {
		if ctx.Err() == nil {
			inventorySummaries.invalidate(scope)
		}
		return DeletedPage{}, &inventoryReadError{stage: "source", cause: err}
	}
	page, err := deletedPage(snapshot, *query.Deleted, query.Limit, engine.clock())
	if err != nil {
		return DeletedPage{}, &inventoryReadError{stage: "inventory", cause: err}
	}
	if err := addInventorySummaries(ctx, scope, snapshot.inventory, page.Entries); err != nil {
		return DeletedPage{}, &inventoryReadError{stage: "summary", cause: err}
	}
	return page, nil
}

// deletedPage leaves out mail that the member still has. A mail client moves a
// message with a copy and a deletion, and a restored message is a copy too, so
// mail with the same bytes counts as the same mail. Drafts are left out: each
// sent draft is deleted.
func deletedPage(snapshot Snapshot, query deletedQuery, limit int, now time.Time) (DeletedPage, error) {
	versions := make(map[string]MessageVersion, len(snapshot.Messages))
	for _, version := range snapshot.Messages {
		versions[version.RKey] = version
	}
	type deleted struct {
		state MessageState
		at    time.Time
	}
	kept := map[string]bool{}
	last := map[string]deleted{}
	since := now.Add(-time.Duration(query.Days) * 24 * time.Hour)
	for _, state := range snapshot.States {
		version, found := versions[state.Version]
		if !found || version.LogicalMessageID != state.LogicalMessageID {
			return DeletedPage{}, mailbox.ErrIntegrity
		}
		if !state.Tombstone && !state.DeletePending {
			kept[version.SHA256] = true
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, state.DeletedAt)
		if err != nil || at.Before(since) || slices.Contains(state.Keywords, "$draft") {
			continue
		}
		if newer, exists := last[version.SHA256]; !exists || at.After(newer.at) {
			last[version.SHA256] = deleted{state, at}
		}
	}
	found := make([]deleted, 0, len(last))
	for content, item := range last {
		if !kept[content] {
			found = append(found, item)
		}
	}
	slices.SortFunc(found, func(a, b deleted) int {
		if order := b.at.Compare(a.at); order != 0 {
			return order
		}
		return strings.Compare(a.state.LogicalMessageID, b.state.LogicalMessageID)
	})
	start := min(query.Position, len(found))
	page := DeletedPage{SnapshotID: snapshot.SnapshotID, Entries: []InventoryEntry{}, Total: len(found)}
	for _, item := range found[start:min(start+limit, len(found))] {
		entry := inventoryEntry(item.state, versions[item.state.Version])
		entry.DeletedAt = item.at.UTC().Format(time.RFC3339Nano)
		page.Entries = append(page.Entries, entry)
	}
	return page, nil
}

// ReadDeletedMessage returns the verified bytes of a deleted message. It never
// brings the message back: to restore it, store the bytes as a new message.
func (engine *OfficialEngine) ReadDeletedMessage(ctx context.Context, logicalID, fingerprint string) (MessageSelection, error) {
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
	state, found := findState(snapshot, logicalID)
	message, exists := findVersion(snapshot, fingerprint)
	if !found || !exists || !state.Tombstone && !state.DeletePending || state.Version != fingerprint || message.LogicalMessageID != logicalID {
		return MessageSelection{}, ErrConflict
	}
	result := MessageSelection{SnapshotID: snapshot.SnapshotID, DeliveredAt: message.DeliveredAt, Message: message, State: state, Folders: []FolderState{}}
	result.Message.Raw = bytes.Clone(message.Raw)
	for _, folder := range snapshot.Folders {
		if !folder.Tombstone && slices.Contains(state.MailboxIDs, folder.FolderID) {
			result.Folders = append(result.Folders, folder)
		}
	}
	return result, nil
}

func (handler *Handler) deletedInventory(ctx context.Context, response http.ResponseWriter, request *http.Request, input inventoryRequest) {
	engine, ok := handler.engine.(DeletedMailEngine)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeInventoryUnsupported")
		return
	}
	page, err := engine.DeletedInventory(ctx, input)
	if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
		return
	}
	if err == nil && !validDeletedPage(handler.target, input, page) {
		err = inventoryValidationError("deleted")
	}
	if err != nil {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "InventoryFailed", err)
		return
	}
	writeJSON(response, deletedInventoryResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: page})
}

func validDeletedPage(target Target, input inventoryRequest, page DeletedPage) bool {
	if !validPrefixedSHA256(page.SnapshotID, "sha256-") || page.Entries == nil || page.Total < 0 || page.Total > maxMessages ||
		len(page.Entries) != min(input.Limit, max(0, page.Total-input.Deleted.Position)) {
		return false
	}
	for _, entry := range page.Entries {
		if entry.DeletedAt == "" || entry.EmailSummary == nil || liveInventoryEntry(entry) || !validInventoryEntry(target, page.SnapshotID, entry) {
			return false
		}
	}
	return true
}

func validDeletedSelection(target Target, input messageReadRequest, result MessageSelection) bool {
	message, state := result.Message, result.State
	if !validPrefixedSHA256(result.SnapshotID, "sha256-") || !validSnapshotMessage(target, message) || !validSnapshotState(result.SnapshotID, state) ||
		state.LogicalMessageID != input.LogicalMessageID || state.Version != input.Fingerprint || !state.Tombstone && !state.DeletePending ||
		message.LogicalMessageID != input.LogicalMessageID || message.RKey != input.Fingerprint || result.Folders == nil {
		return false
	}
	for _, folder := range result.Folders {
		if folder.Tombstone || !slices.Contains(state.MailboxIDs, folder.FolderID) || !validSnapshotFolder(target, result.SnapshotID, folder) {
			return false
		}
	}
	return true
}
