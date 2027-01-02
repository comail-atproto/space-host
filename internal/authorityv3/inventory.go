package authorityv3

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	// One page covers most mailboxes, so the list loads in one round trip.
	maxInventoryPageEntries  = 500
	maxSummaryVersionAliases = 100
	// The newest inbox mail fills the first screen while the rest loads.
	maxNewestInboxEntries  = 100
	warmNewestInboxEntries = 50
	// A client pages through one snapshot right after its first page verified
	// the current commit, so later pages need not verify it again.
	inventoryContinuationReuse = 30 * time.Second
)

// inventoryReadError preserves error identity without retaining private text in diagnostics.
type inventoryReadError struct {
	stage string
	cause error
}

func (failure *inventoryReadError) Error() string { return "authorityv3: inventory read failed" }
func (failure *inventoryReadError) Unwrap() error { return failure.cause }

type inventoryValidationError string

func (inventoryValidationError) Error() string { return "authorityv3: invalid inventory response" }

func readOfficialInventory(ctx context.Context, client *officialspaces.Client, target Target) (Snapshot, error) {
	source, err := client.ReadSourceAuthenticatedRepository(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	reduced, err := mailboxstate.ReduceOfficialSpacesSource(ctx, source)
	if err != nil {
		return Snapshot{}, err
	}
	// One seal check covers every field below. Each accessor checks it
	// again, and each check encodes and hashes the whole mailbox.
	meta, err := reduced.StoreMetadata()
	if err != nil || meta.Target != client.Target() || meta.Target.Origin != target.Origin || meta.Target.SpaceURI != target.SpaceURI || meta.Target.RepoDID != target.RepoDID || meta.Target.Epoch != target.Epoch {
		return Snapshot{}, repository.ErrTarget
	}
	result := Snapshot{Version: ProtocolVersion, Target: target, SnapshotID: meta.SnapshotID}
	for _, f := range meta.Folders {
		result.Folders = append(result.Folders, FolderState(f))
	}
	for _, s := range meta.States {
		result.States = append(result.States, MessageState(s))
	}
	result.inventory = &inventorySource{
		messages:      meta.Messages,
		retainedBytes: source.RetainedBytes(),
		readBlobs: func(ctx context.Context, cids []string, consume func(int, string, []byte) error) error {
			for offset := 0; offset < len(cids); offset += officialspaces.MaxInventoryBlobBatch {
				batch := cids[offset:min(offset+officialspaces.MaxInventoryBlobBatch, len(cids))]
				if err := client.StreamInventoryMessageBlobs(ctx, source, batch, func(index int, cid string, data []byte) error {
					return consume(offset+index, cid, data)
				}); err != nil {
					return err
				}
			}
			return ctx.Err()
		},
	}
	for _, v := range result.inventory.messages {
		result.Messages = append(result.Messages, MessageVersion{URI: target.SpaceURI + "/" + target.RepoDID + "/" + mailbox.MessageCollection + "/" + v.RKey, RKey: v.RKey, Fingerprint: v.RKey, LogicalMessageID: v.Record.LogicalMessageID, SourceKey: v.Record.SourceKey, DeliveredAt: v.Record.DeliveredAt, SHA256: v.Record.SHA256, Size: v.Record.Size})
	}
	return result, nil
}

func (q inventoryRequest) validQuery() bool {
	if q.Deleted != nil {
		return q.EmailSummaryVersion != nil && *q.EmailSummaryVersion == inventorySummaryVersion &&
			q.LogicalMessageID == "" && q.SnapshotID == "" && q.After == "" && !q.NewestInbox &&
			q.Limit >= 1 && q.Limit <= maxDeletedEntries && q.Deleted.Days >= 1 && q.Deleted.Days <= maxDeletedDays &&
			q.Deleted.Position >= 0 && q.Deleted.Position <= maxMessages
	}
	if q.LogicalMessageID != "" && (!validPrefixedSHA256(q.LogicalMessageID, "sha256-") || q.Limit != 1 || q.After != "") {
		return false
	}
	if q.NewestInbox && (q.LogicalMessageID != "" || q.SnapshotID != "" || q.After != "" || q.Limit > maxNewestInboxEntries) {
		return false
	}
	return (q.EmailSummaryVersion == nil || *q.EmailSummaryVersion == inventorySummaryVersion) &&
		q.Limit >= 1 && q.Limit <= maxInventoryPageEntries &&
		(q.SnapshotID == "" || validPrefixedSHA256(q.SnapshotID, "sha256-")) &&
		(q.After == "" || (q.SnapshotID != "" && validPrefixedSHA256(q.After, "sha256-")))
}

func (engine *OfficialEngine) Inventory(ctx context.Context, query inventoryRequest) (InventoryPage, error) {
	if engine == nil || engine.readInventory == nil || query.Deleted != nil || !query.validQuery() {
		return InventoryPage{}, mailbox.ErrInvalidRecord
	}
	reader := engine.readInventory
	scope := inventorySummaryScope{engine.target, engine.inventoryReaderDID}
	if query.EmailSummaryVersion != nil {
		release, err := inventorySummaries.acquire(ctx, inventorySummaryRead{scope: scope, newestInbox: query.NewestInbox})
		if err != nil {
			return InventoryPage{}, err
		}
		defer release()
		reader = func(ctx context.Context) (Snapshot, error) {
			snapshot, err := engine.readInventory(ctx)
			if err != nil && ctx.Err() == nil {
				inventorySummaries.invalidate(scope)
			}
			return snapshot, err
		}
	}
	snapshot, reused := engine.continuedInventory(query)
	if !reused {
		var err error
		if snapshot, err = engine.snapshot(ctx, reader); err != nil {
			if !query.NewestInbox {
				engine.keepInventory(Snapshot{})
			}
			return InventoryPage{}, &inventoryReadError{stage: "source", cause: err}
		}
		sortInventoryStates(snapshot.States)
		// Only ordinary pages continue. The newest inbox mail must not end
		// the paging of another request.
		if !query.NewestInbox {
			engine.keepInventory(snapshot)
		}
	}
	page, err := inventoryPage(snapshot, query)
	if err != nil {
		return page, &inventoryReadError{stage: "inventory", cause: err}
	}
	if query.EmailSummaryVersion == nil {
		return page, nil
	}
	if err := addInventorySummaries(ctx, scope, snapshot.inventory, page.Entries); err != nil {
		// A stopped request says nothing about summaries that were verified before.
		if ctx.Err() == nil {
			inventorySummaries.invalidate(scope)
		}
		if !query.NewestInbox {
			engine.keepInventory(Snapshot{})
		}
		if errors.Is(err, officialspaces.ErrSourceChanged) {
			return InventoryPage{}, ErrConflict
		}
		return InventoryPage{}, &inventoryReadError{stage: "summary", cause: err}
	}
	return page, nil
}

// WarmInventory reads the pages that webmail asks for first, so the message
// summaries are ready, or on their way, when the member's browser gets there.
// The newest inbox mail comes first: that is the part on the first screen.
func (engine *OfficialEngine) WarmInventory(ctx context.Context) error {
	version := inventorySummaryVersion
	_, newestErr := engine.Inventory(ctx, inventoryRequest{Limit: warmNewestInboxEntries, EmailSummaryVersion: &version, NewestInbox: true})
	_, err := engine.Inventory(ctx, inventoryRequest{Limit: maxInventoryPageEntries, EmailSummaryVersion: &version})
	return errors.Join(newestErr, err)
}

func inventoryPage(snapshot Snapshot, query inventoryRequest) (InventoryPage, error) {
	if query.SnapshotID != "" && snapshot.SnapshotID != query.SnapshotID {
		return InventoryPage{}, ErrConflict
	}
	if query.LogicalMessageID != "" {
		state, found := findState(snapshot, query.LogicalMessageID)
		result := InventoryPage{SnapshotID: snapshot.SnapshotID, Folders: snapshot.Folders, Entries: []InventoryEntry{}}
		if !found {
			return result, nil
		}
		version, found := findVersion(snapshot, state.Version)
		if !found || version.LogicalMessageID != state.LogicalMessageID {
			return InventoryPage{}, mailbox.ErrIntegrity
		}
		result.Entries = append(result.Entries, inventoryEntry(state, version))
		result.Total = 1
		return result, nil
	}
	sortInventoryStates(snapshot.States)
	if query.NewestInbox {
		return newestInboxPage(snapshot, query.Limit)
	}
	start := 0
	if query.After != "" {
		index := sort.Search(len(snapshot.States), func(i int) bool { return snapshot.States[i].LogicalMessageID >= query.After })
		if index == len(snapshot.States) || snapshot.States[index].LogicalMessageID != query.After {
			return InventoryPage{}, ErrConflict
		}
		start = index + 1
	}
	versions := make(map[string]MessageVersion, len(snapshot.Messages))
	for _, v := range snapshot.Messages {
		versions[v.RKey] = v
	}
	end := min(start+query.Limit, len(snapshot.States))
	result := InventoryPage{SnapshotID: snapshot.SnapshotID, Folders: snapshot.Folders, Entries: make([]InventoryEntry, 0, end-start), Total: len(snapshot.States)}
	for _, s := range snapshot.States[start:end] {
		v, found := versions[s.Version]
		if !found || v.LogicalMessageID != s.LogicalMessageID {
			return InventoryPage{}, mailbox.ErrIntegrity
		}
		result.Entries = append(result.Entries, inventoryEntry(s, v))
	}
	if end < len(snapshot.States) {
		result.NextAfter = snapshot.States[end-1].LogicalMessageID
	}
	return result, nil
}

// newestInboxPage returns the newest messages of the inbox folder, in the same
// order as other pages. Total counts the inbox folder, so that a client knows
// whether older mail follows.
func newestInboxPage(snapshot Snapshot, limit int) (InventoryPage, error) {
	inbox := ""
	for _, folder := range snapshot.Folders {
		if folder.Role == "inbox" {
			inbox = folder.FolderID
		}
	}
	versions := make(map[string]MessageVersion, len(snapshot.Messages))
	for _, v := range snapshot.Messages {
		versions[v.RKey] = v
	}
	dates := map[string]string{}
	if snapshot.inventory != nil {
		for i := range snapshot.inventory.messages {
			dates[snapshot.inventory.messages[i].RKey] = snapshot.inventory.messages[i].Record.MessageDate
		}
	}
	type dated struct {
		entry     InventoryEntry
		delivered time.Time
	}
	found := []dated{}
	for _, state := range snapshot.States {
		if state.Tombstone || state.DeletePending || !slices.Contains(state.MailboxIDs, inbox) {
			continue
		}
		version, exists := versions[state.Version]
		if !exists || version.LogicalMessageID != state.LogicalMessageID {
			return InventoryPage{}, mailbox.ErrIntegrity
		}
		// Old mail can lack a delivery time. Its own date then decides, as in
		// webmail. Without either, the zero time puts it last.
		delivered, err := time.Parse(time.RFC3339Nano, version.DeliveredAt)
		if err != nil {
			delivered, _ = time.Parse(time.RFC3339Nano, dates[version.RKey])
		}
		found = append(found, dated{inventoryEntry(state, version), delivered})
	}
	slices.SortStableFunc(found, func(a, b dated) int { return b.delivered.Compare(a.delivered) })
	total := len(found)
	found = found[:min(limit, total)]
	slices.SortFunc(found, func(a, b dated) int {
		return strings.Compare(a.entry.State.LogicalMessageID, b.entry.State.LogicalMessageID)
	})
	page := InventoryPage{SnapshotID: snapshot.SnapshotID, Folders: snapshot.Folders, Entries: make([]InventoryEntry, 0, len(found)), Total: total}
	for _, item := range found {
		page.Entries = append(page.Entries, item.entry)
	}
	return page, nil
}

func inventoryEntry(state MessageState, version MessageVersion) InventoryEntry {
	message := InventoryMessage{
		URI: version.URI, RKey: version.RKey, Fingerprint: version.Fingerprint,
		LogicalMessageID: version.LogicalMessageID, SourceKey: version.SourceKey,
		SHA256: version.SHA256, Size: version.Size,
	}
	return InventoryEntry{Message: message, State: state, DeliveredAt: version.DeliveredAt}
}

func (handler *Handler) inventory(response http.ResponseWriter, request *http.Request) {
	engine, ok := handler.engine.(InventoryEngine)
	if !ok {
		writeError(response, http.StatusNotFound, "NotFound")
		return
	}
	caps, err := handler.engine.Capabilities(request.Context())
	if err != nil || !caps.NativeInventory {
		writeError(response, http.StatusNotImplemented, "NativeInventoryUnsupported")
		return
	}
	var input inventoryRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target || !input.validQuery() || (input.LogicalMessageID != "" && !caps.NativeInventoryLookup) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	if input.EmailSummaryVersion != nil && *input.EmailSummaryVersion != caps.NativeInventorySummaryVersion {
		writeError(response, http.StatusNotImplemented, "NativeInventorySummaryUnsupported")
		return
	}
	ctx, cancel, err := boundedReadContext(response, request)
	if err != nil {
		handler.writeErrorWithCause(response, request, http.StatusInternalServerError, "InventoryFailed", err)
		return
	}
	defer cancel()
	if input.Deleted != nil {
		handler.deletedInventory(ctx, response, request, input)
		return
	}
	page, err := engine.Inventory(ctx, input)
	if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
		return
	}
	if errors.Is(err, ErrConflict) {
		writeError(response, http.StatusConflict, "Conflict")
		return
	}
	if err != nil {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "InventoryFailed", err)
		return
	}
	if reason := inventoryPageInvalidReason(handler.target, input, page); reason != "" {
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "InventoryFailed", inventoryValidationError(reason))
		return
	}
	if request.Header.Get("X-Comail-Mail-Delivery-Time") != "1" {
		page.Entries = slices.Clone(page.Entries)
		for index := range page.Entries {
			page.Entries[index].DeliveredAt = ""
		}
	}
	writeJSON(response, inventoryResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Result: page})
}

func inventoryPageInvalidReason(target Target, input inventoryRequest, page InventoryPage) string {
	if !validPrefixedSHA256(page.SnapshotID, "sha256-") || (input.SnapshotID != "" && page.SnapshotID != input.SnapshotID) || page.Total < 0 || page.Total > maxMessages || len(page.Entries) > input.Limit || len(page.Entries) > page.Total || len(page.Folders) > maxFolders {
		return "bounds"
	}
	if input.LogicalMessageID != "" && (page.Total != len(page.Entries) || page.NextAfter != "" || (page.Total == 1 && page.Entries[0].State.LogicalMessageID != input.LogicalMessageID)) {
		return "lookup"
	}
	folders := make(map[string]FolderState, len(page.Folders))
	roles := make(map[string]struct{})
	for _, folder := range page.Folders {
		if !validSnapshotFolder(target, page.SnapshotID, folder) {
			return "folders"
		}
		if _, exists := folders[folder.FolderID]; exists {
			return "folders"
		}
		folders[folder.FolderID] = folder
		if folder.Role != "" {
			if _, exists := roles[folder.Role]; exists {
				return "standard_folders"
			}
			roles[folder.Role] = struct{}{}
		}
	}
	if len(roles) != 7 {
		return "standard_folders"
	}
	previous := input.After
	for _, entry := range page.Entries {
		s := entry.State
		if (entry.EmailSummary != nil) != (input.EmailSummaryVersion != nil && liveInventoryEntry(entry)) {
			return "summary"
		}
		if s.LogicalMessageID <= previous || !validInventoryEntry(target, page.SnapshotID, entry) {
			return "entries"
		}
		if !s.Tombstone {
			for _, id := range s.MailboxIDs {
				f, ok := folders[id]
				if !ok || f.Tombstone {
					return "folder_reference"
				}
			}
		}
		previous = s.LogicalMessageID
	}
	if input.NewestInbox {
		if page.NextAfter != "" {
			return "pagination"
		}
		return ""
	}
	if input.After == "" && len(page.Entries) < page.Total && page.NextAfter == "" {
		return "pagination"
	}
	if page.NextAfter != "" && (len(page.Entries) != input.Limit || page.NextAfter != previous || !validPrefixedSHA256(page.NextAfter, "sha256-") || len(page.Entries) >= page.Total) {
		return "pagination"
	}
	return ""
}

func validInventoryEntry(target Target, snapshotID string, entry InventoryEntry) bool {
	m, s := entry.Message, entry.State
	return validSnapshotState(snapshotID, s) && m.LogicalMessageID == s.LogicalMessageID && m.RKey == s.Version && m.Fingerprint == m.RKey &&
		validPrefixedSHA256(m.RKey, "sha256-") && m.URI == target.SpaceURI+"/"+target.RepoDID+"/"+mailbox.MessageCollection+"/"+m.RKey &&
		validOptionalText(m.SourceKey, 512) && m.LogicalMessageID == logicalMessageID(target.RepoDID, m.SourceKey, m.Fingerprint) &&
		validRawSHA256(m.SHA256) && m.Size > 0 && m.Size <= mailbox.MaxRawMessageBytes
}

func (engine *OfficialEngine) continuedInventory(query inventoryRequest) (Snapshot, bool) {
	if query.SnapshotID == "" || query.After == "" {
		return Snapshot{}, false
	}
	inventoryContinuations.mu.Lock()
	defer inventoryContinuations.mu.Unlock()
	kept := engine.inventoryRead
	if kept != nil && engine.clock().Sub(kept.at) >= inventoryContinuationReuse {
		inventoryContinuations.remove(kept.entry)
		inventoryContinuations.schedule()
		kept = nil
	}
	if kept == nil || kept.snapshot.SnapshotID != query.SnapshotID {
		return Snapshot{}, false
	}
	return kept.snapshot, true
}

func (engine *OfficialEngine) keepInventory(snapshot Snapshot) {
	inventoryContinuations.keep(engine, snapshot)
}

func (engine *OfficialEngine) clock() time.Time {
	if engine.now == nil {
		return time.Now()
	}
	return engine.now()
}

// Kept snapshots are shared between requests, so sort only when needed.
func sortInventoryStates(states []MessageState) {
	less := func(i, j int) bool { return states[i].LogicalMessageID < states[j].LogicalMessageID }
	if !sort.SliceIsSorted(states, less) {
		sort.Slice(states, less)
	}
}
