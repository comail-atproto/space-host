package authorityv3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/comail-atproto/space-host/internal/imapstore"
	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

const maxIMAPCopyMessages = 49

type imapCopyItem struct {
	UID              uint32 `json:"uid"`
	LogicalMessageID string `json:"logicalMessageId"`
	Version          string `json:"version"`
}
type imapCopyRequest struct {
	Version             int            `json:"version"`
	Target              Target         `json:"target"`
	OperationID         string         `json:"operationId"`
	SnapshotID          string         `json:"snapshotId"`
	SourceFolderID      string         `json:"sourceFolderId"`
	SourceUIDValidity   uint32         `json:"sourceUidValidity"`
	DestinationFolderID string         `json:"destinationFolderId"`
	Items               []imapCopyItem `json:"items"`
}
type imapCopyResultItem struct {
	SourceUID        uint32 `json:"sourceUid"`
	DestinationUID   uint32 `json:"destinationUid"`
	LogicalMessageID string `json:"logicalMessageId"`
}
type imapCopyResult struct {
	UIDValidity uint32               `json:"uidValidity"`
	Items       []imapCopyResultItem `json:"items"`
}
type imapCopyResponse struct {
	Version     int                  `json:"version"`
	ProviderID  string               `json:"providerId"`
	Target      Target               `json:"target"`
	UIDValidity uint32               `json:"uidValidity"`
	Items       []imapCopyResultItem `json:"items"`
}

type imapCopyEngine interface {
	CopyIMAP(context.Context, imapCopyRequest) (imapCopyResult, error)
}

func validIMAPCopy(input imapCopyRequest) bool {
	if !validText(input.OperationID, 128) || !validPrefixedSHA256(input.SnapshotID, "sha256-") || !validPrefixedSHA256(input.SourceFolderID, "folder-") || !validPrefixedSHA256(input.DestinationFolderID, "folder-") || input.SourceUIDValidity == 0 || len(input.Items) == 0 || len(input.Items) > maxIMAPCopyMessages {
		return false
	}
	seen := map[string]bool{}
	var previous uint32
	for _, item := range input.Items {
		if item.UID <= previous || !validPrefixedSHA256(item.LogicalMessageID, "sha256-") || !validPrefixedSHA256(item.Version, "sha256-") || seen[item.LogicalMessageID] {
			return false
		}
		previous = item.UID
		seen[item.LogicalMessageID] = true
	}
	return true
}
func (handler *Handler) imapCopy(response http.ResponseWriter, request *http.Request) {
	var input imapCopyRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target || !validIMAPCopy(input) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.engine.(imapCopyEngine)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeIMAPUnsupported")
		return
	}
	caps, err := handler.engine.Capabilities(request.Context())
	if err != nil || !caps.NativeIMAPMailbox {
		writeError(response, http.StatusNotImplemented, "NativeIMAPUnsupported")
		return
	}
	ctx, cancel, err := boundedReadContext(response, request)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "CopyFailed")
		return
	}
	defer cancel()
	result, err := engine.CopyIMAP(ctx, input)
	switch {
	case errors.Is(err, imapstore.ErrIMAPGrantMissing), errors.Is(err, officialspaces.ErrReauthorizationRequired):
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
	case errors.Is(err, ErrConflict), errors.Is(err, imapuid.ErrCreateConflict), errors.Is(err, repository.ErrExists):
		writeError(response, http.StatusConflict, "Conflict")
	case err != nil:
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "CopyFailed", err)
	default:
		if result.UIDValidity == 0 || len(result.Items) != len(input.Items) {
			writeError(response, http.StatusBadGateway, "CopyFailed")
			return
		}
		for i, item := range result.Items {
			if item.SourceUID != input.Items[i].UID || item.DestinationUID == 0 || !validPrefixedSHA256(item.LogicalMessageID, "sha256-") {
				writeError(response, http.StatusBadGateway, "CopyFailed")
				return
			}
		}
		writeJSON(response, imapCopyResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, UIDValidity: result.UIDValidity, Items: result.Items})
	}
}

func imapCopyDigest(input imapCopyRequest) string {
	e := requestDigestEncoder{bytes: []byte("comail-imap-copy-request-v1\x00")}
	e.string(input.Target.RepoDID)
	e.string(input.OperationID)
	e.string(input.SnapshotID)
	e.string(input.SourceFolderID)
	e.uvarint(uint64(input.SourceUIDValidity))
	e.string(input.DestinationFolderID)
	e.uvarint(uint64(len(input.Items)))
	for _, item := range input.Items {
		e.uvarint(uint64(item.UID))
		e.string(item.LogicalMessageID)
		e.string(item.Version)
	}
	return e.digest()
}
func imapCopySourceKey(actor, operation string, index int) string {
	h := sha256.New()
	fmt.Fprintf(h, "comail-imap-copy-source-v1\x00%s\x00%s\x00%d", actor, operation, index)
	return "imap-copy:" + hex.EncodeToString(h.Sum(nil))
}

type copySource struct {
	source  *officialspaces.SourceAuthenticatedRepository
	reduced *mailboxstate.ReducedSourceState
	records []officialspaces.SourceAuthenticatedRecord
}

func (engine *OfficialEngine) readCopySource(ctx context.Context) (copySource, error) {
	reader, ok := engine.client.(authenticatedSourceReader)
	if !ok {
		return copySource{}, repository.ErrUnsupported
	}
	source, err := reader.ReadSourceAuthenticatedRepository(ctx)
	if err != nil {
		return copySource{}, err
	}
	if source == nil || source.ValidateSeal() != nil {
		return copySource{}, mailbox.ErrIntegrity
	}
	target := source.Target()
	if target.Origin != engine.target.Origin || target.SpaceURI != engine.target.SpaceURI || target.RepoDID != engine.target.RepoDID || target.Epoch != engine.target.Epoch {
		return copySource{}, repository.ErrTarget
	}
	reduced, err := mailboxstate.ReduceOfficialSpacesSource(ctx, source)
	if err != nil {
		return copySource{}, err
	}
	records, err := source.LexRecords()
	if err != nil {
		return copySource{}, err
	}
	return copySource{source: source, reduced: reduced, records: records}, nil
}
func replayIMAPCopy(input imapCopyRequest, source copySource) (imapCopyResult, bool, error) {
	actor := input.Target.RepoDID
	digest := imapCopyDigest(input)
	records := source.reduced.IMAPIdentities()
	inventory, err := imapuid.ReduceInventory(actor, records)
	if err != nil {
		return imapCopyResult{}, false, err
	}
	result := imapCopyResult{Items: make([]imapCopyResultItem, 0, len(input.Items))}
	folder, folderFound := inventory.Folder(input.DestinationFolderID)
	for index, item := range input.Items {
		key := imapCopySourceKey(actor, input.OperationID, index)
		logical := mailbox.LogicalMessageID(actor, key, "")
		claimKey, err := mailboxstate.OperationClaimRKey(actor, logical, "initial")
		if err != nil {
			return imapCopyResult{}, false, err
		}
		var claim mailboxstate.OperationClaimRecord
		found := false
		for _, record := range source.records {
			if record.Collection == mailbox.MessageStateOperationCollection && record.RKey == claimKey {
				if json.Unmarshal(record.Value, &claim) != nil {
					return imapCopyResult{}, false, mailbox.ErrIntegrity
				}
				found = true
				break
			}
		}
		if !found {
			if index == 0 {
				return imapCopyResult{}, false, nil
			}
			return imapCopyResult{}, false, mailbox.ErrIntegrity
		}
		if claim.RequestDigest != digest || claim.LogicalMessageID != logical || !folderFound {
			return imapCopyResult{}, false, ErrConflict
		}
		var match *imapuid.IdentityRecord
		for i := range records {
			record := &records[i].Value
			if record.Kind == imapuid.KindMessage && record.FolderID == input.DestinationFolderID && record.LogicalMessageID == logical && record.MembershipEpoch == claim.RevisionRKey {
				match = record
				break
			}
		}
		if match == nil {
			return imapCopyResult{}, false, mailbox.ErrIntegrity
		}
		var original, copied *mailbox.MessageRecord
		messages := source.reduced.Messages()
		for i := range messages {
			message := &messages[i]
			if message.RKey == item.Version && message.Record.LogicalMessageID == item.LogicalMessageID {
				original = &message.Record
			}
			if message.RKey == match.Version && message.Record.LogicalMessageID == logical {
				copied = &message.Record
			}
		}
		if original == nil || copied == nil || original.Raw != copied.Raw || original.SHA256 != copied.SHA256 || original.Size != copied.Size || original.DeliveredAt != copied.DeliveredAt || copied.SourceKey != key {
			return imapCopyResult{}, false, mailbox.ErrIntegrity
		}
		result.Items = append(result.Items, imapCopyResultItem{SourceUID: item.UID, DestinationUID: match.UID, LogicalMessageID: logical})
	}
	result.UIDValidity = folder.UIDValidity
	return result, true, nil
}

func (engine *OfficialEngine) CopyIMAP(ctx context.Context, input imapCopyRequest) (imapCopyResult, error) {
	if engine == nil || input.Target != engine.target || input.Version != ProtocolVersion || !validIMAPCopy(input) {
		return imapCopyResult{}, mailbox.ErrInvalidRecord
	}
	grant, ok := engine.client.(interface {
		IMAPCollectionsGranted(context.Context) (bool, error)
	})
	if !ok {
		return imapCopyResult{}, imapstore.ErrIMAPGrantMissing
	}
	allowed, err := grant.IMAPCollectionsGranted(ctx)
	if err != nil {
		return imapCopyResult{}, err
	}
	if !allowed {
		return imapCopyResult{}, imapstore.ErrIMAPGrantMissing
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	source, err := engine.readCopySource(ctx)
	if err != nil {
		return imapCopyResult{}, err
	}
	if result, found, err := replayIMAPCopy(input, source); err != nil || found {
		return result, err
	}
	if source.source.SnapshotID() != input.SnapshotID {
		return imapCopyResult{}, ErrConflict
	}
	folders := source.reduced.Folders()
	destinationName := ""
	sourceLive := false
	for _, folder := range folders {
		if folder.FolderID == input.SourceFolderID && !folder.Tombstone {
			sourceLive = true
		}
		if folder.FolderID == input.DestinationFolderID && !folder.Tombstone {
			destinationName = folder.Name
		}
	}
	if !sourceLive || destinationName == "" {
		return imapCopyResult{}, ErrConflict
	}
	records := source.reduced.IMAPIdentities()
	inventory, err := imapuid.ReduceInventory(engine.target.RepoDID, records)
	if err != nil {
		return imapCopyResult{}, err
	}
	sourceFolder, ok := inventory.Folder(input.SourceFolderID)
	if !ok || sourceFolder.UIDValidity != input.SourceUIDValidity {
		return imapCopyResult{}, ErrConflict
	}
	slot, err := inventory.NextSlot()
	if err != nil {
		return imapCopyResult{}, err
	}
	nextSlot := uint64(slot)
	_, exists := inventory.Folder(input.DestinationFolderID)
	var nextUID uint32
	creates := make([]officialspaces.Create, 0, len(input.Items)*4+1)
	if !exists {
		record, err := imapuid.NewFolderRecord(engine.target.RepoDID, input.DestinationFolderID, nextSlot)
		if err != nil {
			return imapCopyResult{}, err
		}
		value, err := json.Marshal(record.Value)
		if err != nil {
			return imapCopyResult{}, err
		}
		creates = append(creates, officialspaces.Create{Collection: imapuid.Collection, RKey: record.RKey, Value: value})
		nextSlot++
		nextUID = 1
	} else {
		nextUID, err = inventory.UIDNext(input.DestinationFolderID)
		if err != nil {
			return imapCopyResult{}, err
		}
	}
	if len(source.source.Records())+len(input.Items)*4+len(creates) > imapuid.MaxPDSRecords || len(records)+len(input.Items)+len(creates) > imapuid.MaxIdentityRecords {
		return imapCopyResult{}, imapuid.ErrResourceLimit
	}
	states := source.reduced.MessageStates()
	messages := source.reduced.Messages()
	digest := imapCopyDigest(input)
	for index, item := range input.Items {
		var state *mailboxstate.ReducedState
		for i := range states {
			if states[i].LogicalMessageID == item.LogicalMessageID {
				state = &states[i]
				break
			}
		}
		if state == nil || state.Tombstone || state.Version != item.Version || !slices.Contains(state.MailboxIDs, input.SourceFolderID) {
			return imapCopyResult{}, ErrConflict
		}
		epoch := state.MembershipEpochs[input.SourceFolderID]
		identity, ok := inventory.Message(input.SourceFolderID, item.LogicalMessageID, epoch)
		if !ok || identity.UID != item.UID || identity.Version != item.Version {
			return imapCopyResult{}, ErrConflict
		}
		var original *mailbox.MessageRecord
		for i := range messages {
			if messages[i].RKey == item.Version && messages[i].Record.LogicalMessageID == item.LogicalMessageID {
				original = &messages[i].Record
				break
			}
		}
		if original == nil {
			return imapCopyResult{}, mailbox.ErrIntegrity
		}
		if engine.readStoreSnapshot == nil {
			return imapCopyResult{}, repository.ErrUnsupported
		}
		snapshot, err := engine.snapshot(ctx, func(ctx context.Context) (Snapshot, error) { return engine.readStoreSnapshot(ctx, item.Version) })
		if err != nil {
			return imapCopyResult{}, err
		}
		version, found := findVersion(snapshot, item.Version)
		if !found || snapshot.SnapshotID != input.SnapshotID || version.LogicalMessageID != item.LogicalMessageID {
			clearSnapshot(&snapshot)
			return imapCopyResult{}, ErrConflict
		}
		key := imapCopySourceKey(engine.target.RepoDID, input.OperationID, index)
		fp := mailbox.ImportedFingerprint(mailbox.ImportedMessage{RecipientDID: engine.target.RepoDID, SourceKey: key, Raw: version.Raw})
		logical := mailbox.LogicalMessageID(engine.target.RepoDID, key, fp)
		clearSnapshot(&snapshot)
		copyRecord := *original
		copyRecord.SourceKey = key
		copyRecord.DeliveryFingerprint = fp
		copyRecord.LogicalMessageID = logical
		copyRecord.InitialMailbox = destinationName
		value, err := json.Marshal(copyRecord)
		if err != nil {
			return imapCopyResult{}, err
		}
		now := time.Now().UTC()
		if engine.now != nil {
			now = engine.now().UTC()
		}
		revision := mailboxstate.RevisionRecord{Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: logical, OperationID: "initial", Parents: []string{}, Revision: 1, Version: fp, MailboxIDs: []string{input.DestinationFolderID}, Keywords: keywordAssignments(nil, state.Keywords), CreatedAt: now.Format(time.RFC3339Nano)}
		if state.DeletePending {
			revision.DeletePending = new(bool)
			*revision.DeletePending = true
		}
		stateCreate, claim, err := buildStateCreates(engine.target.RepoDID, revision, digest)
		if err != nil {
			return imapCopyResult{}, err
		}
		if nextUID == 0 || nextUID == imapuid.MaxUID {
			return imapCopyResult{}, imapuid.ErrUIDExhausted
		}
		uidRecord, err := imapuid.NewMessageRecord(engine.target.RepoDID, nextSlot, imapuid.MessageBinding{FolderID: input.DestinationFolderID, LogicalMessageID: logical, Version: fp, MembershipEpoch: stateCreate.RKey}, nextUID)
		if err != nil {
			return imapCopyResult{}, err
		}
		uidValue, err := json.Marshal(uidRecord.Value)
		if err != nil {
			return imapCopyResult{}, err
		}
		creates = append(creates, officialspaces.Create{Collection: mailbox.MessageCollection, RKey: fp, Value: value}, stateCreate, claim, officialspaces.Create{Collection: imapuid.Collection, RKey: uidRecord.RKey, Value: uidValue})
		nextSlot++
		nextUID++
	}
	_, writeErr := engine.client.CreateBatch(ctx, creates)
	verified, readErr := engine.readCopySource(ctx)
	if readErr != nil {
		return imapCopyResult{}, errors.Join(writeErr, readErr)
	}
	result, found, err := replayIMAPCopy(input, verified)
	if err != nil {
		return imapCopyResult{}, err
	}
	if found {
		return result, nil
	}
	if writeErr != nil {
		return imapCopyResult{}, writeErr
	}
	return imapCopyResult{}, imapuid.ErrCommitUnverified
}
