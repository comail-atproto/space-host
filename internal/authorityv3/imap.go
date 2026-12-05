package authorityv3

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/comail-atproto/space-host/internal/imapstore"
	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

type IMAPEngine interface {
	IMAPMailbox(context.Context, string) (imapstore.MailboxView, error)
}

type IMAPSubscriptionEngine interface {
	ReadIMAPSubscriptions(context.Context) ([]imapuid.Subscription, error)
	SetIMAPSubscription(context.Context, string, string, bool) (imapuid.SubscriptionOperation, error)
}

type imapMailboxRequest struct {
	Version    int    `json:"version"`
	Target     Target `json:"target"`
	FolderID   string `json:"folderId"`
	SnapshotID string `json:"snapshotId,omitempty"`
	AfterUID   uint32 `json:"afterUID,omitempty"`
	Limit      int    `json:"limit"`
}

type imapMailboxResponse struct {
	Version      int                   `json:"version"`
	ProviderID   string                `json:"providerId"`
	Target       Target                `json:"target"`
	Mailbox      imapstore.MailboxView `json:"mailbox"`
	Total        int                   `json:"total"`
	NextAfterUID uint32                `json:"nextAfterUID,omitempty"`
}

type imapSubscriptionsRequest struct {
	Version int    `json:"version"`
	Target  Target `json:"target"`
}

type imapSubscriptionSetRequest struct {
	Version     int    `json:"version"`
	Target      Target `json:"target"`
	OperationID string `json:"operationId"`
	MailboxName string `json:"mailboxName"`
	Subscribed  *bool  `json:"subscribed"`
}

type imapSubscriptionsResponse struct {
	Version       int                    `json:"version"`
	ProviderID    string                 `json:"providerId"`
	Target        Target                 `json:"target"`
	Subscriptions []imapSubscriptionName `json:"subscriptions"`
}

type imapSubscriptionName struct {
	MailboxName string `json:"mailboxName"`
}

type imapSubscriptionSetResponse struct {
	Version     int    `json:"version"`
	ProviderID  string `json:"providerId"`
	Target      Target `json:"target"`
	OperationID string `json:"operationId"`
	Sequence    uint32 `json:"sequence"`
	MailboxName string `json:"mailboxName"`
	Subscribed  bool   `json:"subscribed"`
}

func (engine *OfficialEngine) ReadIMAPSubscriptions(ctx context.Context) ([]imapuid.Subscription, error) {
	if engine == nil || engine.imapSubscriptions == nil {
		return nil, repository.ErrUnsupported
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	return engine.imapSubscriptions(ctx)
}

func (engine *OfficialEngine) SetIMAPSubscription(ctx context.Context, operationID, mailboxName string, subscribed bool) (imapuid.SubscriptionOperation, error) {
	if engine == nil || engine.setIMAPSubscription == nil {
		return imapuid.SubscriptionOperation{}, repository.ErrUnsupported
	}
	if !imapuid.ValidSubscriptionInput(engine.target.RepoDID, operationID, mailboxName) {
		return imapuid.SubscriptionOperation{}, imapuid.ErrInvalidRecord
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	return engine.setIMAPSubscription(ctx, operationID, mailboxName, subscribed)
}

func (engine *OfficialEngine) IMAPMailbox(ctx context.Context, folderID string) (imapstore.MailboxView, error) {
	if engine == nil || engine.imapMailbox == nil {
		return imapstore.MailboxView{}, repository.ErrUnsupported
	}
	if !validPrefixedSHA256(folderID, "folder-") {
		return imapstore.MailboxView{}, imapuid.ErrInvalidRecord
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	return engine.imapMailbox(ctx, folderID)
}

func (handler *Handler) imapMailbox(response http.ResponseWriter, request *http.Request) {
	var input imapMailboxRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target || !validPrefixedSHA256(input.FolderID, "folder-") || input.Limit < 1 || input.Limit > 100 ||
		(input.AfterUID != 0 && input.SnapshotID == "") || (input.SnapshotID != "" && !validPrefixedSHA256(input.SnapshotID, "sha256-")) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.engine.(IMAPEngine)
	if !ok {
		writeError(response, http.StatusNotFound, "NotFound")
		return
	}
	capabilities, err := handler.engine.Capabilities(request.Context())
	if err != nil || !capabilities.NativeIMAPMailbox {
		writeError(response, http.StatusNotImplemented, "NativeIMAPUnsupported")
		return
	}
	ctx, cancel, err := boundedReadContext(response, request)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "ReadFailed")
		return
	}
	defer cancel()
	view, err := engine.IMAPMailbox(ctx, input.FolderID)
	switch {
	case errors.Is(err, imapstore.ErrIMAPGrantMissing), errors.Is(err, officialspaces.ErrReauthorizationRequired):
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
	case errors.Is(err, imapstore.ErrMailboxNotFound):
		writeError(response, http.StatusNotFound, "MailboxNotFound")
	case errors.Is(err, imapuid.ErrCreateConflict), errors.Is(err, imapuid.ErrCommitUnverified):
		writeError(response, http.StatusConflict, "Conflict")
	case err != nil || !validIMAPMailboxView(handler.target, input.FolderID, view):
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "IMAPMailboxFailed", failureCause(err, "imap_mailbox_view"))
	default:
		if input.SnapshotID != "" && input.SnapshotID != view.SnapshotID {
			writeError(response, http.StatusConflict, "Conflict")
			return
		}
		start := 0
		if input.AfterUID != 0 {
			index := slices.IndexFunc(view.Messages, func(message imapstore.Message) bool { return message.UID == input.AfterUID })
			if index < 0 {
				writeError(response, http.StatusConflict, "Conflict")
				return
			}
			start = index + 1
		}
		total := len(view.Messages)
		end := min(start+input.Limit, total)
		view.Messages = view.Messages[start:end]
		result := imapMailboxResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID, Target: handler.target, Mailbox: view, Total: total}
		if end < total {
			result.NextAfterUID = view.Messages[len(view.Messages)-1].UID
		}
		writeJSON(response, result)
	}
}

func (handler *Handler) imapSubscriptions(response http.ResponseWriter, request *http.Request) {
	var input imapSubscriptionsRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.engine.(IMAPSubscriptionEngine)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeIMAPUnsupported")
		return
	}
	if handler.requireIMAPCapability(response, request) {
		return
	}
	ctx, cancel, err := boundedReadContext(response, request)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "ReadFailed")
		return
	}
	defer cancel()
	subscriptions, err := engine.ReadIMAPSubscriptions(ctx)
	handler.writeIMAPSubscriptions(response, request, subscriptions, err)
}

func (handler *Handler) imapSubscriptionSet(response http.ResponseWriter, request *http.Request) {
	var input imapSubscriptionSetRequest
	if decodeStrict(request.Body, &input) != nil || input.Version != ProtocolVersion || input.Target != handler.target ||
		input.Subscribed == nil || !imapuid.ValidSubscriptionInput(handler.target.RepoDID, input.OperationID, input.MailboxName) {
		writeError(response, http.StatusBadRequest, "InvalidRequest")
		return
	}
	engine, ok := handler.engine.(IMAPSubscriptionEngine)
	if !ok {
		writeError(response, http.StatusNotImplemented, "NativeIMAPUnsupported")
		return
	}
	if handler.requireIMAPCapability(response, request) {
		return
	}
	ctx, cancel, err := boundedReadContext(response, request)
	if err != nil {
		writeError(response, http.StatusInternalServerError, "SetFailed")
		return
	}
	defer cancel()
	result, err := engine.SetIMAPSubscription(ctx, input.OperationID, input.MailboxName, *input.Subscribed)
	switch {
	case errors.Is(err, officialspaces.ErrReaderCompatibilityRequired):
		writeError(response, http.StatusConflict, "ReaderCompatibilityRequired")
	case errors.Is(err, imapstore.ErrIMAPGrantMissing), errors.Is(err, officialspaces.ErrReauthorizationRequired):
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
	case errors.Is(err, imapuid.ErrOperationReplay), errors.Is(err, imapuid.ErrCreateConflict):
		writeError(response, http.StatusConflict, "Conflict")
	case errors.Is(err, imapuid.ErrResourceLimit), errors.Is(err, imapuid.ErrUIDExhausted):
		writeError(response, http.StatusConflict, "ResourceLimit")
	case err != nil:
		handler.writeErrorWithCause(response, request, http.StatusBadGateway, "SetFailed", err)
	case result.OperationID != input.OperationID || result.Sequence == 0 || result.MailboxName != imapuid.CanonicalMailboxName(input.MailboxName) || result.Subscribed != *input.Subscribed:
		writeError(response, http.StatusBadGateway, "SetFailed")
	default:
		writeJSON(response, imapSubscriptionSetResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID,
			Target: handler.target, OperationID: result.OperationID, Sequence: result.Sequence,
			MailboxName: result.MailboxName, Subscribed: result.Subscribed})
	}
}

func (handler *Handler) requireIMAPCapability(response http.ResponseWriter, request *http.Request) bool {
	capabilities, err := handler.engine.Capabilities(request.Context())
	if err != nil || !capabilities.NativeIMAPMailbox {
		writeError(response, http.StatusNotImplemented, "NativeIMAPUnsupported")
		return true
	}
	return false
}

func (handler *Handler) writeIMAPSubscriptions(response http.ResponseWriter, request *http.Request, subscriptions []imapuid.Subscription, err error) {
	if _, moved := handler.writePDSMoved(response, request, http.StatusBadGateway, "ReadFailed", err); moved {
		return
	}
	switch {
	case errors.Is(err, imapstore.ErrIMAPGrantMissing), errors.Is(err, officialspaces.ErrReauthorizationRequired):
		writeError(response, http.StatusConflict, "ReauthorizationRequired")
	case err != nil:
		writeError(response, http.StatusBadGateway, "ReadFailed")
	default:
		if len(subscriptions) > imapuid.MaxSubscriptions {
			writeError(response, http.StatusBadGateway, "ReadFailed")
			return
		}
		names := make([]imapSubscriptionName, len(subscriptions))
		for index, subscription := range subscriptions {
			if !imapuid.ValidSubscriptionName(subscription.MailboxName) ||
				(index > 0 && subscriptions[index-1].MailboxName >= subscription.MailboxName) {
				writeError(response, http.StatusBadGateway, "ReadFailed")
				return
			}
			names[index] = imapSubscriptionName{MailboxName: subscription.MailboxName}
		}
		writeJSON(response, imapSubscriptionsResponse{Version: ProtocolVersion, ProviderID: handler.target.ProviderID,
			Target: handler.target, Subscriptions: names})
	}
}

func validIMAPMailboxView(target Target, folderID string, view imapstore.MailboxView) bool {
	if view.UIDValidity == 0 || view.UIDNext == 0 || view.Folder.FolderID != folderID || view.Folder.Tombstone ||
		!validPrefixedSHA256(view.SnapshotID, "sha256-") || !validSnapshotFolder(target, view.SnapshotID, FolderState(view.Folder)) || len(view.Messages) > maxMessages {
		return false
	}
	seen := make(map[string]bool, len(view.Messages))
	var previous uint32
	for _, message := range view.Messages {
		state := MessageState(message.State)
		if message.UID <= previous || message.UID >= view.UIDNext || seen[state.LogicalMessageID] || state.Tombstone ||
			!validSnapshotState(view.SnapshotID, state) || !validPrefixedSHA256(state.Version, "sha256-") || !slices.Contains(state.MailboxIDs, folderID) {
			return false
		}
		previous = message.UID
		seen[state.LogicalMessageID] = true
	}
	return true
}
