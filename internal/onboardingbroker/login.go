package onboardingbroker

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

// MailboxLoginDriver proves identity and sets up the mailbox in one OAuth flow.
// A stored background grant is never evidence of the signing-in browser's DID.
type MailboxLoginDriver interface {
	StartLogin(context.Context, Account) (oauthclient.StartResult, error)
	FinishLogin(context.Context, Account, url.Values) (string, error)
}

// OptionsLoginDriver adds optional permissions to a login.
type OptionsLoginDriver interface {
	StartLoginWithOptions(context.Context, Account, oauthclient.LoginOptions) (oauthclient.StartResult, error)
	FileUploadsGranted(context.Context, Account, string) bool
	AppsGranted(context.Context, Account, string) bool
}

type loginCompleteRequest struct {
	DID        string `json:"did"`
	PDSOrigin  string `json:"pdsOrigin"`
	LoginNonce string `json:"loginNonce"`
}

type loginCompleteResponse struct {
	Version         int                 `json:"version"`
	Status          string              `json:"status"`
	DID             string              `json:"did"`
	PDSOrigin       string              `json:"pdsOrigin"`
	AuthorityTarget *authorityv3.Target `json:"authorityTarget"`
}

type loginCompletionRecord struct {
	flowRecord
	SessionID string `json:"sessionId"`
}

func validLoginSecret(encoded string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == encoded
}

// handleLoginComplete is reached only through the authenticated, bounded v2
// envelope in handleStart. It never admits an account or returns OAuth material.
func (h *Handler) handleLoginComplete(w http.ResponseWriter, r *http.Request, input loginCompleteRequest) {
	account, ok := h.directory.Resolve(input.DID, "")
	moving := !ok || account.PDSOrigin != input.PDSOrigin
	controller, enabled := h.admitter.(*AdmissionController)
	if moving && enabled {
		account, ok = controller.pendingMailbox(input.DID, input.PDSOrigin)
	}
	if !ok && enabled {
		// A new member who left before their consent has nothing saved yet.
		writeProblem(w, http.StatusGone, "login confirmation expired")
		return
	}
	if !ok || account.GroupMail || account.PDSOrigin != input.PDSOrigin {
		writeProblem(w, http.StatusForbidden, "account is not enabled")
		return
	}
	raw, _ := base64.RawURLEncoding.DecodeString(input.LoginNonce)
	digest := sha256.Sum256(raw)
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	name := recordName("login", challenge)
	encoded, err := h.store.GetRecord(r.Context(), name)
	if err != nil {
		if errors.Is(err, authvault.ErrNotFound) {
			writeProblem(w, http.StatusGone, "login confirmation expired")
		} else {
			writeProblem(w, http.StatusServiceUnavailable, "login confirmation unavailable")
		}
		return
	}
	var completion loginCompletionRecord
	if decodeRecord(encoded, &completion) != nil || completion.Version != 1 || completion.LoginChallenge != challenge ||
		completion.AccountFingerprint != accountFingerprint(account) || !validSessionID(completion.SessionID) {
		writeProblem(w, http.StatusGone, "login confirmation expired")
		return
	}
	// The completion is valid only for the same saved session. If the
	// grant was revoked or replaced after the OAuth callback, reject it.
	readyBytes, err := h.store.GetRecord(r.Context(), readyRecordName(accountRecordSubject(account)))
	var ready readyRecord
	if err != nil || decodeRecord(readyBytes, &ready) != nil || !validReadyRecord(ready, account) || ready.SessionID != completion.SessionID {
		writeProblem(w, http.StatusGone, "login confirmation expired")
		return
	}
	if err := h.driver.CheckSteady(r.Context(), account, completion.SessionID); err != nil || h.targetResolver == nil {
		if errors.Is(err, spaceprovision.ErrUnsupported) {
			writeJSON(w, http.StatusUnprocessableEntity, struct {
				Version int    `json:"version"`
				Error   string `json:"error"`
			}{2, "pds_spaces_unsupported"})
			return
		}
		writeProblem(w, http.StatusServiceUnavailable, "mailbox login unavailable")
		return
	}
	var target authorityv3.Target
	if moving {
		target, err = controller.finishMove(r.Context(), account, name, encoded, readyBytes)
	} else {
		target, err = h.targetResolver.ResolveAuthorityTarget(r.Context(), account.DID, account.PDSOrigin)
	}
	if err != nil {
		writeProblem(w, http.StatusServiceUnavailable, "mailbox authority target unavailable")
		return
	}
	// Atomically consume after tuple validation and fresh proof. Concurrent
	// returns may both verify the grant, but exactly one can authenticate.
	if !moving {
		consumed, err := h.store.ConsumeRecord(r.Context(), name)
		if err != nil || string(consumed) != string(encoded) {
			writeProblem(w, http.StatusGone, "login confirmation expired")
			return
		}
	}
	writeJSON(w, http.StatusOK, loginCompleteResponse{Version: 2, Status: statusReady, DID: account.DID, PDSOrigin: account.PDSOrigin, AuthorityTarget: &target})
	h.warmLater(r.Context(), account)
}

// warmLater reads the member's mail list while their browser is still on its
// way to webmail. Only a completed login gets here, so a visitor who types
// someone else's handle cannot start it.
func (h *Handler) warmLater(ctx context.Context, account Account) {
	driver, ok := h.driver.(interface {
		WarmMailbox(context.Context, Account) error
	})
	if !ok {
		return
	}
	ctx = context.WithoutCancel(ctx)
	h.background.Add(1)
	go func() {
		defer h.background.Done()
		ctx, cancel := context.WithTimeout(ctx, mailboxWarmTimeout)
		defer cancel()
		_ = driver.WarmMailbox(ctx, account)
	}()
}

var _ MailboxLoginDriver = (*ExactOAuthDriver)(nil)
var _ OptionsLoginDriver = (*ExactOAuthDriver)(nil)
