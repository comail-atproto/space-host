// Package onboardingbroker handles single-consent mailbox login and the older
// two-step flow for existing clients. Login alone does not enable the authority
// API. Its separately authenticated adapter is off by default and can use only
// a ready steady grant for the exact target.
package onboardingbroker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const (
	statusReady                 = "ready"
	statusAuthorizationRequired = "authorization_required"
	statusRevoked               = "revoked"
	flowTTL                     = 15 * time.Minute
	maxStartBodyBytes           = 4096
	maxRevokeBodyBytes          = 4096
	fixedReturnURL              = "https://comail.at/webmail/login"
	maxRetiredSessions          = 16
	discardedCleanupTimeout     = 5 * time.Second
	retiredCleanupTimeout       = 30 * time.Second
	// Revoking a replaced session holds the account's OAuth lock for several
	// requests to its PDS. A completed login needs that lock within seconds.
	loginRetireDelay = 10 * time.Second
	// The same limit as an inventory read that webmail asks for.
	mailboxWarmTimeout   = 2 * time.Minute
	revokeTimeout        = 30 * time.Second
	maxRevokeCASAttempts = 8
)

// MaxExplicitAccounts is the default admission limit. Operators can select a
// limit up to MaxAccountLimit. Keep authorityv3's default and ceiling equal.
const MaxExplicitAccounts = 12000
const MaxAccountLimit = 100000

func AccountLimit(limits ...int) (int, error) {
	limit := MaxExplicitAccounts
	if len(limits) > 1 {
		return 0, errors.New("onboardingbroker: one account limit is required")
	}
	if len(limits) == 1 && limits[0] != 0 {
		limit = limits[0]
	}
	if limit < 1 || limit > MaxAccountLimit {
		return 0, errors.New("onboardingbroker: account limit must be between 1 and 100000")
	}
	return limit, nil
}

var (
	ErrSteadyReauthorizationRequired = errors.New("onboardingbroker: steady grant requires reauthorization")
	errRevocationIncomplete          = errors.New("onboardingbroker: authorization revocation incomplete")
)

type Account struct {
	GroupMail bool `json:"groupMail,omitempty"`
	DID       string
	Handle    string
	PDSOrigin string
	SpaceKey  string

	// Only verified mailbox replacements may set these fields.
	PersonalMove         bool   `json:"-"`
	PreviousPDSOrigin    string `json:"-"`
	MailboxReplacementID string `json:"-"`
	ReplaceCalendar      bool   `json:"-"`
	ReplaceContacts      bool   `json:"-"`
}

func (a Account) MailboxEpoch() string {
	if a.GroupMail {
		return officialspaces.GroupMailboxEpoch
	}
	return officialspaces.PinnedEpoch
}

func (a Account) GroupwareAccount() Account {
	if a.MailboxReplacementID != "" && !a.PersonalMove {
		a.PDSOrigin = a.PreviousPDSOrigin
		a.PreviousPDSOrigin = ""
		a.MailboxReplacementID = ""
		a.ReplaceCalendar = false
		a.ReplaceContacts = false
	}
	return a
}

type Config struct {
	AccountLimit   int
	MetadataOrigin string

	BrokerOrigin   string
	RelayToken     string
	ReturnURL      string
	Accounts       []Account
	Directory      *AccountDirectory
	Admitter       AccountAdmitter
	TargetResolver AuthorityTargetResolver
	AllowHTTP      bool
}

type AccountAdmitter interface {
	EnsureGroupAdmission(context.Context, string, string, string) (Account, error)
	EnsureAdmission(context.Context, string, string, string) (Account, error)
}

// AccountStager lets one consent prove a new member and set up the mailbox. A
// staged account becomes a saved one only when that consent finished.
type AccountStager interface {
	StageAdmission(context.Context, string, string, string) (Account, error)
	CommitAdmission(context.Context, Account) error
}

// AuthorityTargetResolver returns only the exact, already-certified target
// attached to a durably admitted DID/PDS tuple. It returns no credential or
// browser state. The relay uses this server-authenticated value to run its
// independent bootstrap and recovery gates before enabling PDS authority.
type AuthorityTargetResolver interface {
	ResolveAuthorityTarget(context.Context, string, string) (authorityv3.Target, error)
}

type RecordStore interface {
	CreateRecord(context.Context, string, []byte, time.Time) error
	SetRecord(context.Context, string, []byte, time.Time) error
	GetRecord(context.Context, string) ([]byte, error)
	ConsumeRecord(context.Context, string) ([]byte, error)
	DeleteRecord(context.Context, string) error
	CompareAndSwapRecord(context.Context, string, []byte, []byte, time.Time) (bool, error)
	CompareAndDeleteRecord(context.Context, string, []byte) (bool, error)
}

type OAuthDriver interface {
	StartProvisioning(context.Context, Account) (oauthclient.StartResult, error)
	FinishProvisioning(context.Context, Account, url.Values) (string, error)
	RetireProvisioning(context.Context, Account, string) error
	StartSteady(context.Context, Account) (oauthclient.StartResult, error)
	FinishSteady(context.Context, Account, url.Values) (string, error)
	CheckSteady(context.Context, Account, string) error
	InitializeReady(context.Context, Account) error
	RetireSteady(context.Context, Account, string) error
	ClientMetadata(string) (oauth.ClientMetadata, bool)
}

type Handler struct {
	metadataOrigin string

	origin         string
	relayToken     string
	returnURL      string
	directory      *AccountDirectory
	admitter       AccountAdmitter
	targetResolver AuthorityTargetResolver
	store          RecordStore
	driver         OAuthDriver
	now            func() time.Time
	// background tracks work that runs after the response: revocations of
	// replaced sessions, and mail lists read ahead.
	background sync.WaitGroup
	// retireDelay holds a login's revocations back until its completion request,
	// which needs the same account lock, had time to run.
	retireDelay time.Duration
}

type startRequest struct {
	MoveMailbox    bool   `json:"moveMailbox,omitempty"`
	GroupMail      bool   `json:"groupMail,omitempty"`
	Version        int    `json:"version"`
	DID            string `json:"did"`
	Handle         string `json:"handle"`
	PDSOrigin      string `json:"pdsOrigin,omitempty"`
	LoginChallenge string `json:"loginChallenge,omitempty"`
	LoginNonce     string `json:"loginNonce,omitempty"`
	// FileUploads asks for the optional file upload permission in a login.
	FileUploads bool `json:"fileUploads,omitempty"`
	// Settings asks for the optional private settings permission in a login.
	Settings bool `json:"settings,omitempty"`
	// Apps asks for Calendar, Contacts and Files together with Mail in a login.
	Apps bool `json:"apps,omitempty"`
}

type startResponse struct {
	Version          int                 `json:"version"`
	Status           string              `json:"status"`
	AuthorizationURL string              `json:"authorizationUrl,omitempty"`
	AuthorityTarget  *authorityv3.Target `json:"authorityTarget,omitempty"`
}

type revokeRequest struct {
	Version int    `json:"version"`
	DID     string `json:"did"`
}

type revokeResponse struct {
	Version int    `json:"version"`
	Status  string `json:"status"`
}

type flowRecord struct {
	GroupSetup     bool   `json:"groupSetup,omitempty"`
	InboxErrorUI   bool   `json:"inboxErrorUI,omitempty"`
	LoginChallenge string `json:"loginChallenge,omitempty"`
	FileUploads    bool   `json:"fileUploads,omitempty"`
	Settings       bool   `json:"settings,omitempty"`
	Apps           bool   `json:"apps,omitempty"`
	// MailOnly is a sign-in for all apps that the provider took for Mail only.
	MailOnly           bool   `json:"mailOnly,omitempty"`
	Version            int    `json:"version"`
	AccountFingerprint string `json:"accountFingerprint"`
}

type readyRecord struct {
	Version            int      `json:"version"`
	AccountFingerprint string   `json:"accountFingerprint"`
	SessionID          string   `json:"sessionId"`
	RetiredSessionIDs  []string `json:"retiredSessionIds,omitempty"`
}

// discardedRecord retains steady sessions that could not be activated, such as
// those that failed their first live proof or could not be installed. It is
// separate from readyRecord because an account may not have an active session
// yet. Empty records are deliberately retained: CAS can then safely race a
// callback adding another cleanup handle without an unsafe read-then-delete
// window.
type discardedRecord struct {
	Version            int      `json:"version"`
	AccountFingerprint string   `json:"accountFingerprint"`
	SessionIDs         []string `json:"sessionIds"`
}

func New(config Config, store RecordStore, driver OAuthDriver) (*Handler, error) {
	origin, err := cleanBrokerOrigin(config.BrokerOrigin, config.AllowHTTP)
	if err != nil {
		return nil, err
	}
	if len(config.RelayToken) < 24 || strings.TrimSpace(config.RelayToken) != config.RelayToken || strings.ContainsAny(config.RelayToken, "\r\n\x00") {
		return nil, errors.New("onboardingbroker: bounded relay bearer is required")
	}
	if !ValidReturnURL(origin, config.ReturnURL) {
		return nil, errors.New("onboardingbroker: return URL must be the fixed Comail or broker webmail login")
	}
	if store == nil || driver == nil {
		return nil, errors.New("onboardingbroker: encrypted store and OAuth driver are required")
	}
	if config.Directory != nil && len(config.Accounts) != 0 {
		return nil, errors.New("onboardingbroker: configure accounts or an account directory, not both")
	}
	directory := config.Directory
	if directory == nil {
		if len(config.Accounts) == 0 {
			return nil, errors.New("onboardingbroker: explicit account allowlist is required")
		}
		directory, err = NewAccountDirectory(config.Accounts, config.AccountLimit)
		if err != nil {
			return nil, err
		}
	}
	metadataOrigin := origin
	if config.MetadataOrigin != "" {
		metadataOrigin, err = cleanBrokerOrigin(config.MetadataOrigin, false)
		if err != nil {
			return nil, err
		}
	}
	return &Handler{
		origin: origin, metadataOrigin: metadataOrigin, relayToken: config.RelayToken, returnURL: config.ReturnURL,
		directory: directory, admitter: config.Admitter, targetResolver: config.TargetResolver,
		store: store, driver: driver, now: time.Now, retireDelay: loginRetireDelay,
	}, nil
}

func (h *Handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	securityHeaders(response)
	switch {
	case request.Method == http.MethodPost && request.URL.Path == "/v1/onboarding/start":
		h.handleStart(response, request)
	case request.Method == http.MethodGet && request.URL.Path == "/v1/onboarding/capacity":
		h.handleCapacity(response, request)
	case request.Method == http.MethodPost && request.URL.Path == "/v1/onboarding/revoke":
		h.handleRevoke(response, request)
	case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/onboarding/"):
		h.handleBrowserEntry(response, request)
	case request.Method == http.MethodGet && request.URL.Path == "/oauth/provision/callback":
		h.handleProvisioningCallback(response, request)
	case request.Method == http.MethodGet && request.URL.Path == "/oauth/steady/callback":
		h.handleSteadyCallback(response, request)
	case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/oauth/client/"):
		h.handleClientMetadata(response, request)
	default:
		http.NotFound(response, request)
	}
}

func (h *Handler) handleRevoke(response http.ResponseWriter, request *http.Request) {
	if !h.authorized(request.Header.Get("Authorization")) {
		response.Header().Set("WWW-Authenticate", `Bearer realm="comail-onboarding"`)
		writeProblem(response, http.StatusUnauthorized, "unauthorized")
		return
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeProblem(response, http.StatusUnsupportedMediaType, "JSON required")
		return
	}
	var input revokeRequest
	if err := decodeStrictBounded(request.Body, maxRevokeBodyBytes, &input); err != nil || input.Version != 1 {
		writeProblem(response, http.StatusBadRequest, "invalid request")
		return
	}
	account, ok := h.directory.Resolve(input.DID, "")
	if !ok {
		writeProblem(response, http.StatusForbidden, "account is not enabled")
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), revokeTimeout)
	defer cancel()
	readyErr := h.revokeReadyState(ctx, account)
	discardedErr := h.revokeDiscardedState(ctx, account)
	provisioningErr := h.revokeProvisioningDiscardedState(ctx, account)
	// Drop the member's cached mail even if a revocation step failed. A
	// remaining grant can only fill it again through a fresh signed read.
	officialspaces.Forget(officialspaces.ForgetScope{DID: account.DID})
	combined := errors.Join(readyErr, discardedErr, provisioningErr)
	if combined != nil {
		if errors.Is(combined, errRevocationIncomplete) {
			writeProblem(response, http.StatusServiceUnavailable, "authorization revocation incomplete")
		} else {
			writeProblem(response, http.StatusInternalServerError, "authorization state is unavailable")
		}
		return
	}
	writeJSON(response, http.StatusOK, revokeResponse{Version: 1, Status: statusRevoked})
}

func (h *Handler) handleStart(response http.ResponseWriter, request *http.Request) {
	if !h.authorized(request.Header.Get("Authorization")) {
		response.Header().Set("WWW-Authenticate", `Bearer realm="comail-onboarding"`)
		writeProblem(response, http.StatusUnauthorized, "unauthorized")
		return
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeProblem(response, http.StatusUnsupportedMediaType, "JSON required")
		return
	}
	var input startRequest
	if err := decodeStrictBounded(request.Body, maxStartBodyBytes, &input); err != nil || (input.Version != 1 && input.Version != 2) {
		writeProblem(response, http.StatusBadRequest, "invalid request")
		return
	}
	interactive := input.Version == 2
	if input.MoveMailbox && (!interactive || input.LoginChallenge == "") {
		writeProblem(response, http.StatusBadRequest, "invalid mailbox move")
		return
	}
	if input.FileUploads && (!interactive || input.LoginChallenge == "") {
		writeProblem(response, http.StatusBadRequest, "invalid file upload request")
		return
	}
	if (input.Settings || input.Apps) && (!interactive || input.LoginChallenge == "") {
		writeProblem(response, http.StatusBadRequest, "invalid optional permission request")
		return
	}
	if input.GroupMail && (interactive || input.PDSOrigin == "") {
		writeProblem(response, http.StatusBadRequest, "group storage requires a verified group host")
		return
	}
	if !interactive && (input.LoginChallenge != "" || input.LoginNonce != "") {
		writeProblem(response, http.StatusBadRequest, "invalid request")
		return
	}
	if interactive {
		if input.PDSOrigin == "" || (input.LoginChallenge == "") == (input.LoginNonce == "") {
			writeProblem(response, http.StatusBadRequest, "invalid login challenge")
			return
		}
		if input.LoginNonce != "" {
			if input.Handle != "" || !validLoginSecret(input.LoginNonce) {
				writeProblem(response, http.StatusBadRequest, "invalid login confirmation")
				return
			}
			h.handleLoginComplete(response, request, loginCompleteRequest{DID: input.DID, PDSOrigin: input.PDSOrigin, LoginNonce: input.LoginNonce})
			return
		}
		if !validLoginSecret(input.LoginChallenge) {
			writeProblem(response, http.StatusBadRequest, "invalid login challenge")
			return
		}
	}
	if interactive {
		if input.Handle != "" {
			if _, err := syntax.ParseHandle(input.Handle); err != nil {
				writeProblem(response, http.StatusBadRequest, "invalid handle")
				return
			}
		}
		if _, ok := h.driver.(MailboxLoginDriver); !ok {
			writeProblem(response, http.StatusServiceUnavailable, "mailbox login unavailable")
			return
		}
	}
	account, ok := h.directory.Resolve(input.DID, "")
	if input.MoveMailbox {
		controller, enabled := h.admitter.(*AdmissionController)
		if !enabled {
			writeProblem(response, http.StatusForbidden, "account is not enabled")
			return
		}
		var err error
		account, err = controller.beginMove(request.Context(), input.DID, input.PDSOrigin)
		ok = err == nil
		if err != nil {
			writeProblem(response, http.StatusServiceUnavailable, "mailbox move unavailable")
			return
		}
	}
	// Interactive login proves the DID on the saved PDS. Its handle may have changed.
	if ok && ((!interactive && input.Handle != "" && input.Handle != account.Handle) ||
		(input.PDSOrigin != "" && input.PDSOrigin != account.PDSOrigin)) {
		writeProblem(response, http.StatusForbidden, "account is not enabled")
		return
	}
	if !ok && input.PDSOrigin != "" && h.admitter != nil {
		admit := h.admitter.EnsureAdmission
		if input.GroupMail {
			admit = h.admitter.EnsureGroupAdmission
		}
		stager, staged := h.admitter.(AccountStager)
		staged = staged && interactive
		if staged {
			// Nobody has proven this DID yet. The member's one consent does.
			admit = stager.StageAdmission
		}
		admitted, admitErr := admit(request.Context(), input.DID, input.Handle, input.PDSOrigin)
		if errors.Is(admitErr, ErrAdmissionFull) {
			// Tell Inbox apart from other outages; older clients still see 503.
			writeJSON(response, http.StatusServiceUnavailable, struct {
				Version int    `json:"version"`
				Error   string `json:"error"`
			}{2, "admission_full"})
			return
		}
		if admitErr != nil {
			// Admission prepares the exact OAuth and authority runtimes. Login
			// readiness still requires the fresh authenticated Spaces proof below.
			// Keep preparation failures bounded and avoid reflecting identity data.
			writeProblem(response, http.StatusServiceUnavailable, "account admission is unavailable")
			return
		}
		account, ok = admitted, true
		if !staged {
			account, ok = h.directory.Resolve(input.DID, input.Handle)
		}
		if ok && account.PDSOrigin != input.PDSOrigin {
			ok = false
		}
	}
	if !ok {
		writeProblem(response, http.StatusForbidden, "account is not enabled")
		return
	}
	if (interactive && account.GroupMail) || (input.GroupMail && !account.GroupMail) {
		writeProblem(response, http.StatusForbidden, "group mail requires a member session")
		return
	}
	h.cleanupDiscarded(request.Context(), account)
	h.cleanupDiscardedProvisioning(request.Context(), account)
	readyName := readyRecordName(accountRecordSubject(account))
	if encoded, readyErr := h.store.GetRecord(request.Context(), readyName); readyErr == nil {
		var ready readyRecord
		if decodeRecord(encoded, &ready) != nil || !validReadyRecord(ready, account) {
			writeProblem(response, http.StatusInternalServerError, "authorization state is unavailable")
			return
		}
		if interactive && len(ready.RetiredSessionIDs) >= maxRetiredSessions {
			writeProblem(response, http.StatusServiceUnavailable, "authorization cleanup required")
			return
		}
		if interactive && !input.FileUploads {
			// The new sign-in replaces this one. Keep a permission the member gave.
			// Inbox asks for settings itself on each sign-in, so that turning its
			// flag off also takes that permission out of new sign-ins.
			driver, ok := h.driver.(OptionsLoginDriver)
			input.FileUploads = ok && driver.FileUploadsGranted(request.Context(), account, ready.SessionID)
		}
		if !interactive {
			checkErr := h.driver.CheckSteady(request.Context(), account, ready.SessionID)
			if checkErr == nil {
				var target *authorityv3.Target
				if h.targetResolver != nil {
					resolved, resolveErr := h.targetResolver.ResolveAuthorityTarget(
						request.Context(), account.DID, account.PDSOrigin,
					)
					if resolveErr != nil {
						writeProblem(response, http.StatusServiceUnavailable, "mailbox authority target unavailable")
						return
					}
					target = &resolved
				}
				h.retireLater(request.Context(), readyName, encoded, account, ready, 0)
				writeJSON(response, http.StatusOK, startResponse{
					Version: 1, Status: statusReady, AuthorityTarget: target,
				})
				return
			}
			if !errors.Is(checkErr, ErrSteadyReauthorizationRequired) {
				// A provider/network failure is not evidence that the grant is gone.
				// Retain the only revocation handle and ask the relay to retry later.
				writeProblem(response, http.StatusServiceUnavailable, "authorization provider unavailable")
				return
			}
			if len(ready.RetiredSessionIDs) >= maxRetiredSessions {
				writeProblem(response, http.StatusServiceUnavailable, "authorization cleanup required")
				return
			}
		}
	} else if !errors.Is(readyErr, authvault.ErrNotFound) {
		writeProblem(response, http.StatusInternalServerError, "authorization state is unavailable")
		return
	}

	token, err := randomToken()
	if err != nil {
		writeProblem(response, http.StatusInternalServerError, "unable to start authorization")
		return
	}
	flow := flowRecord{
		Version: 1, AccountFingerprint: accountFingerprint(account), LoginChallenge: input.LoginChallenge, FileUploads: input.FileUploads, Settings: input.Settings, Apps: input.Apps,
		GroupSetup: input.GroupMail, InboxErrorUI: request.Header.Get("X-Comail-Onboarding-Errors") == "inbox",
	}
	encoded, err := json.Marshal(flow)
	if err != nil || h.store.CreateRecord(request.Context(), recordName("entry", token), encoded, h.now().UTC().Add(flowTTL)) != nil {
		writeProblem(response, http.StatusInternalServerError, "unable to start authorization")
		return
	}
	writeJSON(response, http.StatusOK, startResponse{
		Version: input.Version, Status: statusAuthorizationRequired, AuthorizationURL: h.origin + "/onboarding/" + token,
	})
}

func (h *Handler) handleBrowserEntry(response http.ResponseWriter, request *http.Request) {
	token := strings.TrimPrefix(request.URL.Path, "/onboarding/")
	if request.URL.RawQuery != "" || request.URL.Fragment != "" || strings.Contains(token, "/") || !validToken(token) {
		h.redirectBrowserError(response, http.StatusNotFound)
		return
	}
	encoded, err := h.store.ConsumeRecord(request.Context(), recordName("entry", token))
	if err != nil {
		h.redirectBrowserError(response, http.StatusGone)
		return
	}
	flow, account, err := h.decodeFlow(encoded)
	if err != nil {
		h.redirectBrowserError(response, http.StatusBadRequest)
		return
	}
	stage := "provision"
	var started oauthclient.StartResult
	if flow.LoginChallenge != "" {
		bulk, ok := h.driver.(MailboxLoginDriver)
		if !ok {
			h.writeBrowserError(flow, response, http.StatusServiceUnavailable)
			return
		}
		options := oauthclient.LoginOptions{FileUploads: flow.FileUploads, Settings: flow.Settings, Apps: flow.Apps}
		if driver, ok := h.driver.(OptionsLoginDriver); ok && options != (oauthclient.LoginOptions{}) {
			started, err = driver.StartLoginWithOptions(request.Context(), account, options)
		} else {
			started, err = bulk.StartLogin(request.Context(), account)
		}
		flow.MailOnly = flow.Apps && !started.Apps
		stage = "steady"
	} else if account.GroupMail {
		started, err = h.driver.StartSteady(request.Context(), account)
		stage = "steady"
	} else {
		started, err = h.driver.StartProvisioning(request.Context(), account)
	}
	if err != nil || validateOAuthStart(started) != nil {
		h.writeBrowserError(flow, response, http.StatusBadGateway, err)
		return
	}
	if err := h.saveOAuthFlow(request.Context(), stage, started.State, flow); err != nil {
		h.writeBrowserError(flow, response, http.StatusInternalServerError)
		return
	}
	http.Redirect(response, request, started.AuthorizationURL, http.StatusSeeOther)
}

func (h *Handler) handleProvisioningCallback(response http.ResponseWriter, request *http.Request) {
	values, flow, account, ok := h.consumeCallback(response, request, "provision")
	if !ok {
		return
	}
	sessionID, err := h.driver.FinishProvisioning(request.Context(), account, values)
	if err != nil {
		logOAuthFinishFailure(values, err, true)
		if sessionID != "" {
			if !validSessionID(sessionID) || h.enqueueDiscardedProvisioning(request.Context(), account, sessionID) != nil {
				h.writeBrowserError(flow, response, http.StatusInternalServerError)
				return
			}
			h.cleanupDiscardedProvisioning(request.Context(), account)
		}
		h.writeBrowserError(flow, response, callbackErrorStatus(values, err), err)
		return
	}
	started, err := h.driver.StartSteady(request.Context(), account)
	if err != nil || validateOAuthStart(started) != nil {
		logCallbackFailure("steady_start", "unavailable")
		h.writeBrowserError(flow, response, http.StatusBadGateway, err)
		return
	}
	if err := h.saveOAuthFlow(request.Context(), "steady", started.State, flow); err != nil {
		logCallbackFailure("save_state", "storage")
		h.writeBrowserError(flow, response, http.StatusInternalServerError)
		return
	}
	http.Redirect(response, request, started.AuthorizationURL, http.StatusSeeOther)
}

func (h *Handler) handleSteadyCallback(response http.ResponseWriter, request *http.Request) {
	values, flow, account, ok := h.consumeCallback(response, request, "steady")
	if !ok {
		return
	}
	var sessionID string
	var err error
	if flow.LoginChallenge != "" {
		bulk, ok := h.driver.(MailboxLoginDriver)
		if !ok {
			logCallbackFailure("login_driver", "configuration")
			h.writeBrowserError(flow, response, http.StatusServiceUnavailable)
			return
		}
		sessionID, err = bulk.FinishLogin(request.Context(), account, values)
	} else {
		sessionID, err = h.driver.FinishSteady(request.Context(), account, values)
	}
	if err != nil {
		if validSessionID(sessionID) {
			if queueErr := h.retainDiscarded(request, account, sessionID); queueErr != nil {
				h.writeBrowserError(flow, response, http.StatusInternalServerError)
				return
			}
		}
		if flow.Apps && !flow.MailOnly && values.Get("error") == "access_denied" {
			err = errAppsDeclined
		}
		h.writeBrowserError(flow, response, callbackErrorStatus(values, err), err)
		return
	}
	if !validSessionID(sessionID) {
		logCallbackFailure("invalid_session", "invalid_response")
		h.writeBrowserError(flow, response, http.StatusBadRequest)
		return
	}
	if stager, ok := h.admitter.(AccountStager); ok && flow.LoginChallenge != "" {
		// The grant proves who this member is, so their account can be saved now.
		if err := stager.CommitAdmission(request.Context(), account); err != nil {
			logCallbackFailure("save_account", "storage")
			_ = h.retainDiscarded(request, account, sessionID)
			h.writeBrowserError(flow, response, http.StatusServiceUnavailable)
			return
		}
	}
	readyName := readyRecordName(accountRecordSubject(account))
	if err := h.replaceReadySession(request.Context(), readyName, account, sessionID, flow.LoginChallenge != ""); err != nil {
		logCallbackFailure("install_session", "storage")
		// The new grant has not become ready. Retain its revocation handle even
		// when an existing record or concurrent callback prevents installation.
		_ = h.retainDiscarded(request, account, sessionID)
		h.writeBrowserError(flow, response, http.StatusInternalServerError)
		return
	}
	// Flows with a login challenge defer InitializeReady until challenge
	// redemption, after a fresh grant check. Direct flows without a challenge
	// initialize here after durably installing the ready session, because the
	// authority reader cannot use callback token material.
	if flow.LoginChallenge == "" {
		if err := h.driver.InitializeReady(request.Context(), account); err != nil {
			logCallbackFailure("initialize_ready", "unavailable")
			h.writeBrowserError(flow, response, http.StatusServiceUnavailable)
			return
		}
	}

	if flow.LoginChallenge != "" {
		// Redemption retries access and initialization before reporting readiness,
		// so a transient failure never requires another consent.
		completion, err := json.Marshal(loginCompletionRecord{flowRecord: flow, SessionID: sessionID})
		if err != nil || h.store.CreateRecord(request.Context(), recordName("login", flow.LoginChallenge), completion, h.now().UTC().Add(flowTTL)) != nil {
			logCallbackFailure("save_completion", "storage")
			h.writeBrowserError(flow, response, http.StatusInternalServerError)
			return
		}
	}
	if flow.GroupSetup && account.GroupMail {
		http.Redirect(response, request, h.origin+"/account/group-mail", http.StatusSeeOther)
		return
	}
	if flow.Apps {
		// The live check after a release reads this.
		result := "mail-only"
		if driver, ok := h.driver.(OptionsLoginDriver); ok && driver.AppsGranted(request.Context(), account, sessionID) {
			result = "all-apps"
		}
		response.Header().Set("Comail-Sign-In", result)
	}
	http.Redirect(response, request, h.returnURL, http.StatusSeeOther)
}

// retainDiscarded queues a persisted session's revocation handle, then tries
// cleanup. Its deadline starts here and ignores browser cancellation.
func (h *Handler) retainDiscarded(request *http.Request, account Account, sessionID string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(request.Context()), discardedCleanupTimeout)
	defer cancel()
	if err := h.enqueueDiscarded(ctx, account, sessionID); err != nil {
		return err
	}
	h.cleanupDiscarded(ctx, account)
	return nil
}

func (h *Handler) handleClientMetadata(response http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" {
		http.NotFound(response, request)
		return
	}
	metadata, ok := h.driver.ClientMetadata(request.URL.Path)
	if !ok || metadata.ClientID != h.metadataOrigin+request.URL.Path || len(metadata.RedirectURIs) != 1 ||
		(metadata.RedirectURIs[0] != h.origin+"/oauth/provision/callback" && metadata.RedirectURIs[0] != h.origin+"/oauth/steady/callback") {
		http.NotFound(response, request)
		return
	}
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(response).Encode(metadata)
}

func (h *Handler) consumeCallback(response http.ResponseWriter, request *http.Request, stage string) (url.Values, flowRecord, Account, bool) {
	values := request.URL.Query()
	if !validCallbackValues(values) {
		logCallbackFailure("callback_input", "invalid_request")
		h.redirectBrowserError(response, http.StatusBadRequest)
		return nil, flowRecord{}, Account{}, false
	}
	state := values.Get("state")
	encoded, err := h.store.ConsumeRecord(request.Context(), recordName(stage, state))
	if err != nil {
		if errors.Is(err, authvault.ErrNotFound) {
			logCallbackFailure("callback_state", "not_found")
		} else {
			logCallbackFailureCause("callback_state", err, "")
		}
		h.redirectBrowserError(response, http.StatusBadRequest)
		return nil, flowRecord{}, Account{}, false
	}
	flow, account, err := h.decodeFlow(encoded)
	if err != nil {
		logCallbackFailure("callback_binding", "invalid_binding")
		h.redirectBrowserError(response, http.StatusBadRequest)
		return nil, flowRecord{}, Account{}, false
	}
	return values, flow, account, true
}

func (h *Handler) saveOAuthFlow(ctx context.Context, stage, state string, flow flowRecord) error {
	if state == "" || len(state) > 1024 || strings.ContainsAny(state, "\r\n\x00") {
		return errors.New("onboardingbroker: invalid OAuth state")
	}
	encoded, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	return h.store.CreateRecord(ctx, recordName(stage, state), encoded, h.now().UTC().Add(flowTTL))
}

func validateOAuthStart(started oauthclient.StartResult) error {
	if started.State == "" || started.AuthorizationURL == "" {
		return errors.New("onboardingbroker: incomplete OAuth start")
	}
	target, err := url.Parse(started.AuthorizationURL)
	if err != nil || !sameOrigin(target, started.Issuer) || target.Scheme != "https" || target.User != nil || target.Fragment != "" {
		return errors.New("onboardingbroker: OAuth authorization escaped the advertised issuer")
	}
	return nil
}

func (h *Handler) decodeFlow(encoded []byte) (flowRecord, Account, error) {
	var flow flowRecord
	if err := decodeRecord(encoded, &flow); err != nil || flow.Version != 1 || flow.AccountFingerprint == "" || (flow.LoginChallenge != "" && !validLoginSecret(flow.LoginChallenge)) {
		return flowRecord{}, Account{}, errors.New("onboardingbroker: invalid encrypted flow")
	}
	if account, ok := h.directory.ResolveFingerprint(flow.AccountFingerprint); ok {
		return flow, account, nil
	}
	return flowRecord{}, Account{}, errors.New("onboardingbroker: encrypted flow target is no longer configured")
}

func validReadyRecord(ready readyRecord, account Account) bool {
	if ready.Version != 1 || ready.AccountFingerprint != accountFingerprint(account) ||
		!validSessionID(ready.SessionID) ||
		len(ready.RetiredSessionIDs) > maxRetiredSessions {
		return false
	}
	seen := map[string]struct{}{ready.SessionID: {}}
	for _, sessionID := range ready.RetiredSessionIDs {
		if !validSessionID(sessionID) {
			return false
		}
		if _, duplicate := seen[sessionID]; duplicate {
			return false
		}
		seen[sessionID] = struct{}{}
	}
	return true
}

func validDiscardedRecord(discarded discardedRecord, account Account) bool {
	if discarded.Version != 1 || discarded.AccountFingerprint != accountFingerprint(account) || len(discarded.SessionIDs) > maxRetiredSessions {
		return false
	}
	seen := make(map[string]struct{}, len(discarded.SessionIDs))
	for _, sessionID := range discarded.SessionIDs {
		if !validSessionID(sessionID) {
			return false
		}
		if _, duplicate := seen[sessionID]; duplicate {
			return false
		}
		seen[sessionID] = struct{}{}
	}
	return true
}

func validSessionID(sessionID string) bool {
	return sessionID != "" && len(sessionID) <= 1024 && !strings.ContainsAny(sessionID, "\r\n\x00")
}

func (h *Handler) replaceReadySession(ctx context.Context, name string, account Account, sessionID string, login bool) error {
	for attempt := 0; attempt < 8; attempt++ {
		var previousEncoded []byte
		var previous readyRecord
		encoded, err := h.store.GetRecord(ctx, name)
		if err == nil {
			if decodeRecord(encoded, &previous) != nil || !validReadyRecord(previous, account) {
				return errors.New("onboardingbroker: existing ready state is invalid")
			}
			previousEncoded = encoded
		} else if !errors.Is(err, authvault.ErrNotFound) {
			return err
		}
		retired := append([]string(nil), previous.RetiredSessionIDs...)
		if previous.SessionID != "" && previous.SessionID != sessionID {
			retired = append(retired, previous.SessionID)
		}
		retired = uniqueSessionIDs(retired, sessionID)
		if len(retired) > maxRetiredSessions {
			return errors.New("onboardingbroker: retired OAuth session bound exceeded")
		}
		next := readyRecord{
			Version: 1, AccountFingerprint: accountFingerprint(account),
			SessionID: sessionID, RetiredSessionIDs: retired,
		}
		nextEncoded, err := json.Marshal(next)
		if err != nil {
			return err
		}
		swapped, err := h.store.CompareAndSwapRecord(ctx, name, previousEncoded, nextEncoded, time.Time{})
		if err != nil {
			return err
		}
		if !swapped {
			continue
		}
		delay := time.Duration(0)
		if login {
			delay = h.retireDelay
		}
		h.retireLater(ctx, name, nextEncoded, account, next, delay)
		return nil
	}
	return errors.New("onboardingbroker: ready session changed concurrently")
}

// retireLater revokes replaced sessions without holding the browser's sign-in
// redirect. Their IDs are already durable in the ready record, so a failed or
// interrupted attempt stays queued for the next start or login.
func (h *Handler) retireLater(ctx context.Context, name string, encoded []byte, account Account, ready readyRecord, delay time.Duration) {
	if len(ready.RetiredSessionIDs) == 0 {
		return
	}
	ctx = context.WithoutCancel(ctx)
	h.background.Add(1)
	go func() {
		defer h.background.Done()
		time.Sleep(delay)
		ctx, cancel := context.WithTimeout(ctx, retiredCleanupTimeout)
		defer cancel()
		h.cleanupRetired(ctx, name, encoded, account, ready)
	}()
}

func (h *Handler) cleanupRetired(ctx context.Context, name string, encoded []byte, account Account, ready readyRecord) {
	if len(ready.RetiredSessionIDs) == 0 {
		return
	}
	remaining := make([]string, 0, len(ready.RetiredSessionIDs))
	for _, sessionID := range ready.RetiredSessionIDs {
		if err := h.driver.RetireSteady(ctx, account, sessionID); err != nil {
			remaining = append(remaining, sessionID)
		}
	}
	if len(remaining) == len(ready.RetiredSessionIDs) {
		return
	}
	ready.RetiredSessionIDs = remaining
	replacement, err := json.Marshal(ready)
	if err != nil {
		return
	}
	_, _ = h.store.CompareAndSwapRecord(ctx, name, encoded, replacement, time.Time{})
}

// revokeReadyState revokes the active and every retired steady session from
// one exact snapshot. It deletes the durable record only after every remote
// revocation in that snapshot is confirmed and a CAS proves the record was not
// replaced while those network calls were in flight.
func (h *Handler) revokeReadyState(ctx context.Context, account Account) error {
	name := readyRecordName(accountRecordSubject(account))
	for attempt := 0; attempt < maxRevokeCASAttempts; attempt++ {
		encoded, err := h.store.GetRecord(ctx, name)
		if errors.Is(err, authvault.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		var ready readyRecord
		if decodeRecord(encoded, &ready) != nil || !validReadyRecord(ready, account) {
			return errors.New("onboardingbroker: ready authorization state is invalid")
		}
		sessions := make([]string, 0, 1+len(ready.RetiredSessionIDs))
		sessions = append(sessions, ready.SessionID)
		sessions = append(sessions, ready.RetiredSessionIDs...)
		if err := h.retireSessions(ctx, account, sessions, false); err != nil {
			return errors.Join(errRevocationIncomplete, err)
		}
		deleted, err := h.store.CompareAndDeleteRecord(ctx, name, encoded)
		if err != nil {
			return err
		}
		if deleted {
			return nil
		}
	}
	return errRevocationIncomplete
}

// revokeDiscardedState applies the same remote-confirmation and CAS-delete
// rule to steady sessions that failed their first live proof. The record may
// be concurrently appended by another callback; a stale snapshot therefore
// never deletes the replacement.
func (h *Handler) revokeDiscardedState(ctx context.Context, account Account) error {
	name := discardedRecordName(accountRecordSubject(account))
	for attempt := 0; attempt < maxRevokeCASAttempts; attempt++ {
		encoded, err := h.store.GetRecord(ctx, name)
		if errors.Is(err, authvault.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		var discarded discardedRecord
		if decodeRecord(encoded, &discarded) != nil || !validDiscardedRecord(discarded, account) {
			return errors.New("onboardingbroker: discarded authorization state is invalid")
		}
		if err := h.retireSessions(ctx, account, discarded.SessionIDs, true); err != nil {
			return errors.Join(errRevocationIncomplete, err)
		}
		deleted, err := h.store.CompareAndDeleteRecord(ctx, name, encoded)
		if err != nil {
			return err
		}
		if deleted {
			return nil
		}
	}
	return errRevocationIncomplete
}

// revokeProvisioningDiscardedState drains the separate create-only grant queue.
// Provisioning and steady session IDs never share a record or retirement path.
func (h *Handler) revokeProvisioningDiscardedState(ctx context.Context, account Account) error {
	name := provisioningDiscardedRecordName(accountRecordSubject(account))
	for attempt := 0; attempt < maxRevokeCASAttempts; attempt++ {
		encoded, err := h.store.GetRecord(ctx, name)
		if errors.Is(err, authvault.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		var discarded discardedRecord
		if decodeRecord(encoded, &discarded) != nil || !validDiscardedRecord(discarded, account) {
			return errors.New("onboardingbroker: discarded provisioning authorization state is invalid")
		}
		var combined error
		for _, sessionID := range uniqueSessionIDs(discarded.SessionIDs, "") {
			if err := ctx.Err(); err != nil {
				combined = errors.Join(combined, err)
				continue
			}
			if err := h.driver.RetireProvisioning(ctx, account, sessionID); err != nil {
				combined = errors.Join(combined, err)
			}
		}
		if combined != nil {
			return errors.Join(errRevocationIncomplete, combined)
		}
		deleted, err := h.store.CompareAndDeleteRecord(ctx, name, encoded)
		if err != nil {
			return err
		}
		if deleted {
			return nil
		}
	}
	return errRevocationIncomplete
}

func (h *Handler) retireSessions(ctx context.Context, account Account, sessionIDs []string, rejected bool) error {
	var combined error
	for _, sessionID := range uniqueSessionIDs(sessionIDs, "") {
		if err := ctx.Err(); err != nil {
			combined = errors.Join(combined, err)
			continue
		}
		var err error
		if rejected {
			err = h.retireRejected(ctx, account, sessionID)
		} else {
			err = h.driver.RetireSteady(ctx, account, sessionID)
		}
		if err != nil {
			combined = errors.Join(combined, err)
		}
	}
	return combined
}

func (h *Handler) enqueueDiscarded(ctx context.Context, account Account, sessionID string) error {
	name := discardedRecordName(accountRecordSubject(account))
	for attempt := 0; attempt < 8; attempt++ {
		var expected []byte
		discarded := discardedRecord{Version: 1, AccountFingerprint: accountFingerprint(account)}
		encoded, err := h.store.GetRecord(ctx, name)
		if err == nil {
			if decodeRecord(encoded, &discarded) != nil || !validDiscardedRecord(discarded, account) {
				return errors.New("onboardingbroker: discarded session state is invalid")
			}
			expected = encoded
		} else if !errors.Is(err, authvault.ErrNotFound) {
			return err
		}
		discarded.SessionIDs = uniqueSessionIDs(append(discarded.SessionIDs, sessionID), "")
		if len(discarded.SessionIDs) > maxRetiredSessions {
			return errors.New("onboardingbroker: discarded OAuth session bound exceeded")
		}
		replacement, err := json.Marshal(discarded)
		if err != nil {
			return err
		}
		swapped, err := h.store.CompareAndSwapRecord(ctx, name, expected, replacement, time.Time{})
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
	}
	return errors.New("onboardingbroker: discarded session state changed concurrently")
}

func (h *Handler) enqueueDiscardedProvisioning(ctx context.Context, account Account, sessionID string) error {
	name := provisioningDiscardedRecordName(accountRecordSubject(account))
	for attempt := 0; attempt < 8; attempt++ {
		var expected []byte
		discarded := discardedRecord{Version: 1, AccountFingerprint: accountFingerprint(account)}
		encoded, err := h.store.GetRecord(ctx, name)
		if err == nil {
			if decodeRecord(encoded, &discarded) != nil || !validDiscardedRecord(discarded, account) {
				return errors.New("onboardingbroker: discarded provisioning session state is invalid")
			}
			expected = encoded
		} else if !errors.Is(err, authvault.ErrNotFound) {
			return err
		}
		discarded.SessionIDs = uniqueSessionIDs(append(discarded.SessionIDs, sessionID), "")
		if len(discarded.SessionIDs) > maxRetiredSessions {
			return errors.New("onboardingbroker: discarded provisioning OAuth session bound exceeded")
		}
		replacement, err := json.Marshal(discarded)
		if err != nil {
			return err
		}
		swapped, err := h.store.CompareAndSwapRecord(ctx, name, expected, replacement, time.Time{})
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
	}
	return errors.New("onboardingbroker: discarded provisioning session state changed concurrently")
}

func (h *Handler) retireRejected(ctx context.Context, account Account, sessionID string) error {
	if cleanup, ok := h.driver.(interface {
		RetireRejected(context.Context, Account, string) error
	}); ok {
		return cleanup.RetireRejected(ctx, account, sessionID)
	}
	return h.driver.RetireSteady(ctx, account, sessionID)
}

func (h *Handler) cleanupDiscarded(ctx context.Context, account Account) {
	name := discardedRecordName(accountRecordSubject(account))
	encoded, err := h.store.GetRecord(ctx, name)
	if err != nil {
		return
	}
	var discarded discardedRecord
	if decodeRecord(encoded, &discarded) != nil || !validDiscardedRecord(discarded, account) || len(discarded.SessionIDs) == 0 {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(ctx, discardedCleanupTimeout)
	defer cancel()
	remaining := make([]string, 0, len(discarded.SessionIDs))
	for _, sessionID := range discarded.SessionIDs {
		if err := h.retireRejected(cleanupCtx, account, sessionID); err != nil {
			remaining = append(remaining, sessionID)
		}
	}
	if len(remaining) == len(discarded.SessionIDs) {
		return
	}
	discarded.SessionIDs = remaining
	replacement, err := json.Marshal(discarded)
	if err != nil {
		return
	}
	_, _ = h.store.CompareAndSwapRecord(ctx, name, encoded, replacement, time.Time{})
}

func (h *Handler) cleanupDiscardedProvisioning(ctx context.Context, account Account) {
	name := provisioningDiscardedRecordName(accountRecordSubject(account))
	encoded, err := h.store.GetRecord(ctx, name)
	if err != nil {
		return
	}
	var discarded discardedRecord
	if decodeRecord(encoded, &discarded) != nil || !validDiscardedRecord(discarded, account) || len(discarded.SessionIDs) == 0 {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(ctx, discardedCleanupTimeout)
	defer cancel()
	remaining := make([]string, 0, len(discarded.SessionIDs))
	for _, sessionID := range discarded.SessionIDs {
		if err := h.driver.RetireProvisioning(cleanupCtx, account, sessionID); err != nil {
			remaining = append(remaining, sessionID)
		}
	}
	if len(remaining) == len(discarded.SessionIDs) {
		return
	}
	discarded.SessionIDs = remaining
	replacement, err := json.Marshal(discarded)
	if err != nil {
		return
	}
	_, _ = h.store.CompareAndSwapRecord(ctx, name, encoded, replacement, time.Time{})
}

func uniqueSessionIDs(input []string, active string) []string {
	seen := make(map[string]struct{}, len(input)+1)
	seen[active] = struct{}{}
	result := make([]string, 0, len(input))
	for _, sessionID := range input {
		if _, duplicate := seen[sessionID]; duplicate {
			continue
		}
		seen[sessionID] = struct{}{}
		result = append(result, sessionID)
	}
	return result
}

func accountFingerprint(account Account) string {
	value := "comail-onboarding-account-v1\x00" + account.DID + "\x00" + account.PDSOrigin + "\x00" + account.SpaceKey
	if account.GroupMail {
		value += "\x00group-mail"
	}
	if account.MailboxReplacementID != "" {
		value += "\x00" + account.MailboxReplacementID
	}
	digest := sha256.Sum256([]byte(value))
	return "sha256-" + hex.EncodeToString(digest[:])
}

func (h *Handler) authorized(header string) bool {
	prefix := "Bearer "
	if !strings.HasPrefix(header, prefix) || len(header) != len(prefix)+len(h.relayToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(header, prefix)), []byte(h.relayToken)) == 1
}

func validateAccount(account Account) error {
	did, didErr := syntax.ParseDID(account.DID)
	key, keyErr := syntax.ParseRecordKey(account.SpaceKey)
	if didErr != nil || did.String() != account.DID || (did.Method() != "plc" && did.Method() != "web") || keyErr != nil || key.String() == "*" {
		return errors.New("onboardingbroker: account allowlist target is invalid")
	}
	if account.Handle != "" {
		handle, handleErr := syntax.ParseHandle(account.Handle)
		if handleErr != nil || handle.String() != account.Handle {
			return errors.New("onboardingbroker: account allowlist target is invalid")
		}
	}
	pds, err := url.Parse(account.PDSOrigin)
	if err != nil || pds.Scheme != "https" || pds.Host == "" || pds.User != nil || pds.Path != "" || pds.RawQuery != "" || pds.Fragment != "" {
		return errors.New("onboardingbroker: account PDS must be an exact HTTPS origin")
	}
	return nil
}

// ValidReturnURL accepts the established production target or the broker's own HTTPS login.
func ValidReturnURL(brokerOrigin, target string) bool {
	if target == fixedReturnURL {
		return true
	}
	origin, err := cleanBrokerOrigin(brokerOrigin, false)
	parsed, parseErr := url.Parse(brokerOrigin)
	return err == nil && parseErr == nil && !parsed.ForceQuery && origin == brokerOrigin &&
		target == origin+"/webmail/login"
}

func cleanBrokerOrigin(raw string, allowHTTP bool) (string, error) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return "", errors.New("onboardingbroker: broker must be an exact origin")
	}
	if origin.Scheme == "http" {
		ip := net.ParseIP(origin.Hostname())
		if !allowHTTP || origin.Port() == "" || ip == nil || !ip.IsLoopback() {
			return "", errors.New("onboardingbroker: HTTP is allowed only for loopback tests")
		}
	} else if origin.Scheme != "https" || origin.Port() != "" || net.ParseIP(origin.Hostname()) != nil || !strings.Contains(origin.Hostname(), ".") {
		return "", errors.New("onboardingbroker: production broker must use a public HTTPS hostname")
	}
	return strings.TrimSuffix(origin.String(), "/"), nil
}

func validCallbackValues(values url.Values) bool {
	if values.Get("state") == "" {
		return false
	}
	allowed := map[string]bool{"state": true, "iss": true, "code": true, "error": true, "error_description": true, "error_uri": true}
	for key, value := range values {
		if !allowed[key] || len(value) != 1 || len(value[0]) > 4096 {
			return false
		}
	}
	errorValue, hasError := values["error"]
	_, hasCode := values["code"]
	issuerValue, hasIssuer := values["iss"]
	_, hasErrorDescription := values["error_description"]
	_, hasErrorURI := values["error_uri"]
	if hasError {
		if errorValue[0] == "" || hasCode || (hasIssuer && issuerValue[0] == "") {
			return false
		}
		return true
	}
	if hasErrorDescription || hasErrorURI {
		return false
	}
	return hasIssuer && issuerValue[0] != "" && hasCode && values.Get("code") != ""
}

func randomToken() (string, error) {
	data := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func validToken(token string) bool {
	if len(token) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	return err == nil && len(decoded) == 32
}

func recordName(kind, secret string) string {
	digest := sha256.Sum256([]byte(kind + "\x00" + secret))
	return kind + ":" + hex.EncodeToString(digest[:])
}

// Keep existing vault names for accounts without a replacement. A replacement
// starts with empty login and cleanup records, even on a previously used PDS.
func accountRecordSubject(account Account) string {
	if account.MailboxReplacementID != "" {
		return accountFingerprint(account)
	}
	return account.DID
}

func readyRecordName(did string) string     { return recordName("ready", did) }
func discardedRecordName(did string) string { return recordName("discarded", did) }
func provisioningDiscardedRecordName(did string) string {
	return recordName("discarded-provisioning", did)
}

func decodeStrictBounded(reader io.Reader, max int64, output any) error {
	data, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil || int64(len(data)) > max {
		return errors.New("onboardingbroker: request exceeded bound")
	}
	return decodeRecord(data, output)
}

func decodeRecord(data []byte, output any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("onboardingbroker: trailing JSON")
	}
	return nil
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}

func writeProblem(response http.ResponseWriter, status int, message string) {
	response.Header().Set("Content-Type", "text/plain; charset=utf-8")
	response.WriteHeader(status)
	_, _ = io.WriteString(response, message+"\n")
}

func securityHeaders(response http.ResponseWriter) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	response.Header().Set("Referrer-Policy", "no-referrer")
	response.Header().Set("X-Content-Type-Options", "nosniff")
}

func sameOrigin(target *url.URL, rawOrigin string) bool {
	origin, err := url.Parse(rawOrigin)
	return err == nil && target != nil && strings.EqualFold(target.Scheme, origin.Scheme) && strings.EqualFold(target.Host, origin.Host)
}
