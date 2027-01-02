// Package calendaroauth coordinates fixed-profile calendar OAuth in the broker.
package calendaroauth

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
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendarinvite"
	"github.com/comail-atproto/space-host/internal/calendarprofile"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/securefile"
)

var ErrUnavailable = errors.New("calendaroauth: authorization unavailable")

// KindDropbat connects the member's dropb.at files, which open in Files.
const KindDropbat = "dropbat"

// KindAtdrive connects the member's AT Drive documents, which they pick while
// they write a mail.
const KindAtdrive = "atdrive"

// filesReturn is where Files opens after a sign-in of another app's files.
type filesReturn struct{ app, done, failed string }

var filesReturns = map[string]filesReturn{
	KindDropbat: {"dropb.at", dropbatFolder, "?dropbat=failed"},
	KindAtdrive: {"AT Drive", "?atdrive=connected", "?atdrive=failed"},
}

// ModeChanges asks for the permission to change dropb.at files. Without it, a
// member allows reading only.
const ModeChanges = "changes"

type changeManager interface {
	StartWithDropbatChanges(context.Context) (oauthclient.StartResult, error)
}

// dropbatFolder opens the dropb.at folder in Files, so that a member who
// connected sees those files at once.
const dropbatFolder = "?shared=dropbat%3Aroot"

const ticketLifetime = 5 * time.Minute
const callbackLifetime = 15 * time.Minute

type Store interface {
	CreateRecord(context.Context, string, []byte, time.Time) error
	GetRecord(context.Context, string) ([]byte, error)
	ConsumeRecord(context.Context, string) ([]byte, error)
	CompareAndSwapRecord(context.Context, string, []byte, []byte, time.Time) (bool, error)
	GetSession(context.Context, syntax.DID, string) (*oauth.ClientSessionData, error)
}

type Manager interface {
	ClientMetadata() oauth.ClientMetadata
	StartDetailed(context.Context) (oauthclient.StartResult, error)
	Finish(context.Context, url.Values) (*oauth.ClientSession, error)
	Resume(context.Context, string) (*oauth.ClientSession, error)
	RevokeAndDelete(context.Context, string) error
}

type MemberConsent interface {
	StartForPolicy(context.Context, string, string, string) (oauthclient.StartResult, error)
	Accept(context.Context, string, string, url.Values) (calendarinvite.Acceptance, error)
}

type Profile struct {
	ID                    string
	DID                   string
	Origin                string
	Manager               Manager
	FallbackSessionIDFile string
}

type Config struct {
	// Kind keeps private contacts and file consent separate from calendar flows.
	// Empty preserves the deployed calendar routes and encrypted record names.
	Kind           string
	BrokerOrigin   string
	ReturnURL      string
	OwnerDID       string
	OwnerData      Profile
	OwnerPublic    Profile
	Membership     Profile
	Member         Profile
	OwnerPersonal  Profile
	MemberPersonal Profile
	OwnerSource    Profile
	MemberSource   Profile
	Consent        MemberConsent
	InstallMember  func(context.Context, string) error
	// ReauthorizeMember validates membership and promotes the accepted grant and profile.
	ReauthorizeMember func(context.Context, string, string) error
	// ValidatePersonal checks the exact grant, current shared membership and
	// actor-only provider ACL before promoting a separate encrypted profile.
	ValidatePersonal func(context.Context, string, string) error
	// CheckPersonalSession validates an existing encrypted reference before
	// Manager.Resume can invoke rejected-grant cleanup.
	CheckPersonalSession func(context.Context, string, string) error
	ValidateSource       func(context.Context, string, string) error
	CheckSourceSession   func(context.Context, string, string) error
	// PrepareOwner creates and verifies an account-owned Space before promotion.
	PrepareOwner       func(context.Context, string) error
	Store              Store
	Secure             bool
	AllowHTTP          bool
	AllowFixtureReturn bool
}

type Browser struct {
	config      Config
	commitMu    sync.Mutex
	cleanupNext int
	now         func() time.Time
}

type ticketRecord struct {
	Version     int       `json:"version"`
	OwnerDID    string    `json:"ownerDid,omitempty"`
	Profile     string    `json:"profile"`
	InviteToken string    `json:"inviteToken,omitempty"`
	PolicyID    string    `json:"policyId,omitempty"`
	MemberMode  string    `json:"memberMode,omitempty"`
	Expires     time.Time `json:"expires"`
}

type flowRecord struct {
	Version      int    `json:"version"`
	Profile      string `json:"profile"`
	State        string `json:"state"`
	NonceHash    string `json:"nonceHash"`
	Status       string `json:"status"`
	CallbackHash string `json:"callbackHash,omitempty"`
	InviteToken  string `json:"inviteToken,omitempty"`
	PolicyID     string `json:"policyId,omitempty"`
	MemberMode   string `json:"memberMode,omitempty"`
	// OwnerDID and ProfileID are set when the shared client started the flow. Its
	// callback address is the same for every member, so the flow names the member.
	OwnerDID  string    `json:"ownerDid,omitempty"`
	ProfileID string    `json:"profileId,omitempty"`
	Expires   time.Time `json:"expires"`
}

func (f flowRecord) shared() bool { return f.OwnerDID != "" }

func (f flowRecord) sessionID() string {
	if f.shared() {
		return oauthclient.SharedAppSessionID(f.State)
	}
	return f.State
}

func New(config Config) (*Browser, error) {
	if config.Kind == "" {
		config.Kind = "calendar"
	}
	if !validKind(config.Kind) {
		return nil, ErrUnavailable
	}
	if config.Kind != "calendar" && (configuredProfile(config.Member) || configuredProfile(config.Membership) || configuredProfile(config.OwnerPublic) || config.PrepareOwner == nil || config.OwnerData.FallbackSessionIDFile != "") {
		return nil, ErrUnavailable
	}

	if !configuredProfile(config.Member) && !configuredProfile(config.Membership) {
		ownerData, ownerPublic := configuredProfile(config.OwnerData), configuredProfile(config.OwnerPublic)
		if config.Store == nil || !validOrigin(config.BrokerOrigin, false) || !validReturnURLForHost(config.ReturnURL, config.Kind, config.AllowFixtureReturn) || config.OwnerDID == "" || (!ownerData && !ownerPublic) || config.Consent != nil || config.InstallMember != nil || config.ReauthorizeMember != nil || configuredProfile(config.OwnerPersonal) || configuredProfile(config.MemberPersonal) || configuredProfile(config.OwnerSource) || configuredProfile(config.MemberSource) || config.ValidatePersonal != nil || config.CheckPersonalSession != nil || config.ValidateSource != nil || config.CheckSourceSession != nil {
			return nil, ErrUnavailable
		}
		for _, candidate := range []Profile{config.OwnerData, config.OwnerPublic} {
			if configuredProfile(candidate) && (candidate.ID == "" || candidate.DID != config.OwnerDID || !validOrigin(candidate.Origin, config.AllowHTTP) || candidate.Manager == nil || candidate.FallbackSessionIDFile != "") {
				return nil, ErrUnavailable
			}
		}
		if (ownerData && ownerPublic && (config.OwnerData.ID == config.OwnerPublic.ID || config.OwnerData.Origin != config.OwnerPublic.Origin)) || (!ownerData && config.PrepareOwner != nil) {
			return nil, ErrUnavailable
		}
		return &Browser{config: config, now: time.Now}, nil
	}
	if configuredProfile(config.OwnerPublic) || config.Store == nil || !validOrigin(config.BrokerOrigin, false) || !validReturnURLForHost(config.ReturnURL, config.Kind, config.AllowFixtureReturn) || config.OwnerDID == "" || config.OwnerData.ID == "" || config.Membership.ID == "" || config.Member.ID == "" || config.OwnerData.ID == config.Membership.ID || config.OwnerData.ID == config.Member.ID || config.Member.ID == config.Membership.ID || config.OwnerData.DID != config.OwnerDID || config.Membership.DID != config.OwnerDID || config.Member.DID == "" || config.Member.DID == config.OwnerDID || !validOrigin(config.OwnerData.Origin, config.AllowHTTP) || !validOrigin(config.Membership.Origin, config.AllowHTTP) || !validOrigin(config.Member.Origin, config.AllowHTTP) || config.OwnerData.Manager == nil || config.Membership.Manager == nil || config.Member.Manager == nil || config.Consent == nil || config.InstallMember == nil || config.ReauthorizeMember == nil {
		return nil, ErrUnavailable
	}
	if configuredProfile(config.OwnerPersonal) || configuredProfile(config.MemberPersonal) || config.ValidatePersonal != nil || config.CheckPersonalSession != nil {
		if config.ValidatePersonal == nil || config.CheckPersonalSession == nil || config.OwnerPersonal.DID != config.OwnerDID || config.MemberPersonal.DID != config.Member.DID || config.OwnerPersonal.Origin != config.OwnerData.Origin || config.MemberPersonal.Origin != config.Member.Origin {
			return nil, ErrUnavailable
		}
		ids := map[string]bool{config.OwnerData.ID: true, config.Membership.ID: true, config.Member.ID: true}
		for _, personal := range []Profile{config.OwnerPersonal, config.MemberPersonal} {
			if personal.ID == "" || ids[personal.ID] || personal.Manager == nil || personal.FallbackSessionIDFile != "" {
				return nil, ErrUnavailable
			}
			ids[personal.ID] = true
		}
	}
	if configuredProfile(config.OwnerSource) || configuredProfile(config.MemberSource) || config.ValidateSource != nil || config.CheckSourceSession != nil {
		if config.ValidateSource == nil || config.CheckSourceSession == nil || config.OwnerSource.DID != config.OwnerDID || config.MemberSource.DID != config.Member.DID || config.OwnerSource.Origin != config.OwnerData.Origin || config.MemberSource.Origin != config.Member.Origin {
			return nil, ErrUnavailable
		}
		ids := map[string]bool{config.OwnerData.ID: true, config.Membership.ID: true, config.Member.ID: true}
		for _, existing := range []Profile{config.OwnerPersonal, config.MemberPersonal} {
			if existing.ID != "" {
				ids[existing.ID] = true
			}
		}
		for _, source := range []Profile{config.OwnerSource, config.MemberSource} {
			if source.ID == "" || ids[source.ID] || source.Manager == nil || source.FallbackSessionIDFile != "" {
				return nil, ErrUnavailable
			}
			ids[source.ID] = true
		}
	}
	return &Browser{config: config, now: time.Now}, nil
}

func configuredProfile(p Profile) bool {
	return p.ID != "" || p.DID != "" || p.Origin != "" || p.Manager != nil || p.FallbackSessionIDFile != ""
}

func (b *Browser) Issue(ctx context.Context, profile, requestID, invitationToken, policyID, memberMode string) (string, error) {
	if b == nil || b.config.Store == nil || len(requestID) < 16 || len(requestID) > 256 || !validProfileInviteFields(profile, invitationToken, policyID, memberMode) {
		return "", ErrUnavailable
	}
	if selected, manager := b.profile(profile); selected.ID == "" || manager == nil {
		return "", ErrUnavailable
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", ErrUnavailable
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw)
	encoded, err := json.Marshal(ticketRecord{Version: 1, OwnerDID: b.config.OwnerDID, Profile: profile, InviteToken: invitationToken, PolicyID: policyID, MemberMode: memberMode, Expires: b.now().UTC().Add(ticketLifetime)})
	if err != nil || b.config.Store.CreateRecord(ctx, b.recordPrefix("ticket")+hash(ticket), encoded, b.now().UTC().Add(ticketLifetime)) != nil {
		return "", ErrUnavailable
	}
	return ticket, nil
}

func (b *Browser) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	if b == nil || r == nil || r.URL == nil || r.Host != host(b.config.BrokerOrigin) || r.URL.RawPath != "" || r.URL.Fragment != "" || len(r.URL.RawQuery) > 8192 {
		browserProblem(w, http.StatusBadRequest)
		return
	}
	if strings.HasPrefix(r.URL.Path, b.pathPrefix()+"/tickets/") && r.Method == http.MethodGet && r.URL.RawQuery == "" && !r.URL.ForceQuery {
		b.redeem(b.returnWriter(w), r)
		return
	}
	if (strings.HasPrefix(r.URL.Path, b.ownerCallbackPrefix()) || (b.config.Kind == "calendar" && strings.HasPrefix(r.URL.Path, "/oauth/calendar/callback/"))) && r.Method == http.MethodGet {
		b.callback(b.returnWriter(w), r)
		return
	}
	browserProblem(w, http.StatusNotFound)
}

func (b *Browser) returnWriter(w http.ResponseWriter) http.ResponseWriter {
	page, found := filesReturns[b.config.Kind]
	if !found {
		return w
	}
	return &returnOnProblem{ResponseWriter: w, target: b.config.ReturnURL + page.failed}
}

// secretText matches what can be a link, a ticket, a code or an account.
var secretText = regexp.MustCompile(`https?://\S+|did:\S+|[A-Za-z0-9_-]{20,}`)

// logFailure says why a sign-in of another app's files stopped. The member sees only that it
// failed, and the gateway keeps no log of these pages.
func (b *Browser) logFailure(step string, err error) {
	page, found := filesReturns[b.config.Kind]
	if !found {
		return
	}
	reason := "unexpected answer"
	if err != nil {
		reason = SafeReason(err)
	}
	slog.Warn(page.app+" sign-in failed", "step", step, "reason", reason)
}

// SafeReason writes an error for a log line, without links, codes or accounts.
func SafeReason(err error) string {
	reason := secretText.ReplaceAllString(err.Error(), "[removed]")
	return reason[:min(len(reason), 300)]
}

// returnOnProblem sends a member who refused the permission, or whose sign-in
// failed, back to Files instead of leaving them on an error page.
type returnOnProblem struct {
	http.ResponseWriter
	target   string
	returned bool
}

func (w *returnOnProblem) WriteHeader(status int) {
	if status < http.StatusBadRequest {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.returned = true
	w.Header().Del("Content-Type")
	w.Header().Set("Location", w.target)
	w.ResponseWriter.WriteHeader(http.StatusSeeOther)
}

func (w *returnOnProblem) Write(data []byte) (int, error) {
	if w.returned {
		return len(data), nil
	}
	return w.ResponseWriter.Write(data)
}

func (b *Browser) redeem(w http.ResponseWriter, r *http.Request) {
	ticket := strings.TrimPrefix(r.URL.Path, b.pathPrefix()+"/tickets/")
	if !validSecret(ticket) {
		browserProblem(w, http.StatusNotFound)
		return
	}
	encoded, err := b.config.Store.ConsumeRecord(r.Context(), b.recordPrefix("ticket")+hash(ticket))
	var record ticketRecord
	if err != nil || decodeCanonical(encoded, &record) != nil || !validTicketRecord(record) || !record.Expires.After(b.now().UTC()) || record.OwnerDID != "" && record.OwnerDID != b.config.OwnerDID || !configuredProfile(b.config.Member) && record.OwnerDID != b.config.OwnerDID {
		browserProblem(w, http.StatusGone)
		return
	}
	profile, manager := b.profile(record.Profile)
	if manager == nil {
		browserProblem(w, http.StatusGone)
		return
	}
	nonceRaw := make([]byte, 32)
	if _, err := rand.Read(nonceRaw); err != nil {
		browserProblem(w, http.StatusServiceUnavailable)
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
	var started oauthclient.StartResult
	if record.Profile == "member-calendar" && record.MemberMode == "consent" {
		started, err = b.config.Consent.StartForPolicy(r.Context(), record.PolicyID, record.InviteToken, nonce)
	} else if record.MemberMode == ModeChanges {
		changes, ok := manager.(changeManager)
		if !ok {
			browserProblem(w, http.StatusGone)
			return
		}
		started, err = changes.StartWithDropbatChanges(r.Context())
	} else {
		started, err = manager.StartDetailed(r.Context())
	}
	authorizationOrigin := profile.Origin
	if validOrigin(started.Issuer, b.config.AllowHTTP) {
		// Some hosts, such as Bluesky's, sign members in at a separate address that
		// their PDS names. The manager checked that address and its sign-in page.
		authorizationOrigin = started.Issuer
	}
	if err != nil || !validOAuthState(started.State) || !sameOriginURL(started.AuthorizationURL, authorizationOrigin) {
		b.logFailure("start", err)
		browserProblem(w, http.StatusServiceUnavailable)
		return
	}
	flow := flowRecord{Version: 1, Profile: record.Profile, State: started.State, NonceHash: hash(nonce), Status: "started", InviteToken: record.InviteToken, PolicyID: record.PolicyID, MemberMode: record.MemberMode, Expires: b.now().UTC().Add(callbackLifetime)}
	if started.SharedApp {
		flow.OwnerDID, flow.ProfileID = b.config.OwnerDID, profile.ID
	}
	flowBytes, err := json.Marshal(flow)
	if err != nil || b.config.Store.CreateRecord(r.Context(), b.recordPrefix("flow")+hash(started.State), flowBytes, time.Time{}) != nil {
		browserProblem(w, http.StatusServiceUnavailable)
		return
	}
	if flow.Profile != "member-calendar" || flow.MemberMode == "reauthorize" {
		if err := b.config.Store.CreateRecord(r.Context(), b.cleanupPrefix(profile.Profile, flow.shared())+hash(started.State), []byte(started.State), time.Time{}); err != nil {
			browserProblem(w, http.StatusServiceUnavailable)
			return
		}
	}
	cookieName := b.flowCookieName(flow)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: nonce, Path: "/", MaxAge: int(callbackLifetime / time.Second), Expires: flow.Expires, Secure: b.config.Secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, started.AuthorizationURL, http.StatusSeeOther)
}

func (b *Browser) callback(w http.ResponseWriter, r *http.Request) {
	profileID := strings.TrimPrefix(r.URL.Path, b.ownerCallbackPrefix())
	memberCallback := profileID == r.URL.Path
	if memberCallback {
		profileID = strings.TrimPrefix(r.URL.Path, "/oauth/calendar/callback/")
	}
	shared := !memberCallback && profileID == oauthclient.SharedCallbackID
	profile, manager := b.profileByID(profileID)
	memberProfile := profile.name == "member-calendar" || profile.name == "member-personal" || profile.name == "member-source"
	if !shared && (profile.name == "" || manager == nil || memberCallback != memberProfile) {
		browserProblem(w, http.StatusNotFound)
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !validCallback(values) {
		browserProblem(w, http.StatusBadRequest)
		return
	}
	state := values.Get("state")
	name := b.recordPrefix("flow") + hash(state)
	encoded, err := b.config.Store.GetRecord(r.Context(), name)
	var flow flowRecord
	if err != nil || decodeCanonical(encoded, &flow) != nil || !validFlowRecord(flow) || flow.Status == "expired" || flow.State != state || !flow.Expires.After(b.now().UTC()) || flow.shared() != shared {
		browserProblem(w, http.StatusForbidden)
		return
	}
	if shared {
		profile, manager = b.profile(flow.Profile)
	}
	if manager == nil || flow.Profile != profile.name || shared && (flow.OwnerDID != b.config.OwnerDID || flow.OwnerDID != profile.DID || flow.ProfileID != profile.ID) {
		browserProblem(w, http.StatusForbidden)
		return
	}
	memberCalendar := profile.name == "member-calendar"
	sessionID := flow.sessionID()
	cookieName := b.flowCookieName(flow)
	nonce, valid := oneCookie(r, cookieName)
	if !valid || subtle.ConstantTimeCompare([]byte(hash(nonce)), []byte(flow.NonceHash)) != 1 {
		browserProblem(w, http.StatusForbidden)
		return
	}
	callbackHash := hash(values.Encode())
	if flow.Status == "started" {
		old := encoded
		flow.Status, flow.CallbackHash = "finishing", callbackHash
		encoded, err = json.Marshal(flow)
		if err != nil {
			browserProblem(w, http.StatusServiceUnavailable)
			return
		}
		changed, swapErr := b.config.Store.CompareAndSwapRecord(r.Context(), name, old, encoded, time.Time{})
		if swapErr != nil || !changed {
			browserProblem(w, http.StatusConflict)
			return
		}
	} else if (flow.Status != "finishing" && flow.Status != "complete") || flow.CallbackHash != callbackHash {
		browserProblem(w, http.StatusConflict)
		return
	}
	if memberCalendar && flow.MemberMode == "consent" {
		if _, err := b.config.Consent.Accept(r.Context(), flow.InviteToken, nonce, values); err != nil {
			browserProblem(w, http.StatusBadRequest)
			return
		}
		if err := b.config.InstallMember(r.Context(), flow.InviteToken); err != nil {
			browserProblem(w, http.StatusServiceUnavailable)
			return
		}
	} else {
		session, err := b.resumeOrFinish(r.Context(), profile.Profile, manager, sessionID, values)
		if err != nil || session == nil || session.Data == nil || session.Data.AccountDID.String() != profile.DID || session.Data.SessionID != sessionID {
			b.logFailure("finish", err)
			oauthclient.ClearSessionSecrets(session)
			browserProblem(w, http.StatusBadRequest)
			return
		}
		oauthclient.ClearSessionSecrets(session)
		// Serialize promotion with late-callback cleanup of the same grant.
		b.commitMu.Lock()
		defer b.commitMu.Unlock()
		checkpointBytes, checkpointErr := b.config.Store.GetRecord(r.Context(), name)
		var checkpoint flowRecord
		if checkpointErr != nil || decodeCanonical(checkpointBytes, &checkpoint) != nil || !validFlowRecord(checkpoint) {
			browserProblem(w, http.StatusServiceUnavailable)
			return
		}
		expected := flow
		expected.Status = checkpoint.Status
		expectedBytes, _ := json.Marshal(expected)
		if !bytes.Equal(expectedBytes, checkpointBytes) || checkpoint.Status == "started" {
			browserProblem(w, http.StatusConflict)
			return
		}
		flow, encoded = checkpoint, checkpointBytes
		if flow.Status == "expired" || !flow.Expires.After(b.now().UTC()) {
			_ = b.retireUnpromoted(r.Context(), profile.Profile, manager, sessionID)
			browserProblem(w, http.StatusForbidden)
			return
		}
		if memberCalendar {
			if err := b.config.ReauthorizeMember(r.Context(), flow.InviteToken, sessionID); err != nil {
				// Accepted consent may have committed before its profile checkpoint failed.
				_ = b.retireUnpromoted(r.Context(), profile.Profile, manager, sessionID)
				browserProblem(w, http.StatusForbidden)
				return
			}
		} else {
			if profile.name == "owner-data" && b.config.PrepareOwner != nil {
				if err := b.config.PrepareOwner(r.Context(), sessionID); err != nil {
					b.logFailure("check", err)
					_ = b.retireUnpromoted(r.Context(), profile.Profile, manager, sessionID)
					browserProblem(w, http.StatusForbidden)
					return
				}
			}
			if profile.name == "owner-personal" || profile.name == "member-personal" {
				if err := b.config.ValidatePersonal(r.Context(), profile.name, sessionID); err != nil {
					_ = b.retireUnpromoted(r.Context(), profile.Profile, manager, sessionID)
					browserProblem(w, http.StatusForbidden)
					return
				}
			}
			if profile.name == "owner-source" || profile.name == "member-source" {
				if err := b.config.ValidateSource(r.Context(), profile.name, sessionID); err != nil {
					_ = b.retireUnpromoted(r.Context(), profile.Profile, manager, sessionID)
					browserProblem(w, http.StatusForbidden)
					return
				}
			}
			if err := calendarprofile.Promote(r.Context(), b.config.Store, profile.ID, sessionID); err != nil {
				browserProblem(w, http.StatusServiceUnavailable)
				return
			}
		}
	}
	if flow.Status != "complete" {
		old := encoded
		flow.Status = "complete"
		encoded, err = json.Marshal(flow)
		if err != nil {
			browserProblem(w, http.StatusServiceUnavailable)
			return
		}
		changed, swapErr := b.config.Store.CompareAndSwapRecord(r.Context(), name, old, encoded, time.Time{})
		if swapErr != nil || !changed {
			browserProblem(w, http.StatusServiceUnavailable)
			return
		}
	}
	if err != nil {
		browserProblem(w, http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, b.config.ReturnURL+filesReturns[b.config.Kind].done, http.StatusSeeOther)
}

func (b *Browser) retireUnpromoted(ctx context.Context, profile Profile, manager Manager, state string) error {
	for _, name := range calendarProfileNames {
		configured, manager := b.profile(name)
		if manager == nil || configured.DID != profile.DID {
			continue
		}
		protected, err := b.profileProtectsState(ctx, configured.Profile, state)
		if err != nil {
			return err
		}
		if protected {
			return nil
		}
	}
	if profile.DID == b.config.Member.DID {
		consent, ok := b.config.Consent.(interface {
			ProtectedSessionStates(context.Context) (map[string]bool, error)
		})
		if !ok {
			return ErrUnavailable
		}
		protected, err := consent.ProtectedSessionStates(ctx)
		if err != nil {
			return ErrUnavailable
		}
		if protected[state] {
			return nil
		}
	}
	retireCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := manager.RevokeAndDelete(retireCtx, state); err != nil && !errors.Is(err, authvault.ErrNotFound) {
		return ErrUnavailable
	}
	return nil
}

func (b *Browser) profileProtectsState(ctx context.Context, profile Profile, state string) (bool, error) {
	ref, err := calendarprofile.Read(ctx, b.config.Store, profile.ID)
	if err != nil && !errors.Is(err, authvault.ErrNotFound) {
		return false, ErrUnavailable
	}
	// A previous callback may have promoted the grant before its final checkpoint failed.
	if ref.Current == state || slices.Contains(ref.Retained, state) {
		return true, nil
	}
	if profile.FallbackSessionIDFile != "" {
		encoded, err := securefile.Read(profile.FallbackSessionIDFile, 256)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, ErrUnavailable
		}
		if err == nil {
			fallback := strings.TrimSuffix(string(encoded), "\n")
			if !validOAuthState(fallback) {
				return false, ErrUnavailable
			}
			if fallback == state {
				return true, nil
			}
		}
	}
	return false, nil
}

func (b *Browser) resumeOrFinish(ctx context.Context, profile Profile, manager Manager, state string, values url.Values) (*oauth.ClientSession, error) {
	did, err := syntax.ParseDID(profile.DID)
	if err != nil {
		return nil, ErrUnavailable
	}
	if data, err := b.config.Store.GetSession(ctx, did, state); err == nil {
		oauthclient.ClearSessionSecrets(&oauth.ClientSession{Data: data})
		personal := ""
		if profile.ID == b.config.OwnerPersonal.ID {
			personal = "owner-personal"
		} else if profile.ID == b.config.MemberPersonal.ID {
			personal = "member-personal"
		}
		if personal != "" && b.config.CheckPersonalSession(ctx, personal, state) != nil {
			return nil, ErrUnavailable
		}
		source := ""
		if profile.ID == b.config.OwnerSource.ID {
			source = "owner-source"
		} else if profile.ID == b.config.MemberSource.ID {
			source = "member-source"
		}
		if source != "" && b.config.CheckSourceSession(ctx, source, state) != nil {
			return nil, ErrUnavailable
		}
		return manager.Resume(ctx, state)
	}
	return manager.Finish(ctx, values)
}

type profile struct {
	name string
	Profile
}

func (b *Browser) profile(name string) (profile, Manager) {
	switch name {
	case "owner-data":
		return profile{name: name, Profile: b.config.OwnerData}, b.config.OwnerData.Manager
	case "owner-public":
		return profile{name: name, Profile: b.config.OwnerPublic}, b.config.OwnerPublic.Manager
	case "owner-membership":
		return profile{name: name, Profile: b.config.Membership}, b.config.Membership.Manager
	case "member-calendar":
		return profile{name: name, Profile: b.config.Member}, b.config.Member.Manager
	case "owner-personal":
		return profile{name: name, Profile: b.config.OwnerPersonal}, b.config.OwnerPersonal.Manager
	case "member-personal":
		return profile{name: name, Profile: b.config.MemberPersonal}, b.config.MemberPersonal.Manager
	case "owner-source":
		return profile{name: name, Profile: b.config.OwnerSource}, b.config.OwnerSource.Manager
	case "member-source":
		return profile{name: name, Profile: b.config.MemberSource}, b.config.MemberSource.Manager
	default:
		return profile{}, nil
	}
}

func (b *Browser) profileByID(id string) (profile, Manager) {
	for _, name := range calendarProfileNames {
		profile, manager := b.profile(name)
		if id != "" && profile.ID == id && manager != nil {
			return profile, manager
		}
	}
	return profile{}, nil
}

func validCallback(values url.Values) bool {
	if len(values) != 3 || len(values["state"]) != 1 || len(values["iss"]) != 1 || len(values["code"]) != 1 || !validOAuthState(values.Get("state")) || values.Get("iss") == "" || len(values.Get("iss")) > 2048 || values.Get("code") == "" || len(values.Get("code")) > 2048 {
		return false
	}
	return true
}

func decodeCanonical(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrUnavailable
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(data, canonical) {
		return ErrUnavailable
	}
	return nil
}

func oneCookie(r *http.Request, name string) (string, bool) {
	var value string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == name {
			value, count = cookie.Value, count+1
		}
	}
	return value, count == 1 && validSecret(value)
}

func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
}

func browserProblem(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "Calendar authorization unavailable.\n")
}

func validOrigin(value string, allowHTTP bool) bool {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Host != strings.ToLower(u.Host) {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return allowHTTP && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != ""
}

func validReturnURLFor(value, kind string) bool {
	return validReturnURLForHost(value, kind, false)
}

func validReturnURLForHost(value, kind string, allowFixtureHost bool) bool {
	u, err := url.Parse(value)
	if err != nil || len(value) > 1024 || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || strings.Contains(u.Path, "//") {
		return false
	}
	if u.Host != "comail.at" && u.Host != "inbox.comail.at" {
		if !allowFixtureHost || u.Port() != "" {
			return false
		}
		hostname := u.Hostname()
		if hostname == "" || net.ParseIP(hostname) != nil || !strings.Contains(hostname, ".") || strings.HasSuffix(hostname, ".") || hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") || strings.ToLower(hostname) != hostname {
			return false
		}
	}
	if _, found := filesReturns[kind]; found {
		kind = "files"
	}
	return u.Path == "/en/"+kind || u.Path == "/"+kind
}

func host(origin string) string {
	u, _ := url.Parse(origin)
	return u.Host
}

func sameOriginURL(value, origin string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Host != "" && u.User == nil && u.Fragment == "" && u.Opaque == "" && u.Scheme+"://"+u.Host == origin
}

func validSecret(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}

func validOAuthState(value string) bool {
	if len(value) < base64.RawURLEncoding.EncodedLen(16) || len(value) > base64.RawURLEncoding.EncodedLen(64) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) >= 16 && len(raw) <= 64 && base64.RawURLEncoding.EncodeToString(raw) == value
}

func validPolicyID(value string) bool {
	if value == "" || len(value) > 128 || value == "*" {
		return false
	}
	_, err := syntax.ParseRecordKey(value)
	return err == nil
}

var calendarProfileNames = [...]string{"owner-data", "owner-public", "owner-membership", "member-calendar", "owner-personal", "member-personal", "owner-source", "member-source"}

func validCalendarProfileName(name string) bool {
	return slices.Contains(calendarProfileNames[:], name)
}

func validProfileInviteFields(profile, inviteToken, policyID, memberMode string) bool {
	if !validCalendarProfileName(profile) {
		return false
	}
	if profile == "member-calendar" {
		return validSecret(inviteToken) && validPolicyID(policyID) && (memberMode == "consent" || memberMode == "reauthorize")
	}
	return inviteToken == "" && policyID == "" && (memberMode == "" || profile == "owner-data" && memberMode == ModeChanges)
}

func validTicketRecord(record ticketRecord) bool {
	return record.Version == 1 && validProfileInviteFields(record.Profile, record.InviteToken, record.PolicyID, record.MemberMode)
}

func validFlowRecord(record flowRecord) bool {
	if record.Version != 1 || !validOAuthState(record.State) || !validHashHex(record.NonceHash) || !record.Expires.After(time.Time{}) {
		return false
	}
	if (record.OwnerDID == "") != (record.ProfileID == "") || record.shared() && record.Profile != "owner-data" && record.Profile != "owner-public" {
		return false
	}
	switch record.Status {
	case "started":
		if record.CallbackHash != "" {
			return false
		}
	case "finishing", "complete":
		if !validHashHex(record.CallbackHash) {
			return false
		}
	case "expired":
		if record.CallbackHash != "" && !validHashHex(record.CallbackHash) {
			return false
		}
	default:
		return false
	}
	return validProfileInviteFields(record.Profile, record.InviteToken, record.PolicyID, record.MemberMode)
}

func validHashHex(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func oauthCookieName(kind, id string, secure bool) string {
	if !secure {
		return "comail-" + kind + "-oauth-test-" + id
	}
	return "__Host-comail-" + kind + "-oauth-" + id
}

func cookieName(profile string, secure bool) string {
	return oauthCookieName("calendar", profile, secure)
}

func ValidTicket(value string) bool { return validSecret(value) }

func hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (b *Browser) pathPrefix() string { return "/oauth/" + b.kind() }
func (b *Browser) ownerCallbackPrefix() string {
	if b.kind() == "calendar" {
		return b.pathPrefix() + "/owner/callback/"
	}
	return b.pathPrefix() + "/callback/"
}
func (b *Browser) recordPrefix(record string) string { return b.kind() + "-oauth-" + record + "/" }

// cleanupPrefix keeps the flows of the shared client apart: an older release
// cannot read them, and must not stop on them.
func (b *Browser) cleanupPrefix(profile Profile, shared bool) string {
	prefix := cleanupPrefix(profile)
	if shared {
		prefix = sharedCleanupPrefix(profile)
	}
	return strings.Replace(prefix, "calendar-oauth-cleanup/", b.recordPrefix("cleanup"), 1)
}

// flowCookieName names the member in the cookie of a shared flow, so that two
// accounts can sign in at the same time in one browser.
func (b *Browser) flowCookieName(flow flowRecord) string {
	if flow.shared() {
		return oauthCookieName(b.kind(), flow.ProfileID, b.config.Secure)
	}
	return b.cookieName(flow.Profile)
}
func (b *Browser) cookieName(name string) string {
	if b.kind() == "calendar" {
		return cookieName(name, b.config.Secure)
	}
	profile, _ := b.profile(name)
	return oauthCookieName(b.kind(), profile.ID, b.config.Secure)
}

func (b *Browser) kind() string {
	if b.config.Kind == "" {
		return "calendar"
	}
	return b.config.Kind
}
