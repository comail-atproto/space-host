// Package calendarinvite persists a private, pre-access consent handshake. A
// receipt is broker control state, not provider membership or canonical policy.
package calendarinvite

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
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

var (
	ErrInvalid        = errors.New("calendarinvite: invalid invitation")
	ErrExpired        = errors.New("calendarinvite: invitation or browser flow expired")
	ErrConflict       = errors.New("calendarinvite: invitation changed")
	ErrAuthentication = errors.New("calendarinvite: fresh calendar authorization required")
	ErrUnavailable    = errors.New("calendarinvite: consent state unavailable")
	ErrNotIssued      = errors.New("calendarinvite: invitation not issued")
)

// Config is an immutable offer prepared by an authenticated owner. Callers must
// revalidate PolicyID and current ownership before changing provider membership.
// Owner authorization and provider grants are not performed by this component.
type Config struct {
	SpaceURI, MemberDID, MemberOrigin, Role, PolicyID string
	ExpiresAt                                         time.Time
	AllowHTTP                                         bool
}
type Invitation struct{ Token string }

func (i Invitation) String() string   { return "calendarinvite.Invitation(redacted)" }
func (i Invitation) GoString() string { return i.String() }

// Acceptance records a completed consent at AcceptedAt. It proves neither that
// the OAuth grant is still live nor that provider membership has been installed.
type Acceptance struct {
	SpaceURI, MemberDID, Role, PolicyID string
	AcceptedAt                          time.Time
}

func (a Acceptance) String() string   { return "calendarinvite.Acceptance(redacted)" }
func (a Acceptance) GoString() string { return a.String() }

type recordStore interface {
	CreateRecord(context.Context, string, []byte, time.Time) error
	GetRecord(context.Context, string) ([]byte, error)
	CompareAndSwapRecord(context.Context, string, []byte, []byte, time.Time) (bool, error)
}
type oauthRuntime interface {
	StartDetailed(context.Context) (oauthclient.StartResult, error)
	Finish(context.Context, url.Values) (*oauth.ClientSession, error)
	Resume(context.Context, string) (*oauth.ClientSession, error)
	ClientMetadata() oauth.ClientMetadata
}

// Coordinator binds one owner-prepared offer to an exact member OAuth runtime.
type Coordinator struct {
	config      Config
	store       recordStore
	oauth       oauthRuntime
	now         func() time.Time
	cleanupMu   sync.Mutex
	cleanupNext int
}
type invitationRecord struct {
	Version          int       `json:"version"`
	Config           Config    `json:"config"`
	Status           string    `json:"status"`
	State            string    `json:"state,omitempty"`
	AuthState        string    `json:"authState,omitempty"`
	RetainedAuth     []string  `json:"retainedAuth,omitempty"`
	ExpiredAuth      []string  `json:"expiredAuth,omitempty"`
	Challenge        string    `json:"challenge,omitempty"`
	AuthorizationURL string    `json:"authorizationUrl,omitempty"`
	FlowExpiresAt    time.Time `json:"flowExpiresAt,omitempty"`
	CallbackHash     string    `json:"callbackHash,omitempty"`
	AcceptedAt       time.Time `json:"acceptedAt,omitempty"`
}

// New uses a calendar-only vault shared with manager. Browser callers must keep
// a fresh, random 32-byte nonce private and supply it to Start and Accept.
func New(config Config, store *authvault.Store, manager *oauthclient.Manager) (*Coordinator, error) {
	if store == nil || manager == nil {
		return nil, ErrInvalid
	}
	return newCoordinator(config, store, manager)
}
func newCoordinator(config Config, store recordStore, runtime oauthRuntime) (*Coordinator, error) {
	authority, err := calendar.ParseSpaceURI(config.SpaceURI)
	if err != nil || config.MemberDID == authority || store == nil || runtime == nil || len(config.SpaceURI) > 512 || len(config.MemberDID) > 256 || len(config.PolicyID) > 128 {
		return nil, ErrInvalid
	}
	if _, err := syntax.ParseDID(config.MemberDID); err != nil {
		return nil, ErrInvalid
	}
	if config.PolicyID != "" {
		if _, err := syntax.ParseRecordKey(config.PolicyID); err != nil || config.PolicyID == "*" {
			return nil, ErrInvalid
		}
	}
	if config.Role != "editor" && config.Role != "viewer" || config.ExpiresAt.IsZero() || !validOrigin(config.MemberOrigin, config.AllowHTTP) {
		return nil, ErrInvalid
	}
	parts := strings.Split(config.SpaceURI, "/")
	if oauthclient.ValidateCalendarGrant(strings.Fields(runtime.ClientMetadata().Scope), authority, parts[len(parts)-1], false) != nil {
		return nil, ErrInvalid
	}
	config.ExpiresAt = config.ExpiresAt.UTC()
	return &Coordinator{config: config, store: store, oauth: runtime, now: time.Now}, nil
}
func validOrigin(raw string, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 512 || u.Host == "" || u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ToLower(u.Host) != u.Host {
		return false
	}
	if u.Scheme == "https" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil && (!strings.Contains(u.Hostname(), ".") || u.Hostname() == "localhost") {
			return false
		}
		return u.Port() != "443" && (ip == nil || ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback())
	}
	ip := net.ParseIP(u.Hostname())
	return allowHTTP && u.Scheme == "http" && u.Port() != "" && ip != nil && ip.IsLoopback()
}
func secretBytes(encoded string) ([]byte, error) {
	if len(encoded) != base64.RawURLEncoding.EncodedLen(32) {
		return nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, ErrInvalid
	}
	return raw, nil
}
func recordName(token string) (string, error) {
	raw, err := secretBytes(token)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "calendar-invitation/" + hex.EncodeToString(sum[:]), nil
}
func browserChallenge(nonce string) (string, error) {
	raw, err := secretBytes(nonce)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func (c *Coordinator) Create(ctx context.Context) (Invitation, error) {
	now := c.now().UTC()
	if !c.config.ExpiresAt.After(now) || c.config.ExpiresAt.After(now.Add(7*24*time.Hour)) {
		return Invitation{}, ErrExpired
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Invitation{}, ErrUnavailable
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	name, _ := recordName(token)
	value, _ := json.Marshal(invitationRecord{Version: 1, Config: c.config, Status: "pending"})
	if err := c.store.CreateRecord(ctx, name, value, time.Time{}); err != nil {
		return Invitation{}, ErrUnavailable
	}
	return Invitation{Token: token}, nil
}
func (c *Coordinator) load(ctx context.Context, token string) (string, []byte, invitationRecord, error) {
	name, err := recordName(token)
	if err != nil {
		return "", nil, invitationRecord{}, err
	}
	encoded, err := c.store.GetRecord(ctx, name)
	if err != nil {
		return "", nil, invitationRecord{}, ErrUnavailable
	}
	var record invitationRecord
	if len(encoded) > 8192 || json.Unmarshal(encoded, &record) != nil || record.Version != 1 || !sameOffer(record.Config, c.config) {
		return "", nil, record, ErrInvalid
	}
	if record.Config.PolicyID == "" || record.Config.PolicyID == "*" {
		return "", nil, record, ErrInvalid
	}
	if _, err := syntax.ParseRecordKey(record.Config.PolicyID); err != nil {
		return "", nil, record, ErrInvalid
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(encoded, canonical) || !c.validRecord(record) {
		return "", nil, record, ErrInvalid
	}
	return name, encoded, record, nil
}

func sameOffer(left, right Config) bool {
	left.PolicyID, right.PolicyID = "", ""
	return left == right
}
func (c *Coordinator) validRecord(r invitationRecord) bool {
	if len(r.ExpiredAuth) > 32 {
		return false
	}
	seenExpired := make(map[string]bool)
	for _, state := range r.ExpiredAuth {
		if !validOAuthState(state) || seenExpired[state] || state == r.State || state == r.AuthState {
			return false
		}
		seenExpired[state] = true
	}
	for _, state := range r.RetainedAuth {
		if seenExpired[state] {
			return false
		}
	}
	if r.Status == "pending" {
		return r.State == "" && r.AuthState == "" && len(r.RetainedAuth) == 0 && r.Challenge == "" && r.AuthorizationURL == "" && r.FlowExpiresAt.IsZero() && r.CallbackHash == "" && r.AcceptedAt.IsZero()
	}
	if r.Status != "authorizing" && r.Status != "finishing" && r.Status != "accepted" {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(r.State)
	if err != nil || len(raw) < 16 || len(raw) > 64 || base64.RawURLEncoding.EncodeToString(raw) != r.State || !validHash(r.Challenge) || !c.validAuthorizationURL(r.AuthorizationURL) || r.FlowExpiresAt.IsZero() || r.FlowExpiresAt.After(c.config.ExpiresAt) {
		return false
	}
	if r.Status == "authorizing" {
		return r.AuthState == "" && len(r.RetainedAuth) == 0 && r.CallbackHash == "" && r.AcceptedAt.IsZero()
	}
	if !validHash(r.CallbackHash) {
		return false
	}
	if r.Status == "finishing" {
		return r.AuthState == "" && len(r.RetainedAuth) == 0 && r.AcceptedAt.IsZero()
	}
	if !r.AcceptedAt.IsZero() && r.AcceptedAt.Before(r.FlowExpiresAt) {
		current := r.AuthState
		if current == "" {
			current = r.State
		}
		if !validOAuthState(current) || len(r.RetainedAuth) > 32 {
			return false
		}
		seen := map[string]bool{current: true}
		for _, state := range r.RetainedAuth {
			if !validOAuthState(state) || seen[state] {
				return false
			}
			seen[state] = true
		}
		return true
	}
	return false
}

func validOAuthState(value string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) >= 16 && len(raw) <= 64 && base64.RawURLEncoding.EncodeToString(raw) == value
}
func validHash(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}
func (c *Coordinator) validAuthorizationURL(raw string) bool {
	if len(raw) > 4096 {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.User == nil && u.Fragment == "" && u.Opaque == "" && u.Path != "" && u.Scheme+"://"+u.Host == c.config.MemberOrigin
}
func (c *Coordinator) swap(ctx context.Context, name string, old []byte, next invitationRecord) ([]byte, error) {
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded) > 8192 || !c.validRecord(next) {
		return nil, ErrInvalid
	}
	swapped, err := c.store.CompareAndSwapRecord(ctx, name, old, encoded, time.Time{})
	if err != nil {
		return nil, ErrUnavailable
	}
	if !swapped {
		return nil, ErrConflict
	}
	return encoded, nil
}
func (c *Coordinator) Start(ctx context.Context, token, nonce string) (oauthclient.StartResult, error) {
	challenge, err := browserChallenge(nonce)
	if err != nil {
		return oauthclient.StartResult{}, err
	}
	name, encoded, record, err := c.load(ctx, token)
	if err != nil {
		return oauthclient.StartResult{}, err
	}
	if record.Config.PolicyID != c.config.PolicyID {
		return oauthclient.StartResult{}, ErrInvalid
	}
	now := c.now().UTC()
	if !c.config.ExpiresAt.After(now) {
		_ = c.RetireExpired(ctx, token)
		return oauthclient.StartResult{}, ErrExpired
	}
	if len(record.ExpiredAuth) != 0 || (record.Status != "accepted" && !record.FlowExpiresAt.IsZero() && !record.FlowExpiresAt.After(now)) {
		if err := c.RetireExpired(ctx, token); err != nil {
			return oauthclient.StartResult{}, err
		}
		name, encoded, record, err = c.load(ctx, token)
		if err != nil {
			return oauthclient.StartResult{}, err
		}
	}
	if record.Status == "authorizing" && record.FlowExpiresAt.After(now) {
		if subtle.ConstantTimeCompare([]byte(record.Challenge), []byte(challenge)) != 1 {
			return oauthclient.StartResult{}, ErrConflict
		}
		return oauthclient.StartResult{AuthorizationURL: record.AuthorizationURL, State: record.State}, nil
	}
	if record.Status != "pending" && record.Status != "authorizing" {
		return oauthclient.StartResult{}, ErrConflict
	}
	if len(record.ExpiredAuth) >= 32 {
		return oauthclient.StartResult{}, ErrUnavailable
	}
	now = c.now().UTC()
	if !c.config.ExpiresAt.After(now) {
		return oauthclient.StartResult{}, ErrExpired
	}
	started, err := c.oauth.StartDetailed(ctx)
	if err != nil {
		return oauthclient.StartResult{}, ErrAuthentication
	}
	if !validOAuthState(started.State) {
		return oauthclient.StartResult{}, ErrAuthentication
	}
	for _, expired := range record.ExpiredAuth {
		if started.State == expired {
			return oauthclient.StartResult{}, ErrAuthentication
		}
	}
	record.Status, record.State, record.Challenge, record.AuthorizationURL = "authorizing", started.State, challenge, started.AuthorizationURL
	record.FlowExpiresAt = now.Add(15 * time.Minute)
	if record.FlowExpiresAt.After(c.config.ExpiresAt) {
		record.FlowExpiresAt = c.config.ExpiresAt
	}
	if _, err := c.swap(ctx, name, encoded, record); err != nil {
		return oauthclient.StartResult{}, err
	}
	return started, nil
}

// Accept claims one fresh callback before exchanging its code. After a crash,
// only that callback and browser nonce may recover its exact encrypted session.
// Accepted retries return the historical receipt without repeating OAuth.
func (c *Coordinator) Accept(ctx context.Context, token, nonce string, callback url.Values) (Acceptance, error) {
	challenge, err := browserChallenge(nonce)
	if err != nil {
		return Acceptance{}, err
	}
	name, encoded, record, err := c.load(ctx, token)
	if err != nil {
		return Acceptance{}, err
	}
	if len(callback) != 3 || len(callback["state"]) != 1 || len(callback["iss"]) != 1 || len(callback["code"]) != 1 || callback.Get("state") != record.State || callback.Get("iss") != c.config.MemberOrigin || callback.Get("code") == "" || len(callback.Get("code")) > 2048 || subtle.ConstantTimeCompare([]byte(record.Challenge), []byte(challenge)) != 1 {
		return Acceptance{}, ErrAuthentication
	}
	hash := sha256.Sum256([]byte(callback.Encode()))
	callbackHash := hex.EncodeToString(hash[:])
	if record.Status == "accepted" {
		if record.CallbackHash != callbackHash {
			return Acceptance{}, ErrAuthentication
		}
		if err := c.saveAcceptedInvitation(ctx, token); err != nil {
			return Acceptance{}, err
		}
		return receipt(record), nil
	}
	now := c.now().UTC()
	if !record.FlowExpiresAt.After(now) || !c.config.ExpiresAt.After(now) {
		_ = c.RetireExpired(ctx, token)
		return Acceptance{}, ErrExpired
	}
	var session *oauth.ClientSession
	if record.Status == "authorizing" {
		record.Status, record.CallbackHash = "finishing", callbackHash
		encoded, err = c.swap(ctx, name, encoded, record)
		if err != nil {
			return Acceptance{}, err
		}
		session, err = c.oauth.Finish(ctx, callback)
	} else if record.Status == "finishing" && record.CallbackHash == callbackHash {
		session, err = c.oauth.Resume(ctx, record.State)
	} else {
		return Acceptance{}, ErrAuthentication
	}
	defer oauthclient.ClearSessionSecrets(session)
	if !record.FlowExpiresAt.After(c.now().UTC()) || !c.config.ExpiresAt.After(c.now().UTC()) {
		_ = c.RetireExpired(ctx, token)
		return Acceptance{}, ErrExpired
	}
	if err != nil || !c.validSession(record, session) {
		return Acceptance{}, ErrAuthentication
	}
	record.Status, record.AcceptedAt, record.AuthState = "accepted", c.now().UTC(), record.State
	if !record.AcceptedAt.Before(record.FlowExpiresAt) {
		_ = c.RetireExpired(ctx, token)
		return Acceptance{}, ErrExpired
	}
	if _, err := c.swap(ctx, name, encoded, record); err != nil {
		_ = c.RetireExpired(ctx, token)
		return Acceptance{}, err
	}
	if err := c.saveAcceptedInvitation(ctx, token); err != nil {
		return Acceptance{}, err
	}
	return receipt(record), nil
}
func (c *Coordinator) validSession(record invitationRecord, session *oauth.ClientSession) bool {
	if session == nil || session.Data == nil {
		return false
	}
	data := session.Data
	authority, _ := calendar.ParseSpaceURI(c.config.SpaceURI)
	parts := strings.Split(c.config.SpaceURI, "/")
	return data.AccessToken != "" && data.AccountDID.String() == c.config.MemberDID && data.HostURL == c.config.MemberOrigin && data.SessionID == record.State && oauthclient.ValidateCalendarGrant(data.Scopes, authority, parts[len(parts)-1], false) == nil
}
func receipt(record invitationRecord) Acceptance {
	return Acceptance{SpaceURI: record.Config.SpaceURI, MemberDID: record.Config.MemberDID, Role: record.Config.Role, PolicyID: record.Config.PolicyID, AcceptedAt: record.AcceptedAt}
}
