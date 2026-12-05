package calendarinvite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

// Offer returns a copy of the owner-prepared configuration, without OAuth data.
func (c *Coordinator) Offer() Config { return c.config }

// ExistingInvitationForPolicy returns only the offer bound to the supplied
// current canonical policy. A previous policy's token cannot be reused.
func (c *Coordinator) ExistingInvitationForPolicy(ctx context.Context, policyID string) (Invitation, error) {
	bound, err := c.forPolicy(policyID)
	if err != nil {
		return Invitation{}, err
	}
	return bound.ExistingInvitation(ctx)
}

// StartForPolicy permits authorization only for the exact canonical policy
// that was offered. Admission may publish a later policy, so this equality is
// intentionally limited to beginning a new consent flow.
func (c *Coordinator) StartForPolicy(ctx context.Context, policyID, token, nonce string) (oauthclient.StartResult, error) {
	bound, err := c.forPolicy(policyID)
	if err != nil {
		return oauthclient.StartResult{}, err
	}
	return bound.Start(ctx, token, nonce)
}

type acceptedInvitationRecord struct {
	Version int    `json:"version"`
	Token   string `json:"token"`
}

func (c *Coordinator) acceptedName() (string, error) {
	config := c.config
	config.PolicyID = ""
	binding, err := json.Marshal(struct {
		Config   Config
		ClientID string
	}{config, c.oauth.ClientMetadata().ClientID})
	if err != nil {
		return "", ErrInvalid
	}
	hash := sha256.Sum256(binding)
	return "calendar-accepted/" + hex.EncodeToString(hash[:]), nil
}

func (c *Coordinator) saveAcceptedInvitation(ctx context.Context, token string) error {
	name, err := c.acceptedName()
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 4; attempt++ {
		_, _, accepted, loadErr := c.load(ctx, token)
		if loadErr != nil || accepted.Status != "accepted" {
			return ErrConflict
		}
		encoded, _ := json.Marshal(acceptedInvitationRecord{Version: 1, Token: token})
		stored, getErr := c.store.GetRecord(ctx, name)
		if errors.Is(getErr, authvault.ErrNotFound) {
			if createErr := c.store.CreateRecord(ctx, name, encoded, time.Time{}); createErr == nil || errors.Is(createErr, authvault.ErrAlreadyExists) {
				continue
			} else {
				return ErrUnavailable
			}
		}
		if getErr != nil {
			return ErrUnavailable
		}
		var record acceptedInvitationRecord
		if json.Unmarshal(stored, &record) != nil || record.Version != 1 || !secretMatches(record.Token) {
			return ErrInvalid
		}
		canonical, _ := json.Marshal(record)
		if !bytes.Equal(stored, canonical) {
			return ErrInvalid
		}
		if record.Token == token {
			return nil
		}
		next, _ := json.Marshal(acceptedInvitationRecord{Version: 1, Token: token})
		changed, swapErr := c.store.CompareAndSwapRecord(ctx, name, stored, next, time.Time{})
		if swapErr != nil {
			return ErrUnavailable
		}
		if changed {
			return nil
		}
	}
	return ErrConflict
}

// ExistingAcceptedInvitation returns the durable accepted consent handle
// independently of the current canonical policy. The caller must still check
// current policy membership and provider ACL before authorizing any operation.
func (c *Coordinator) ExistingAcceptedInvitation(ctx context.Context) (Invitation, error) {
	if c == nil {
		return Invitation{}, ErrInvalid
	}
	name, err := c.acceptedName()
	if err != nil {
		return Invitation{}, err
	}
	encoded, err := c.store.GetRecord(ctx, name)
	if errors.Is(err, authvault.ErrNotFound) {
		return Invitation{}, ErrNotIssued
	}
	var record acceptedInvitationRecord
	if err != nil || json.Unmarshal(encoded, &record) != nil || record.Version != 1 {
		return Invitation{}, ErrUnavailable
	}
	canonical, _ := json.Marshal(record)
	if !bytes.Equal(encoded, canonical) {
		return Invitation{}, ErrInvalid
	}
	if _, err := secretBytes(record.Token); err != nil {
		return Invitation{}, ErrInvalid
	}
	_, _, invitation, err := c.load(ctx, record.Token)
	if err != nil || invitation.Status != "accepted" {
		return Invitation{}, ErrUnavailable
	}
	return Invitation{Token: record.Token}, nil
}

func secretMatches(value string) bool {
	_, err := secretBytes(value)
	return err == nil
}

// CreateOnceForPolicy persists one offer for the owner policy current at the
// time of the explicit share action.
func (c *Coordinator) CreateOnceForPolicy(ctx context.Context, policyID string) (Invitation, error) {
	bound, err := c.forPolicy(policyID)
	if err != nil {
		return Invitation{}, err
	}
	return bound.CreateOnce(ctx)
}

func (c *Coordinator) forPolicy(policyID string) (*Coordinator, error) {
	if c == nil || policyID == "" || len(policyID) > 128 {
		return nil, ErrInvalid
	}
	if _, err := syntax.ParseRecordKey(policyID); err != nil || policyID == "*" {
		return nil, ErrInvalid
	}
	config := c.config
	config.PolicyID = policyID
	bound, err := newCoordinator(config, c.store, c.oauth)
	if err != nil {
		return nil, err
	}
	bound.now = c.now
	return bound, nil
}

type issuedRecord struct {
	Version  int    `json:"version"`
	Config   Config `json:"config"`
	ClientID string `json:"clientId"`
	Token    string `json:"token"`
}

func (c *Coordinator) issueName() (string, error) {
	clientID := c.oauth.ClientMetadata().ClientID
	if clientID == "" || len(clientID) > 1024 {
		return "", ErrInvalid
	}
	binding, err := json.Marshal(struct {
		Config   Config
		ClientID string
	}{c.config, clientID})
	if err != nil {
		return "", ErrInvalid
	}
	hash := sha256.Sum256(binding)
	return "calendar-issued/" + hex.EncodeToString(hash[:]), nil
}
func (c *Coordinator) issued(ctx context.Context) (Invitation, error) {
	name, err := c.issueName()
	if err != nil {
		return Invitation{}, err
	}
	data, err := c.store.GetRecord(ctx, name)
	if errors.Is(err, authvault.ErrNotFound) {
		return Invitation{}, ErrNotIssued
	}
	if err != nil {
		return Invitation{}, ErrUnavailable
	}
	var record issuedRecord
	if len(data) > 4096 || json.Unmarshal(data, &record) != nil || record.Version != 1 || record.Config != c.config || record.ClientID != c.oauth.ClientMetadata().ClientID {
		return Invitation{}, ErrInvalid
	}
	canonical, _ := json.Marshal(record)
	if !bytes.Equal(data, canonical) {
		return Invitation{}, ErrInvalid
	}
	if _, err := secretBytes(record.Token); err != nil {
		return Invitation{}, ErrInvalid
	}
	return Invitation{Token: record.Token}, nil
}

// ExistingInvitation restores a previously issued link without creating one.
// A partially persisted issue requires an authenticated CreateOnce retry.
func (c *Coordinator) ExistingInvitation(ctx context.Context) (Invitation, error) {
	invitation, err := c.issued(ctx)
	if err != nil {
		return Invitation{}, err
	}
	if _, _, _, err := c.load(ctx, invitation.Token); err != nil {
		return Invitation{}, err
	}
	return invitation, nil
}

// CreateOnce requires an owner-authorized caller, just like Create. One exact
// offer/profile gets one random link. Persisting the link first lets retries
// finish a missing consent record without generating a second active offer.
// Keep the encrypted link/consent handles until OAuth retirement is confirmed;
// invitation expiry prevents admission but does not revoke OAuth tokens.
func (c *Coordinator) CreateOnce(ctx context.Context) (Invitation, error) {
	now := c.now().UTC()
	if !c.config.ExpiresAt.After(now) || c.config.ExpiresAt.After(now.Add(7*24*time.Hour)) {
		return Invitation{}, ErrExpired
	}
	invitation, err := c.issued(ctx)
	if errors.Is(err, ErrNotIssued) {
		name, err := c.issueName()
		if err != nil {
			return Invitation{}, err
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return Invitation{}, ErrUnavailable
		}
		record := issuedRecord{Version: 1, Config: c.config, ClientID: c.oauth.ClientMetadata().ClientID, Token: base64.RawURLEncoding.EncodeToString(raw)}
		encoded, _ := json.Marshal(record)
		if err := c.store.CreateRecord(ctx, name, encoded, time.Time{}); err != nil && !errors.Is(err, authvault.ErrAlreadyExists) {
			return Invitation{}, ErrUnavailable
		}
		invitation, err = c.issued(ctx)
		if err != nil {
			return Invitation{}, err
		}
	} else if err != nil {
		return Invitation{}, err
	}
	name, _ := recordName(invitation.Token)
	encoded, _ := json.Marshal(invitationRecord{Version: 1, Config: c.config, Status: "pending"})
	if err := c.store.CreateRecord(ctx, name, encoded, time.Time{}); err != nil && !errors.Is(err, authvault.ErrAlreadyExists) {
		return Invitation{}, ErrUnavailable
	}
	if _, _, _, err := c.load(ctx, invitation.Token); err != nil {
		return Invitation{}, err
	}
	return invitation, nil
}
