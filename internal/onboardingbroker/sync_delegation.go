package onboardingbroker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
)

// grantID names one sign-in without exposing its session handle. It stays the
// same across token refreshes and changes when the member signs in again.
func grantID(sessionID string) string {
	sum := sha256.Sum256([]byte("comail-sync-grant:" + sessionID))
	return hex.EncodeToString(sum[:])
}

// SyncReady reports whether the member is signed in. A disconnected mailbox
// must leave the sync service's list.
func (source *OfficialCredentialSource) SyncReady(ctx context.Context) (bool, error) {
	_, err := ReadySessionID(ctx, source.store, source.account)
	if errors.Is(err, oauthclient.ErrReauthorizationRequired) || errors.Is(err, repository.ErrUnauthorized) {
		return false, nil
	}
	return err == nil, err
}

// LendDelegation passes one fresh, single-use read delegation for this exact
// mailbox Space to lend. The OAuth session never leaves the broker. The member
// lease stays held until lend returns.
func (source *OfficialCredentialSource) LendDelegation(ctx context.Context, exclude []string, lend func(grant, token string) error) error {
	if err := source.rateLimited(); err != nil {
		return err
	}
	release, err := source.acquireLease(ctx)
	if err != nil {
		return err
	}
	defer release()
	sessionID, err := ReadySessionID(ctx, source.store, source.account)
	if err != nil {
		return err
	}
	grant := grantID(sessionID)
	if slices.Contains(exclude, grant) {
		return authorityv3.ErrNoSyncGrant
	}
	member, err := source.runtime.ResumeMember(ctx, sessionID)
	if err != nil {
		return err
	}
	defer member.Close()
	return member.WithDelegation(ctx, func(token string) error {
		// The member may have disconnected or signed in again during the request.
		if current, err := ReadySessionID(ctx, source.store, source.account); err != nil {
			return err
		} else if current != sessionID {
			return authorityv3.ErrNoSyncGrant
		}
		return lend(grant, token)
	})
}

var _ authorityv3.SyncSource = (*OfficialCredentialSource)(nil)
