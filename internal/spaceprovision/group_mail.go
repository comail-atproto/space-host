package spaceprovision

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
)

// VerifyGroupMailbox checks an existing private mail space selected by its
// administrator. The group host owns role assignments and space creation.
func (c *Client) VerifyGroupMailbox(ctx context.Context) error {
	if c.spaceType != mailbox.MailboxSpaceType {
		return repository.ErrTarget
	}
	return c.verifyConfig(ctx, IsPrivateGroupMailPolicy)
}

func IsPrivateGroupMailPolicy(raw []byte) bool {
	var policy struct {
		Type       string          `json:"$type"`
		PublicRead json.RawMessage `json:"publicRead"`
		Unlisted   bool            `json:"unlisted"`
		Grants     []struct {
			Role        string   `json:"role"`
			Read        bool     `json:"read"`
			Write       bool     `json:"write"`
			Permissions []string `json:"permissions"`
		} `json:"grants"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || policy.Type != "org.atgrp.policy" || (len(policy.PublicRead) > 0 && string(policy.PublicRead) != "false") || len(policy.Grants) == 0 || len(policy.Grants) > 100 {
		return false
	}
	roles := make(map[string]bool, len(policy.Grants))
	for _, g := range policy.Grants {
		if _, err := syntax.ParseRecordKey(g.Role); err != nil || g.Role == "*" || roles[g.Role] {
			return false
		}
		roles[g.Role] = true
	}
	return true
}
