package officialspaces

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

const GroupMailboxEpoch = "atgrp-inbox-mailbox-v1"
const groupPolicyCollection = "com.atproto.space.policy"
const groupLabelCollection = "com.atproto.label.record"

// Group mailbox snapshots have a group-authored policy and moderation records.
// Keep them in the signed record set until the whole export has been verified.
func groupMailRecords(target Target, records []SourceRecord, values []SourceAuthenticatedRecord) ([]SourceRecord, error) {
	if len(records) != len(values) {
		return nil, ErrSnapshotVerification
	}
	var policy bool
	result := make([]SourceRecord, 0, len(records))
	for i, r := range records {
		switch r.Collection {
		case groupPolicyCollection:
			var record struct {
				Type   string `json:"$type"`
				Policy json.RawMessage
			}
			if policy || r.RKey != "self" || json.Unmarshal(values[i].Value, &record) != nil || record.Type != groupPolicyCollection || !spaceprovision.IsPrivateGroupMailPolicy(record.Policy) {
				return nil, ErrSnapshotVerification
			}
			policy = true
		case groupLabelCollection:
			var label struct {
				Type               string `json:"$type"`
				URI, Val, CTS, Exp string
			}
			if json.Unmarshal(values[i].Value, &label) != nil || label.Type != groupLabelCollection || label.URI == "" || label.Val == "" {
				return nil, ErrSnapshotVerification
			}
			if _, err := syntax.ParseDatetime(label.CTS); err != nil {
				return nil, ErrSnapshotVerification
			}
			if label.Exp != "" {
				exp, err := time.Parse(time.RFC3339Nano, label.Exp)
				if err != nil {
					return nil, ErrSnapshotVerification
				}
				if !exp.After(time.Now()) {
					continue
				}
			}
			// Summaries and changes in other records can contain the same private
			// data. Refuse the complete view until the group's removal is resolved.
			if label.Val == "!takedown" && (label.URI == target.RepoDID || strings.HasPrefix(label.URI, wireSpaceURI(target)+"/"+target.RepoDID+"/")) {
				return nil, repository.ErrUnauthorized
			}
		default:
			result = append(result, r)
		}
	}
	if !policy {
		return nil, ErrSnapshotVerification
	}
	return result, nil
}

func (c *Client) verifyGroupMailPolicy(ctx context.Context, doer ScopedDoer) error {
	prefix := "at://" + c.target.RepoDID + "/space/email.atmos.mailbox/"
	key, ok := strings.CutPrefix(c.target.SpaceURI, prefix)
	if !ok {
		return repository.ErrTarget
	}
	verifier, err := spaceprovision.New(spaceprovision.Config{DID: c.target.RepoDID, Origin: c.target.Origin, SpaceKey: key, AllowHTTP: strings.HasPrefix(c.origin, "http://")}, doer)
	if err != nil {
		return err
	}
	return verifier.VerifyGroupMailbox(ctx)
}

// Remove group metadata from the mailbox view only after verifying the signed export.
func groupSnapshot(snapshot *SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
	values, err := snapshot.LexRecords()
	if err != nil {
		return nil, err
	}
	records, err := groupMailRecords(snapshot.target, snapshot.records, values)
	if err != nil {
		return nil, err
	}
	projected := *snapshot
	projected.records = records
	projected.setHash = nil
	projected.repoHash = bytes.Clone(snapshot.repoHash)
	projected.seal = projected.snapshotSeal()
	return &projected, nil
}
