package officialspaces

import (
	"bytes"
	"context"
	"io"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/leftout"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/ipfs/go-cid"
)

func (c *Client) readStockRepository(ctx context.Context, credential ScopedDoer) (verifiedCAR, error) {
	response, err := c.request(ctx, credential, http.MethodGet, getRepoEndpoint, targetQuery(c.target), nil, "", "application/octet-stream")
	if err != nil {
		return verifiedCAR{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return verifiedCAR{}, decodeProviderError(response)
	}
	verified, ok := response.Body.(*spacesdk.RepositoryBody)
	var source spacesdk.Repository
	if ok {
		source = verified.Repository()
	} else {
		// Older scoped read capabilities may still return the prior upstream CAR
		// format during the rollout. The pinned upstream SDK owns that verifier too.
		origin, key, err := c.repoKeys.ResolveRepoSource(ctx, syntax.DID(c.target.RepoDID), true)
		if err != nil || key == nil || !exactStockOrigin(origin, c.origin) {
			return verifiedCAR{}, ErrSnapshotVerification
		}
		input := &io.LimitedReader{R: response.Body, N: maxRepoStreamBytes + 1}
		if err := spacesdk.Call(ctx, map[string]any{"action": "legacyRepo", "repo": c.target.RepoDID, "space": c.target.SpaceURI, "signingKey": key.DIDKey()}, struct {
			io.Reader
			io.Closer
		}{input, response.Body}, &source); err != nil || input.N <= 0 {
			return verifiedCAR{}, ErrSnapshotVerification
		}
	}
	commit := sdkSourceCommit(source.Commit)
	if err := verifyCommitConsistency(ctx, commit, c.target, c.repoKeys); err != nil {
		return verifiedCAR{}, err
	}
	commitCID, err := cid.Decode(source.CommitCID)
	if err != nil {
		return verifiedCAR{}, ErrSnapshotVerification
	}
	indexCID, err := cid.Decode(source.IndexCID)
	if err != nil {
		return verifiedCAR{}, ErrSnapshotVerification
	}
	records := make([]indexedRecord, 0, len(source.Records))
	var setHash *ltHash
	if ok && c.target.Epoch == PinnedEpoch && c.snapshotReaderDID != "" {
		setHash = newLtHash()
	}
	unknown := 0
	for _, record := range source.Records {
		recordCID, err := cid.Decode(record.CID)
		if err != nil {
			return verifiedCAR{}, ErrSnapshotVerification
		}
		metadata := c.target.Epoch == GroupMailboxEpoch && (record.Collection == groupPolicyCollection || record.Collection == groupLabelCollection)
		if !metadata && !allowedCollectionForEpoch(record.Collection, c.target.Epoch) {
			if !leavesOutUnknown(c.target.Epoch) {
				return verifiedCAR{}, ErrSnapshotVerification
			}
			unknown++
			continue
		}
		records = append(records, indexedRecord{collection: record.Collection, rkey: record.RKey, cid: recordCID, value: record.Value})
		if setHash != nil {
			setHash.add(record.Collection + "/" + record.RKey + "/" + recordCID.String())
		}
	}
	leftout.Report("unknown collection", c.target.SpaceURI+"/"+c.target.RepoDID, unknown)
	if setHash != nil {
		// Changes on top of this snapshot, and a warm start from it, need every
		// record that the hash covers.
		digest := setHash.digest()
		if unknown > 0 || !bytes.Equal(digest[:], commit.Hash) {
			setHash = nil
		}
	}
	return verifiedCAR{commit: commit, commitCID: commitCID, indexCID: indexCID, records: records, setHash: setHash}, nil
}

// leavesOutUnknown reports that records of collections this version does not
// know are counted and left out. The signed export was verified with them.
func leavesOutUnknown(epoch string) bool {
	return epoch == PinnedEpoch
}

func exactStockOrigin(origin, expected string) bool {
	cleaned, err := cleanOrigin(origin, true)
	return err == nil && cleaned == expected
}
