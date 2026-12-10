package officialspaces

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/ipfs/go-cid"
)

const (
	deltaPageSize      = 100
	maxDeltaPages      = 32
	maxDeltaBytes      = 16 << 20
	maxDeltaValueReads = 32
)

var errDeltaUnavailable = errors.New("officialspaces: cannot refresh snapshot from repository operations")

func (c *Client) refreshSourceSnapshot(ctx context.Context, reader ScopedDoer, head signedRepoCommit, base *SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
	// Only the pinned mailbox STAR export supplies the accumulator needed
	// to replay changes. Legacy CAR and Habitat reads use the full verifier.
	if c.target.Epoch == PinnedEpoch && head.verified && base != nil && base.setHash != nil {
		snapshot, err := c.readSourceDelta(ctx, reader, head, base)
		if !errors.Is(err, errDeltaUnavailable) && !errors.Is(err, spacecredential.ErrReadResponseLimit) {
			return snapshot, err
		}
		// If the delta is unavailable or exceeds the response budget, verify
		// the head again before reading the full snapshot. The head may have
		// changed while the delta was being read.
		head, err = c.readVerifiedSourceCommit(ctx, reader)
		if err != nil {
			return nil, err
		}
	}
	return c.fetchSourceSnapshot(ctx, reader, head)
}

func (c *Client) readSourceDelta(ctx context.Context, reader ScopedDoer, head signedRepoCommit, base *SourceAuthenticatedRepository) (*SourceAuthenticatedRepository, error) {
	if head.Revision <= base.revision || base.target != c.target || !base.valid() {
		return nil, errDeltaUnavailable
	}
	hash := *base.setHash
	baseDigest := hash.digest()
	if !bytes.Equal(baseDigest[:], base.repoHash) {
		return nil, errDeltaUnavailable
	}
	// Copy the index and accumulator. The record values are immutable and the
	// candidate only replaces slice references when a record changes.
	records := make(map[string]SourceRecord, len(base.records))
	for _, record := range base.records {
		records[record.Collection+"/"+record.RKey] = record
	}

	query := targetQuery(c.target)
	query.Set("since", base.revision)
	query.Set("limit", strconv.Itoa(deltaPageSize))
	lastRev, batchIndex := "", -1
	wireBytes := 0
	var commitCID cid.Cid
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber == maxDeltaPages {
			return nil, errDeltaUnavailable
		}
		response, err := c.request(ctx, reader, http.MethodGet, listRepoOpsEndpoint, query, nil, "", "application/json")
		if err != nil {
			return nil, err
		}
		if err := deltaResponseError(response); err != nil {
			return nil, err
		}
		body, ok := response.Body.(*spacesdk.RepoOpsBody)
		_ = response.Body.Close()
		if !ok {
			return nil, ErrSnapshotVerification
		}

		page := body.Page
		pageCommit := sdkSourceCommit(page.Commit)
		if err := verifyCommitConsistency(ctx, pageCommit, c.target, c.repoKeys); err != nil {
			return nil, err
		}
		wireBytes += body.WireBytes
		if !sameRepoState(head, pageCommit) || page.Ops == nil || len(page.Ops) > deltaPageSize ||
			body.WireBytes <= 0 || body.WireBytes > maxJSONResponse || wireBytes > maxDeltaBytes {
			return nil, errDeltaUnavailable
		}
		for _, op := range page.Ops {
			if _, err := syntax.ParseTID(op.Revision); err != nil || op.Revision <= base.revision ||
				op.Revision < lastRev || op.Revision > head.Revision {
				return nil, errDeltaUnavailable
			}
			if op.Revision != lastRev {
				lastRev, batchIndex = op.Revision, 0
			} else {
				batchIndex++
			}
			if err := c.applyRepoOp(records, &hash, op); err != nil {
				return nil, err
			}
		}
		// On a full page, the pinned PDS returns lastRevision/batchIndex.
		// A page can end partway through a batch, so the zero-based index
		// carries over until the revision changes.
		if len(page.Ops) == deltaPageSize {
			if page.Cursor == nil || *page.Cursor != lastRev+"/"+strconv.Itoa(batchIndex) {
				return nil, errDeltaUnavailable
			}
			query.Set("cursor", *page.Cursor)
			continue
		}
		if page.Cursor != nil {
			return nil, errDeltaUnavailable
		}
		commitCID, err = cid.Decode(page.CommitCID)
		if err != nil || !validDAGCBORCID(commitCID) {
			return nil, ErrSnapshotVerification
		}
		break
	}

	digest := hash.digest()
	if lastRev != head.Revision || !bytes.Equal(digest[:], head.Hash) {
		return nil, errDeltaUnavailable
	}
	if err := c.checkDeltaHead(ctx, reader, head); err != nil {
		return nil, err
	}

	paths := make([]string, 0, len(records))
	for path := range records {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	retained := make([]SourceRecord, 0, len(paths))
	retainedBytes, fetched := 0, 0
	for _, path := range paths {
		record := records[path]
		if record.Value == nil {
			fetched++
			if fetched > maxDeltaValueReads {
				return nil, errDeltaUnavailable
			}
			value, size, err := c.readDeltaValue(ctx, reader, record)
			if err != nil {
				return nil, err
			}
			wireBytes += size
			if wireBytes > maxDeltaBytes {
				return nil, errDeltaUnavailable
			}
			record.Value = value
		}
		retainedBytes += len(record.Value)
		if retainedBytes > maxRetainedRecordBytes {
			return nil, errDeltaUnavailable
		}
		retained = append(retained, record)
	}
	// Fetching missing values takes extra requests. Check that the head
	// stayed the same across those reads as well.
	if fetched > 0 {
		if err := c.checkDeltaHead(ctx, reader, head); err != nil {
			return nil, err
		}
	}
	return newSourceSnapshot(c.target, head, commitCID, commitCID, retained, &hash), nil
}

func (c *Client) applyRepoOp(records map[string]SourceRecord, hash *ltHash, op spacesdk.RepoOp) error {
	if !allowedCollectionForEpoch(op.Collection, c.target.Epoch) || !validRecordKey(op.RKey) {
		return errDeltaUnavailable
	}
	path := op.Collection + "/" + op.RKey
	previous, exists := records[path]
	if exists != (op.Prev != nil) || exists && previous.CID != *op.Prev {
		return errDeltaUnavailable
	}
	if exists {
		hash.remove(path + "/" + previous.CID)
	}
	if op.CID == nil {
		if !exists || op.Value != nil {
			return errDeltaUnavailable
		}
		delete(records, path)
		return nil
	}
	recordCID, err := cid.Decode(*op.CID)
	if err != nil || !validDAGCBORCID(recordCID) || recordCID.String() != *op.CID ||
		op.Value != nil && !validDeltaValue(op.Collection, recordCID, op.Value) {
		return errDeltaUnavailable
	}
	hash.add(path + "/" + *op.CID)
	records[path] = SourceRecord{Collection: op.Collection, RKey: op.RKey, CID: *op.CID, Value: op.Value}
	if len(records) > maxRepoRecords {
		return errDeltaUnavailable
	}
	return nil
}

func (c *Client) checkDeltaHead(ctx context.Context, reader ScopedDoer, head signedRepoCommit) error {
	current, err := c.readVerifiedSourceCommit(ctx, reader)
	if err != nil {
		return err
	}
	if !current.verified || !sameRepoState(head, current) {
		return errDeltaUnavailable
	}
	return nil
}

func (c *Client) readDeltaValue(ctx context.Context, reader ScopedDoer, record SourceRecord) ([]byte, int, error) {
	body, err := c.readRecordValue(ctx, reader, record.Collection, record.RKey)
	if err != nil {
		return nil, 0, err
	}
	recordCID, err := cid.Decode(record.CID)
	if body.Record.CID != record.CID || err != nil || !validDeltaValue(record.Collection, recordCID, body.Record.Value) {
		return nil, 0, errDeltaUnavailable
	}
	return body.Record.Value, body.WireBytes, nil
}

func (c *Client) readRecordValue(ctx context.Context, reader ScopedDoer, collection, rkey string) (*spacesdk.RecordBody, error) {
	query := targetQuery(c.target)
	query.Set("collection", collection)
	query.Set("rkey", rkey)
	response, err := c.request(ctx, reader, http.MethodGet, getRecordEndpoint, query, nil, "", "application/json")
	if err != nil {
		return nil, err
	}
	if err := deltaResponseError(response); err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, ok := response.Body.(*spacesdk.RecordBody)
	uri, err := c.recordURI(collection, rkey)
	if !ok || err != nil || body.Record.URI != uri {
		return nil, ErrSnapshotVerification
	}
	return body, nil
}

func deltaResponseError(response *http.Response) error {
	if response.StatusCode == http.StatusOK {
		return nil
	}
	defer response.Body.Close()
	err := decodeProviderError(response)
	if providerErrorIs(err, response.StatusCode, "InvalidSpaceMac") {
		return err
	}
	switch response.StatusCode {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusGone, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return errDeltaUnavailable
	default:
		return err
	}
}

func validDeltaValue(collection string, recordCID cid.Cid, value []byte) bool {
	if len(value) == 0 || len(value) > maxRecordBlockBytes {
		return false
	}
	actual, err := recordCID.Prefix().Sum(value)
	if err != nil || !recordCID.Equals(actual) {
		return false
	}
	node, err := decodeCanonicalDAGCBOR(value)
	return err == nil && recordTypeMatchesNode(node, collection)
}
