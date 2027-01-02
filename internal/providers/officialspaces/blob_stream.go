package officialspaces

import (
	"cmp"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

const maxRecoveryBlobBytes int64 = 64 << 20

// A PDS can be one small self-hosted server, and it counts the same requests
// however fast they come. Eight at a time is about what one browser tab opens.
const inventoryBlobParallelism = 8

// MaxInventoryBlobBatch covers one inventory page under a single commit bracket.
const MaxInventoryBlobBatch = 500

// Downloads mostly wait on the PDS. Bound their memory separately from SDK
// workers, while each client permits only its share of readers across its pages.
var inventoryBlobSlots = make(chan struct{}, 64)

type uploadedMessageKey struct{ target Target }

// WithUploadedMessageBlob lets the immediate readback fetch a known upload
// during snapshot verification. The verified record still selects the blob.
func WithUploadedMessageBlob(ctx context.Context, target Target, blobCID string) context.Context {
	if target.Epoch != PinnedEpoch || !validRawCID(blobCID) {
		return ctx
	}
	return context.WithValue(ctx, uploadedMessageKey{target}, blobCID)
}

type messageDisplayKey struct{}

// WithMessageDisplay marks a read that answers what the mailbox held at one
// moment of the request, such as a mail that someone opens. When its blob was
// fetched early, one commit check is enough: a blob is named by its content,
// so the check that ran beside the download already says that the repository
// held it then. A second check only moves that moment a little later, and a
// change can follow it just as well. A caller that writes next sends the
// version it read, and the write checks that again. Reads inside Space Host
// that confirm a write keep both checks.
func WithMessageDisplay(ctx context.Context) context.Context {
	return context.WithValue(ctx, messageDisplayKey{}, true)
}

// ReadSourceMessageBlob selects one blob from a freshly checked repository and
// returns it only if the signed commit still matches after the fetch. An empty
// selection needs no blob. One reader serves the entire read; selectBlob must
// keep its result private until this method succeeds.
func (c *Client) ReadSourceMessageBlob(ctx context.Context, selectBlob func(*SourceAuthenticatedRepository) (string, error)) ([]byte, error) {
	return c.ReadSourceMessageBlobEarly(ctx, nil, selectBlob)
}

// ReadSourceMessageBlobEarly is ReadSourceMessageBlob with a head start. guess
// names the blob that the cached snapshot would select, and its download
// starts alongside the first commit check instead of after it. The bytes are
// kept only if the checked snapshot selects the same blob, and are returned
// only if the signed commit still matches after the fetch, which
// WithMessageDisplay leaves out for bytes that came early. guess sees a
// snapshot that has not been checked against the current commit, so it must
// not keep or publish anything it reads.
func (c *Client) ReadSourceMessageBlobEarly(ctx context.Context, guess func(*SourceAuthenticatedRepository) string, selectBlob func(*SourceAuthenticatedRepository) (string, error)) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || selectBlob == nil {
		return nil, mailbox.ErrInvalidRecord
	}
	var raw []byte
	var blobErr error
	fetch := func(credential ScopedDoer, blobCID string) {
		stopBlob := messageread.Start(ctx, messageread.Blob)
		defer stopBlob()
		raw, blobErr = c.readMessageBlob(ctx, credential, blobCID)
	}
	var prefetch func(ScopedDoer)
	uploaded, _ := ctx.Value(uploadedMessageKey{c.target}).(string)
	if uploaded != "" {
		prefetch = func(reader ScopedDoer) { fetch(reader, uploaded) }
	}
	// The blob that raw and blobErr describe when it was fetched early.
	var fetchedEarly string
	var early func(*SourceAuthenticatedRepository, ScopedDoer)
	if guess != nil && uploaded == "" {
		early = func(cached *SourceAuthenticatedRepository, reader ScopedDoer) {
			blobCID := guess(cached)
			if !validRawCID(blobCID) {
				return
			}
			fetch(reader, blobCID)
			fetchedEarly = blobCID
		}
	}
	err := c.readSourceAuthenticated(ctx, true, early, prefetch, func(source *SourceAuthenticatedRepository, credential ScopedDoer) error {
		blobCID, err := selectBlob(source)
		if fetchedEarly != "" && (err != nil || fetchedEarly != blobCID) {
			// The checked snapshot does not select the blob fetched early.
			clear(raw)
			raw, blobErr, fetchedEarly = nil, nil, ""
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if source.ValidateSeal() != nil {
			return ErrSnapshotVerification
		}
		if uploaded != "" && blobCID != uploaded {
			return mailbox.ErrIntegrity
		}
		if blobCID == "" {
			return nil
		}
		if !validRawCID(blobCID) {
			return mailbox.ErrInvalidRecord
		}
		if uploaded == "" && fetchedEarly == "" {
			fetch(credential, blobCID)
		}
		if blobErr != nil {
			return blobErr
		}
		if display, _ := ctx.Value(messageDisplayKey{}).(bool); display && fetchedEarly != "" {
			return source.ValidateSeal()
		}
		// The snapshot's first commit check also brackets this blob read.
		stopCommit := messageread.Start(ctx, messageread.CommitLast)
		after, err := c.readVerifiedSourceCommit(messageread.WithWorkerWait(ctx), credential)
		stopCommit()
		if err != nil {
			return err
		}
		if !source.matchesCommit(after) {
			return ErrSourceChanged
		}
		return source.ValidateSeal()
	})
	if err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

// StreamSourceMessageBlobs reads an ordered message-blob inventory under one
// fresh exact-target credential while proving the live repository remains at
// the source-authenticated state before and after the stream. Each data slice
// is borrowed only for the callback and is cleared immediately afterward.
// The callback runs before the final source-state check and must only populate
// bounded private staging; it must not publish or durably project content.
func (c *Client) StreamSourceMessageBlobs(
	ctx context.Context,
	source *SourceAuthenticatedRepository,
	cids []string,
	consume func(index int, cid string, data []byte) error,
) error {
	return c.streamSourceMessageBlobs(ctx, source, cids, maxRecoveryBlobBytes, consume)
}

func (c *Client) streamSourceMessageBlobs(
	ctx context.Context,
	source *SourceAuthenticatedRepository,
	cids []string,
	maxTotalBytes int64,
	consume func(index int, cid string, data []byte) error,
) error {
	if maxTotalBytes < 1 || maxTotalBytes > maxRecoveryBlobBytes {
		return mailbox.ErrInvalidRecord
	}
	return c.withStableBlobSource(ctx, source, cids, consume, func(credential ScopedDoer) error {
		var totalBytes int64
		for index, blobCID := range cids {
			if err := ctx.Err(); err != nil {
				return err
			}
			err := c.consumeMessageBlob(ctx, credential, index, blobCID, func(index int, blobCID string, data []byte) error {
				if int64(len(data)) > maxTotalBytes-totalBytes {
					return mailbox.ErrMessageTooLarge
				}
				totalBytes += int64(len(data))
				return redactBlobConsumerError(consume(index, blobCID, data))
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// StreamInventoryMessageBlobs reads a page's missing blobs against one verified
// source. Callbacks run concurrently and borrow data only until they return.
// Their results must stay private until the final signed commit check succeeds.
// data is nil for a blob that the PDS says it does not have.
func (c *Client) StreamInventoryMessageBlobs(ctx context.Context, source *SourceAuthenticatedRepository, cids []string, consume func(int, string, []byte) error) error {
	if len(cids) < 1 || len(cids) > MaxInventoryBlobBatch {
		return mailbox.ErrInvalidRecord
	}
	return c.withStableBlobSource(ctx, source, cids, consume, func(credential ScopedDoer) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		workers := min(inventoryBlobParallelism, len(cids))
		var wg sync.WaitGroup
		var once sync.Once
		var firstError error
		var next atomic.Int64
		for worker := range workers {
			wg.Go(func() {
				read := func(lease ScopedDoer) error {
					for {
						if err := ctx.Err(); err != nil {
							return err
						}
						// A slow PDS response must not reserve later blobs while
						// another reader is free to fetch them.
						index := int(next.Add(1) - 1)
						if index >= len(cids) {
							return nil
						}
						release, err := c.acquireInventoryBlobSlot(ctx)
						if err != nil {
							return err
						}
						err = c.consumeMessageBlob(ctx, lease, index, cids[index], func(index int, cid string, data []byte) error {
							return redactBlobConsumerError(consume(index, cid, data))
						})
						if blobMissing(err) {
							err = redactBlobConsumerError(consume(index, cids[index], nil))
						}
						release()
						if err != nil {
							return err
						}
					}
				}
				// Each lease may serialize authenticated HTTP requests internally.
				var err error
				if concurrent, ok := credential.(interface{ ConcurrentReader() spacecredential.Reader }); ok {
					err = read(concurrent.ConcurrentReader())
				} else if worker == 0 {
					err = read(credential)
				} else {
					err = c.withReader(ctx, read)
				}
				if err != nil {
					once.Do(func() {
						firstError = err
						cancel()
					})
				}
			})
		}
		wg.Wait()
		if firstError != nil {
			return firstError
		}
		return ctx.Err()
	})
}

// acquireInventoryBlobSlot holds one download for this mailbox and one for the
// whole broker. A long page takes them blob by blob, so a short read started
// later, such as the first screen, gets its turn.
func (c *Client) acquireInventoryBlobSlot(ctx context.Context) (func(), error) {
	select {
	case c.inventoryBlobSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case inventoryBlobSlots <- struct{}{}:
		return func() { <-inventoryBlobSlots; <-c.inventoryBlobSlots }, nil
	case <-ctx.Done():
		<-c.inventoryBlobSlots
		return nil, ctx.Err()
	}
}

func (c *Client) withStableBlobSource(ctx context.Context, source *SourceAuthenticatedRepository, cids []string, consume func(int, string, []byte) error, read func(ScopedDoer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || source == nil {
		return ErrSnapshotVerification
	}
	if source.target != c.target {
		return repository.ErrTarget
	}
	if source.ValidateSeal() != nil {
		return ErrSnapshotVerification
	}
	if consume == nil || len(cids) > maxInventoryItems {
		return mailbox.ErrInvalidRecord
	}
	for index, blobCID := range cids {
		if !validRawCID(blobCID) || (index > 0 && cids[index-1] >= blobCID) {
			return mailbox.ErrInvalidRecord
		}
	}
	if err := c.validateRepoSourceOrigin(ctx); err != nil {
		return err
	}

	err := c.withReader(ctx, func(credential ScopedDoer) error {
		before, err := c.readSourceCommit(ctx, credential)
		if err != nil {
			return err
		}
		if err := verifyCommitConsistency(ctx, before, c.target, c.repoKeys); err != nil {
			return err
		}
		if !source.matchesCommit(before) {
			return ErrSourceChanged
		}
		if err := read(credential); err != nil {
			return err
		}
		after, err := c.readSourceCommit(ctx, credential)
		if err != nil {
			return err
		}
		if err := verifyCommitConsistency(ctx, after, c.target, c.repoKeys); err != nil {
			return err
		}
		if !source.matchesCommit(after) {
			return ErrSourceChanged
		}
		return nil
	})
	if err != nil {
		return err
	}
	if source.ValidateSeal() != nil {
		return ErrSnapshotVerification
	}
	return nil
}

func (c *Client) consumeMessageBlob(ctx context.Context, credential ScopedDoer, index int, cid string, consume func(int, string, []byte) error) error {
	data, err := c.readMessageBlob(ctx, credential, cid)
	if err != nil {
		return err
	}
	defer clear(data)
	return consume(index, cid, data)
}

func blobMissing(err error) bool {
	var provider *ProviderError
	return errors.As(err, &provider) && provider.Code == "BlobNotFound"
}

func redactBlobConsumerError(err error) error {
	if err == nil {
		return nil
	}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, mailbox.ErrIntegrity, mailbox.ErrMessageTooLarge, mailbox.ErrInvalidRecord} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	return errors.New("officialspaces: blob consumer rejected content")
}

func (c *Client) readMessageBlob(ctx context.Context, credential ScopedDoer, blobCID string) ([]byte, error) {
	return c.readBlob(ctx, credential, blobCID, mailbox.MessageMIMEType)
}

// readBlob reads one file and checks its content. Without a media type, it takes
// whatever the host calls the file.
func (c *Client) readBlob(ctx context.Context, credential ScopedDoer, blobCID, wantType string) ([]byte, error) {
	query := targetQuery(c.target)
	// Habitat checks membership and blob references at the Space boundary.
	// Repository binding is retained by the lease and signed source snapshot.
	if c.target.Epoch == HabitatPinnedEpoch {
		query.Del("repo")
	}
	query.Set("cid", blobCID)
	response, err := c.request(ctx, credential, http.MethodGet, getBlobEndpoint, query, nil, "", cmp.Or(wantType, "*/*"))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, decodeProviderError(response)
	}
	mediaType, _, parseErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	// The Spaces download API can return verified message bytes as generic binary data.
	if wantType != "" && (parseErr != nil || mediaType != wantType && mediaType != "application/octet-stream") {
		return nil, BlobCheckFailure("blob_media_type", response.Header.Get("Content-Type"), -1)
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, mailbox.MaxRawMessageBytes+1))
	if readErr != nil {
		clear(data)
		return nil, errors.New("officialspaces: read blob")
	}
	if len(data) == 0 {
		return nil, BlobCheckFailure("blob_empty", response.Header.Get("Content-Type"), 0)
	}
	if len(data) > mailbox.MaxRawMessageBytes {
		clear(data)
		return nil, mailbox.ErrMessageTooLarge
	}
	if !validBlobCID(blobCID, data) {
		clear(data)
		return nil, BlobCheckFailure("blob_cid_mismatch", response.Header.Get("Content-Type"), len(data))
	}
	return data, nil
}

// BlobCheckError names the getBlob check that rejected a message blob. It keeps
// only a fixed reason, the bare response media type and the byte count (-1
// when the body was not read), so logs carry no identifiers.
type BlobCheckError struct {
	reason, mediaType string
	size              int
}

// Only these media types are logged by name; a PDS chooses the header, so any
// other value could carry an identifier.
var loggedMediaTypes = []string{"message/rfc822", "application/octet-stream", "text/plain", "text/html", "application/json", "multipart/mixed"}

// BlobCheckFailure returns an integrity error for a rejected message blob.
// Media type parameters can name people or DIDs, so they are never kept.
func BlobCheckFailure(reason, contentType string, size int) error {
	mediaType := "none"
	if contentType != "" {
		mediaType = "invalid"
		if parsed, _, err := mime.ParseMediaType(contentType); err == nil || errors.Is(err, mime.ErrInvalidMediaParameter) {
			mediaType = "other"
			if slices.Contains(loggedMediaTypes, parsed) {
				mediaType = parsed
			}
		}
	}
	return &BlobCheckError{reason: reason, mediaType: mediaType, size: size}
}

func (e *BlobCheckError) Error() string     { return mailbox.ErrIntegrity.Error() + ": " + e.reason }
func (e *BlobCheckError) Unwrap() error     { return mailbox.ErrIntegrity }
func (e *BlobCheckError) Reason() string    { return e.reason }
func (e *BlobCheckError) MediaType() string { return e.mediaType }
func (e *BlobCheckError) Size() int         { return e.size }
