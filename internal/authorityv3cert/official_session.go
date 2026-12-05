package authorityv3cert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/authvault"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/projection"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	cidlib "github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

var certificationCollections = []string{
	mailbox.FolderOperationCollection,
	mailbox.FolderRevisionCollection,
	mailbox.MessageCollection,
	mailbox.MessageStateOperationCollection,
	mailbox.MessageStateRevisionCollection,
}

type officialSession struct {
	mu          sync.Mutex
	binding     Binding
	client      *officialspaces.Client
	engine      *authorityv3.OfficialEngine
	credentials *sessionCredentialSource
	vault       *authvault.Store
	closed      bool
}

func (session *officialSession) Binding(context.Context) (Binding, error) {
	client, _, err := session.runtime()
	if err != nil {
		return Binding{}, err
	}
	target := client.Target()
	if target.Origin != session.binding.Origin || target.SpaceURI != session.binding.SpaceURI ||
		target.RepoDID != session.binding.RepoDID || target.Epoch != session.binding.Epoch ||
		!strings.HasPrefix(target.SpaceURI, "at://"+target.RepoDID+"/space/") {
		return Binding{}, repository.ErrTarget
	}
	return session.binding, nil
}

func (session *officialSession) InspectTarget(ctx context.Context) (Inventory, error) {
	client, _, err := session.runtime()
	if err != nil {
		return Inventory{}, err
	}
	return inspectCertificationTarget(ctx, client)
}

type certificationInventoryClient interface {
	Target() officialspaces.Target
	ReadSourceAuthenticatedRecords(context.Context) (officialspaces.Target, []officialspaces.SourceAuthenticatedRecord, error)
	InspectRecords(context.Context, string, bool) ([]officialspaces.UnverifiedRecord, error)
	ListBlobs(context.Context, string) ([]string, error)
}

func inspectCertificationTarget(ctx context.Context, client certificationInventoryClient) (Inventory, error) {
	if ctx == nil || client == nil {
		return Inventory{}, stagedFailure(FailureStageInspectSourceInventory, ErrCertificationFailed)
	}
	// The record count comes from sourceAuthenticatedInventory, or from
	// InspectRecords when the repository has no signed commit yet.
	// ListBlobs returns the visible referenced-blob inventory, not whether the
	// physical blob store is empty: the hosted alpha omits unreferenced/orphan
	// uploads, so the certification procedure separately requires an externally
	// provisioned, never-before-used Space.
	records, _, err := sourceAuthenticatedInventory(ctx, client)
	if err != nil {
		if !errors.Is(err, officialspaces.ErrUnwrittenRepository) {
			return Inventory{}, stagedFailure(FailureStageInspectSourceInventory, err)
		}
		// A freshly created alpha Space has no signed commit until its first
		// record write. For this destructive preflight only, require the exact
		// typed unwritten-repo state and an authenticated metadata inventory.
		// No reducer or evidence path may consume this uncommitted inventory.
		unverified, inspectErr := client.InspectRecords(ctx, "", true)
		if inspectErr != nil {
			return Inventory{}, stagedFailure(FailureStageInspectRecordInventory, inspectErr)
		}
		records = make([]officialspaces.RecordCommitment, len(unverified))
	}
	blobs, err := client.ListBlobs(ctx, "")
	if err != nil {
		return Inventory{}, stagedFailure(FailureStageInspectBlobInventory, err)
	}
	return Inventory{Records: len(records), Blobs: len(blobs)}, nil
}

func (session *officialSession) Exercise(ctx context.Context, challenge Challenge) (
	observation PhaseOneObservation,
	runErr error,
) {
	stage := FailureStageApplicationValidation
	defer func() {
		if runErr != nil {
			runErr = stagedFailure(stage, runErr)
		}
	}()
	client, engine, err := session.runtime()
	if err != nil || !validChallenge(challenge) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ApplicationValidationRejections, err = applicationValidationRejections(client)
	if err != nil || observation.ApplicationValidationRejections != requiredApplicationValidationRejections {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	stage = FailureStageUnreferencedBlob
	unreferencedBlob, err := client.UploadMessageBlob(ctx, challenge.UnreferencedRaw)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	unreferencedBytes, unreferencedErr := client.GetBlob(ctx, unreferencedBlob.Ref.Link)
	clear(unreferencedBytes)
	var providerErr *officialspaces.ProviderError
	if !errors.Is(unreferencedErr, repository.ErrNotFound) || !errors.As(unreferencedErr, &providerErr) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.UnreferencedBlobStatus = providerErr.Status
	observation.UnreferencedBlobCode = providerErr.Code
	if !unreferencedBlobDenied(
		observation.UnreferencedBlobStatus, observation.UnreferencedBlobCode, observation.UnreferencedBlobListed,
	) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}

	sourceKey := "comail-cert-v3:" + challenge.RunID + ":versioned"
	placement := authorityv3.Placement{
		SourceKey: sourceKey,
		Folders: []authorityv3.FolderSelection{{
			SourceKey: "role:inbox", Name: "Inbox", Role: "inbox",
		}},
		Keywords: []string{"$seen"},
	}
	store := func(raw []byte, source string) (authorityv3.Receipt, error) {
		inputPlacement := placement
		inputPlacement.SourceKey = source
		return engine.Store(ctx, authorityv3.StoreInput{
			RecipientDID: session.binding.RepoDID, Placement: inputPlacement, Raw: raw,
		})
	}
	stage = FailureStageInitialStore
	original, err := store(challenge.Raw, sourceKey)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	stage = FailureStagePublicRead
	observation.PublicListStatus, observation.PublicGetStatus, err = publicReadStatuses(
		ctx, client.Target(), mailbox.MessageCollection, original.Fingerprint,
	)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	if !privacyDenied(observation.PublicListStatus) || !privacyDenied(observation.PublicGetStatus) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}

	stage = FailureStageIdempotency
	revisionsBefore, claimsBefore, err := countStateHistory(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	firstRetry, err := store(challenge.Raw, sourceKey)
	if err != nil || firstRetry != original {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	revisionsAfter, claimsAfter, err := countStateHistory(ctx, client)
	if err != nil || revisionsAfter != revisionsBefore || claimsAfter != claimsBefore {
		return PhaseOneObservation{}, ErrCertificationFailed
	}

	stage = FailureStageVersionedStore
	latest, err := store(challenge.EditedRaw, sourceKey)
	if err != nil || latest.Fingerprint == original.Fingerprint {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	if _, err := store(challenge.PersistentRaw, "comail-cert-v3:"+challenge.RunID+":persistent"); err != nil {
		return PhaseOneObservation{}, err
	}

	stage = FailureStageSnapshot
	snapshot, err := engine.Snapshot(ctx)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	logicalID := mailbox.LogicalMessageID(session.binding.RepoDID, sourceKey, original.Fingerprint)
	state, found := certificationState(snapshot, logicalID)
	if !found || state.Version != latest.Fingerprint {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ObservedSourceVersions = versionsFor(snapshot, logicalID)
	observation.OriginalFingerprint = original.Fingerprint
	observation.LatestFingerprint = latest.Fingerprint
	observation.SelectedFingerprint = state.Version

	replayMutation := mutationForCertificationState(state, "comail-cert-v3-"+challenge.RunID+"-replay")
	replayMutation.Keywords = []string{"$flagged", "$seen"}
	beforeReplayState := state
	stage = FailureStageStateReplayAppend
	replayed, err := engine.AppendState(ctx, replayMutation)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	stage = FailureStageStateReplayHistory
	observation.RevisionsBeforeReplay, observation.ClaimsBeforeReplay, err = countStateHistory(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	firstStateDigest := replayed.StateDigest
	stage = FailureStageStateReplayRetry
	retryState, err := engine.AppendState(ctx, replayMutation)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.ReplayAttempts = 1
	stage = FailureStageStateReplayRetryRead
	observation.RevisionsAfterReplay, observation.ClaimsAfterReplay, err = countStateHistory(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.FirstReplayStateSHA256 = firstStateDigest
	observation.SecondReplayStateSHA256 = retryState.StateDigest

	stage = FailureStageCollision
	collisionBefore, err := engine.Snapshot(ctx)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	pathsBefore, _, err := sourceAuthenticatedInventory(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.CollisionSnapshotBefore = collisionBefore.SnapshotID
	observation.CollisionManifestBefore = collisionBefore.ManifestSHA256
	observation.CollisionRecordsBefore = len(pathsBefore)

	changedMutation := replayMutation
	changedMutation.Keywords = []string{"$seen"}
	if _, err := engine.AppendState(ctx, changedMutation); !errors.Is(err, authorityv3.ErrConflict) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ChangedStateFailureCode = ChangedRequestConflictCode

	changedPlacement := placement
	changedPlacement.Folders = []authorityv3.FolderSelection{{
		SourceKey: "role:archive", Name: "Archive", Role: "archive",
	}}
	changedPlacement.Keywords = []string{"$draft"}
	if _, err := engine.Store(ctx, authorityv3.StoreInput{
		RecipientDID: session.binding.RepoDID, Placement: changedPlacement, Raw: challenge.EditedRaw,
	}); !errors.Is(err, authorityv3.ErrConflict) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ChangedStoreFailureCode = ChangedRequestConflictCode

	collisionAfter, err := engine.Snapshot(ctx)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	pathsAfter, _, err := sourceAuthenticatedInventory(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.CollisionSnapshotAfter = collisionAfter.SnapshotID
	observation.CollisionManifestAfter = collisionAfter.ManifestSHA256
	observation.CollisionRecordsAfter = len(pathsAfter)

	stage = FailureStageAtomicBatch
	atomicMutation := mutationForCertificationState(replayed, "comail-cert-v3-"+challenge.RunID+"-atomic-new")
	atomicCreates, err := authorityv3.BuildCertificationStateCreates(session.binding.RepoDID, replayed, atomicMutation, time.Now().UTC())
	if err != nil {
		return PhaseOneObservation{}, err
	}
	existingCreates, err := authorityv3.BuildCertificationStateCreates(session.binding.RepoDID, beforeReplayState, replayMutation, time.Now().UTC())
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.AtomicBatchCreates = 2
	if _, err := client.CreateBatch(ctx, []officialspaces.Create{atomicCreates[0], existingCreates[1]}); !errors.Is(err, repository.ErrExists) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.AtomicFailureCode = AtomicConflictCode
	atomicInventory, _, err := sourceAuthenticatedInventory(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	if containsRecordPath(atomicInventory, officialspaces.RecordPath{
		Collection: atomicCreates[0].Collection, RKey: atomicCreates[0].RKey,
	}) {
		observation.AtomicCommittedRecords = 1
	}

	stage = FailureStageConcurrentHeads
	currentSnapshot, err := engine.Snapshot(ctx)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	current, found := certificationState(currentSnapshot, logicalID)
	if !found {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	forkA := mutationForCertificationState(current, "comail-cert-v3-"+challenge.RunID+"-fork-a")
	forkB := mutationForCertificationState(current, "comail-cert-v3-"+challenge.RunID+"-fork-b")
	// Distinct operation IDs create two causal heads with the same projected
	// semantics. The challenge is concurrency/merge, not conflict policy.
	forkA.Keywords = []string{"$answered", "$flagged", "$seen"}
	forkB.Keywords = []string{"$answered", "$flagged", "$seen"}
	createsA, err := authorityv3.BuildCertificationStateCreates(session.binding.RepoDID, current, forkA, time.Now().UTC())
	if err != nil {
		return PhaseOneObservation{}, err
	}
	createsB, err := authorityv3.BuildCertificationStateCreates(session.binding.RepoDID, current, forkB, time.Now().UTC().Add(time.Nanosecond))
	if err != nil {
		return PhaseOneObservation{}, err
	}
	results, err := client.CreateBatch(ctx, append(createsA, createsB...))
	if err != nil || len(results) != 4 {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ForkWrites = 2
	forkSnapshot, err := engine.Snapshot(ctx)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	forkState, found := certificationState(forkSnapshot, logicalID)
	if !found {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ObservedConcurrentHeads = len(forkState.Heads)
	merge := mutationForCertificationState(forkState, "comail-cert-v3-"+challenge.RunID+"-merge")
	merge.Keywords = []string{"$flagged", "$seen"}
	merged, err := engine.AppendState(ctx, merge)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.MergeParents = len(merge.ExpectedHeads)
	observation.HeadsAfterMerge = len(merged.Heads)

	stage = FailureStageTombstone
	deletePending := mutationForCertificationState(merged, "comail-cert-v3-"+challenge.RunID+"-delete-pending")
	deletePending.DeletePending = true
	pending, err := engine.AppendState(ctx, deletePending)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	tombstone := mutationForCertificationState(pending, "comail-cert-v3-"+challenge.RunID+"-tombstone")
	tombstone.DeletePending = false
	tombstone.Tombstone = true
	deleted, err := engine.AppendState(ctx, tombstone)
	if err != nil || !deleted.Tombstone {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.TombstoneWrites = 1
	observation.LiveStatesAfterTombstone = 0
	resurrection := mutationForCertificationState(deleted, "comail-cert-v3-"+challenge.RunID+"-resurrection")
	resurrection.Tombstone = false
	if _, err := engine.AppendState(ctx, resurrection); !errors.Is(err, authorityv3.ErrConflict) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ResurrectionFailureCode = TombstoneConflictCode

	stage = FailureStageStableRead
	first, err := engine.Snapshot(ctx)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	second, err := engine.Snapshot(ctx)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.AuthenticatedReads = 2
	observation.FirstSnapshotID, observation.SecondSnapshotID = first.SnapshotID, second.SnapshotID
	observation.FirstManifestSHA256, observation.SecondManifestSHA256 = first.ManifestSHA256, second.ManifestSHA256
	observation.SelectedFingerprint = deleted.Version

	stage = FailureStageBlobProof
	listed, err := client.ListBlobs(ctx, "")
	if err != nil {
		return PhaseOneObservation{}, err
	}
	known := [][]byte{challenge.Raw, challenge.EditedRaw, challenge.PersistentRaw}
	knownReferencedCID := ""
	for _, blobCID := range listed {
		if blobCID == unreferencedBlob.Ref.Link {
			observation.UnreferencedBlobListed = true
			continue
		}
		if knownReferencedCID == "" {
			knownReferencedCID = blobCID
		}
	}
	if observation.UnreferencedBlobListed || knownReferencedCID == "" {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	stage = FailureStagePublicBlob
	observation.PublicBlobStatus, observation.PublicListBlobsStatus, observation.PublicRepoStatus, err =
		publicMailboxDataStatuses(ctx, client.Target(), knownReferencedCID)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	if !privacyDenied(observation.PublicBlobStatus) || !privacyDenied(observation.PublicListBlobsStatus) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	stage = FailureStagePublicRepo
	if !privacyDenied(observation.PublicRepoStatus) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	stage = FailureStageWrongSpaceCredential
	observation.WrongSpaceCredentialStatus, observation.WrongSpaceCredentialCode, err =
		probeWrongSpaceCredential(ctx, session.credentials, client.Target(), knownReferencedCID)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	if !wrongSpaceCredentialDenied(
		observation.WrongSpaceCredentialStatus, observation.WrongSpaceCredentialCode,
	) {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.BlobReferences = len(known)
	observation.ListedBlobs = len(listed)
	observation.ExpectedBlobSHA256 = aggregateRawDigest(known)
	fetched := make([][]byte, 0, len(listed))
	for _, blobCID := range listed {
		raw, err := client.GetBlob(ctx, blobCID)
		if err != nil {
			return PhaseOneObservation{}, err
		}
		fetched = append(fetched, raw)
	}
	observation.FetchedBlobs = len(fetched)
	observation.FetchedBlobSHA256 = aggregateRawDigest(fetched)
	for _, raw := range fetched {
		clear(raw)
	}

	stage = FailureStageCompleteInventory
	expectedInventory, transcriptEnabled := client.ApplicationValidatedCreateCommitments()
	if !transcriptEnabled {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.ApplicationValidatedCreates = len(expectedInventory)
	observation.AcceptedCreateReceipts = len(expectedInventory)
	observedInventory, observedInventorySHA256, err := sourceAuthenticatedInventory(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	expectedInventorySHA256, err := recordCommitmentDigest(expectedInventory)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	observation.ExpectedInventoryRecords = len(expectedInventory)
	observation.ObservedInventoryRecords = len(observedInventory)
	observation.ExpectedInventorySHA256 = expectedInventorySHA256
	observation.ObservedInventorySHA256 = observedInventorySHA256
	stage = FailureStageProjection
	recoverySource, err := mailboxstate.ReadOfficialSpacesRecoverySource(ctx, client)
	if err != nil {
		return PhaseOneObservation{}, err
	}
	summary := recoverySource.Summary()
	report, projectionErr := projection.RebuildOfficial(ctx, recoverySource, challenge.PhaseOneProjection)
	recoverySource.Close()
	if projectionErr != nil || !report.Passed() || summary.SnapshotID != second.SnapshotID {
		return PhaseOneObservation{}, ErrCertificationFailed
	}
	observation.SourceContentSHA256 = summary.ManifestSHA256
	observation.ProjectionSemanticSHA256 = "sha256-" + report.ManifestSHA256
	observation.ProjectedMessages = report.Messages
	return observation, nil
}

func (session *officialSession) Recover(ctx context.Context, challenge Challenge) (RecoveryObservation, error) {
	client, _, err := session.runtime()
	if err != nil || !validChallenge(challenge) {
		return RecoveryObservation{}, ErrCertificationFailed
	}
	source, err := mailboxstate.ReadOfficialSpacesRecoverySource(ctx, client)
	if err != nil {
		return RecoveryObservation{}, err
	}
	summary := source.Summary()
	report, projectionErr := projection.RebuildOfficial(ctx, source, challenge.RecoveryProjection)
	source.Close()
	if projectionErr != nil || !report.Passed() {
		return RecoveryObservation{}, ErrCertificationFailed
	}
	return RecoveryObservation{
		AuthenticatedReads: 1, SnapshotID: summary.SnapshotID,
		SourceContentSHA256:      summary.ManifestSHA256,
		ProjectionSemanticSHA256: "sha256-" + report.ManifestSHA256,
		ProjectedMessages:        report.Messages,
	}, nil
}

func (session *officialSession) Close() error {
	if session == nil {
		return nil
	}
	session.mu.Lock()
	if session.closed {
		session.mu.Unlock()
		return nil
	}
	session.closed = true
	credentials, vault := session.credentials, session.vault
	session.credentials, session.vault = nil, nil
	session.client, session.engine = nil, nil
	session.mu.Unlock()
	if credentials != nil {
		credentials.Close()
	}
	if vault != nil {
		return vault.Close()
	}
	return nil
}

func (session *officialSession) runtime() (*officialspaces.Client, *authorityv3.OfficialEngine, error) {
	if session == nil {
		return nil, nil, repository.ErrUnauthorized
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed || session.client == nil || session.engine == nil {
		return nil, nil, repository.ErrUnauthorized
	}
	return session.client, session.engine, nil
}

func countStateHistory(ctx context.Context, client *officialspaces.Client) (int, int, error) {
	paths, _, err := sourceAuthenticatedInventory(ctx, client)
	if err != nil {
		return 0, 0, err
	}
	revisions, claims := 0, 0
	for _, path := range paths {
		switch path.Collection {
		case mailbox.MessageStateRevisionCollection:
			revisions++
		case mailbox.MessageStateOperationCollection:
			claims++
		}
	}
	return revisions, claims, nil
}

func publicReadStatuses(
	ctx context.Context,
	target officialspaces.Target,
	collection string,
	rkey string,
) (int, int, error) {
	client, _, err := oauthclient.NewPinnedHTTPClient(target.Origin, false)
	if err != nil {
		return 0, 0, err
	}
	return probePublicRecord(ctx, client, target, collection, rkey)
}

func publicMailboxDataStatuses(
	ctx context.Context,
	target officialspaces.Target,
	cid string,
) (int, int, int, error) {
	client, _, err := oauthclient.NewPinnedHTTPClient(target.Origin, false)
	if err != nil {
		return 0, 0, 0, err
	}
	return probePublicMailboxData(ctx, client, target, cid)
}

type publicHTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

func probePublicRecord(
	ctx context.Context,
	doer publicHTTPDoer,
	target officialspaces.Target,
	collection string,
	rkey string,
) (int, int, error) {
	if ctx == nil || doer == nil || collection == "" || rkey == "" {
		return 0, 0, ErrCertificationFailed
	}
	listEndpoint, err := url.Parse(target.Origin + "/xrpc/com.atproto.space.listRecords")
	if err != nil {
		return 0, 0, err
	}
	query := listEndpoint.Query()
	query.Set("space", spaceuri.Wire(target.SpaceURI))
	query.Set("repo", target.RepoDID)
	query.Set("collection", collection)
	query.Set("limit", "1")
	listEndpoint.RawQuery = query.Encode()
	listStatus, err := publicRequestStatus(ctx, doer, listEndpoint, "application/json")
	if err != nil {
		return 0, 0, err
	}
	getEndpoint, err := url.Parse(target.Origin + "/xrpc/com.atproto.space.getRecord")
	if err != nil {
		return 0, 0, err
	}
	query = getEndpoint.Query()
	query.Set("space", spaceuri.Wire(target.SpaceURI))
	query.Set("repo", target.RepoDID)
	query.Set("collection", collection)
	query.Set("rkey", rkey)
	getEndpoint.RawQuery = query.Encode()
	getStatus, err := publicRequestStatus(ctx, doer, getEndpoint, "application/json")
	return listStatus, getStatus, err
}

func probePublicMailboxData(
	ctx context.Context,
	doer publicHTTPDoer,
	target officialspaces.Target,
	cid string,
) (int, int, int, error) {
	if ctx == nil || doer == nil || cid == "" {
		return 0, 0, 0, ErrCertificationFailed
	}
	blobEndpoint, err := certificationEndpoint(target, "com.atproto.space.getBlob", map[string]string{
		"space": spaceuri.Wire(target.SpaceURI), "repo": target.RepoDID, "cid": cid,
	})
	if err != nil {
		return 0, 0, 0, err
	}
	blobStatus, err := publicRequestStatus(ctx, doer, blobEndpoint, mailbox.MessageMIMEType)
	if err != nil {
		return 0, 0, 0, err
	}
	listBlobsEndpoint, err := certificationEndpoint(target, "com.atproto.space.listBlobs", map[string]string{
		"space": spaceuri.Wire(target.SpaceURI), "repo": target.RepoDID, "limit": "1",
	})
	if err != nil {
		return 0, 0, 0, err
	}
	listBlobsStatus, err := publicRequestStatus(ctx, doer, listBlobsEndpoint, "application/json")
	if err != nil {
		return 0, 0, 0, err
	}
	repoEndpoint, err := certificationEndpoint(target, "com.atproto.space.getRepo", map[string]string{
		"space": spaceuri.Wire(target.SpaceURI), "repo": target.RepoDID,
	})
	if err != nil {
		return 0, 0, 0, err
	}
	repoStatus, err := publicRequestStatus(ctx, doer, repoEndpoint, "application/octet-stream")
	return blobStatus, listBlobsStatus, repoStatus, err
}

func certificationEndpoint(target officialspaces.Target, endpoint string, queryFields map[string]string) (*url.URL, error) {
	parsed, err := url.Parse(target.Origin + "/xrpc/" + endpoint)
	if err != nil {
		return nil, err
	}
	query := parsed.Query()
	for name, value := range queryFields {
		query.Set(name, value)
	}
	parsed.RawQuery = query.Encode()
	return parsed, nil
}

func publicRequestStatus(ctx context.Context, doer publicHTTPDoer, endpoint *url.URL, accept string) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("Cache-Control", "no-store")
	response, err := doer.Do(request)
	if err != nil {
		return 0, err
	}
	if response == nil || response.Body == nil || response.Request == nil || response.Request.URL == nil ||
		response.Request.URL.String() != request.URL.String() ||
		(response.Request.Host != "" && !strings.EqualFold(response.Request.Host, response.Request.URL.Host)) {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return 0, repository.ErrTarget
	}
	defer response.Body.Close()
	return response.StatusCode, nil
}

func privacyDenied(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

type certificationReaderSource interface {
	AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error)
}

type certificationCredentialProber interface {
	ProbeWrongSpaceCredential(context.Context, string) (*http.Response, error)
}

func probeWrongSpaceCredential(
	ctx context.Context,
	source certificationReaderSource,
	target officialspaces.Target,
	cid string,
) (int, string, error) {
	if ctx == nil || source == nil || cid == "" {
		return 0, "", ErrCertificationFailed
	}
	credential, err := source.AcquireReader(ctx, target)
	if credential != nil {
		defer credential.Close()
	}
	if err != nil || credential == nil {
		return 0, "", ErrCertificationFailed
	}
	prober, ok := credential.(certificationCredentialProber)
	if !ok {
		return 0, "", ErrCertificationFailed
	}
	wrongSpace := target.SpaceURI + "-wrong-space"
	endpoint, err := certificationEndpoint(target, "com.atproto.space.getBlob", map[string]string{
		"space": spaceuri.Wire(wrongSpace), "repo": target.RepoDID, "cid": cid,
	})
	if err != nil {
		return 0, "", ErrCertificationFailed
	}
	response, err := prober.ProbeWrongSpaceCredential(ctx, cid)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return 0, "", ErrCertificationFailed
	}
	if response == nil || response.Body == nil || response.Request == nil || response.Request.URL == nil ||
		response.Request.URL.String() != endpoint.String() ||
		(response.Request.Host != "" && !strings.EqualFold(response.Request.Host, response.Request.URL.Host)) {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return 0, "", repository.ErrTarget
	}
	defer response.Body.Close()
	code, err := decodeCertificationProviderError(response.Body)
	if err != nil {
		return 0, "", ErrCertificationFailed
	}
	return response.StatusCode, code, nil
}

func decodeCertificationProviderError(reader io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(reader, 64*1024+1))
	if err != nil || len(data) == 0 || len(data) > 64*1024 {
		return "", ErrCertificationFailed
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return "", ErrCertificationFailed
	}
	seen := make(map[string]struct{}, 2)
	code := ""
	for decoder.More() {
		fieldToken, tokenErr := decoder.Token()
		field, ok := fieldToken.(string)
		if tokenErr != nil || !ok {
			return "", ErrCertificationFailed
		}
		if _, duplicate := seen[field]; duplicate {
			return "", ErrCertificationFailed
		}
		seen[field] = struct{}{}
		var value string
		if field != "error" && field != "message" {
			return "", ErrCertificationFailed
		}
		if err := decoder.Decode(&value); err != nil {
			return "", ErrCertificationFailed
		}
		if field == "error" {
			code = value
		}
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') {
		return "", ErrCertificationFailed
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || code == "" {
		return "", ErrCertificationFailed
	}
	return code, nil
}

func sourceAuthenticatedInventory(
	ctx context.Context,
	client interface {
		Target() officialspaces.Target
		ReadSourceAuthenticatedRecords(context.Context) (officialspaces.Target, []officialspaces.SourceAuthenticatedRecord, error)
	},
) ([]officialspaces.RecordCommitment, string, error) {
	target, records, err := client.ReadSourceAuthenticatedRecords(ctx)
	if err != nil {
		return nil, "", err
	}
	if target != client.Target() {
		return nil, "", repository.ErrTarget
	}
	commitments := make([]officialspaces.RecordCommitment, len(records))
	for index, record := range records {
		valueSHA256, digestErr := officialspaces.ApplicationValueSHA256(record.Value)
		if digestErr != nil {
			return nil, "", ErrCertificationFailed
		}
		commitments[index] = officialspaces.RecordCommitment{
			Collection: record.Collection, RKey: record.RKey, ValueSHA256: valueSHA256,
		}
	}
	digest, err := recordCommitmentDigest(commitments)
	if err != nil {
		return nil, "", err
	}
	return commitments, digest, nil
}

func recordCommitmentDigest(commitments []officialspaces.RecordCommitment) (string, error) {
	ordered := append([]officialspaces.RecordCommitment(nil), commitments...)
	sort.Slice(ordered, func(left, right int) bool {
		if ordered[left].Collection == ordered[right].Collection {
			return ordered[left].RKey < ordered[right].RKey
		}
		return ordered[left].Collection < ordered[right].Collection
	})
	digest := sha256.New()
	_, _ = digest.Write([]byte("comail-certification-record-commitments-v1\x00"))
	for index, commitment := range ordered {
		key, keyErr := syntax.ParseRecordKey(commitment.RKey)
		if !certificationCollection(commitment.Collection) || keyErr != nil || key.String() != commitment.RKey || key.String() == "*" ||
			!validSHA256ID(commitment.ValueSHA256) ||
			(index > 0 && commitment.Collection == ordered[index-1].Collection && commitment.RKey == ordered[index-1].RKey) {
			return "", ErrCertificationFailed
		}
		writeDigestField(digest, commitment.Collection)
		writeDigestField(digest, commitment.RKey)
		writeDigestField(digest, commitment.ValueSHA256)
	}
	return "sha256-" + hex.EncodeToString(digest.Sum(nil)), nil
}

func certificationCollection(collection string) bool {
	for _, allowed := range certificationCollections {
		if collection == allowed {
			return true
		}
	}
	return false
}

func containsRecordPath(commitments []officialspaces.RecordCommitment, wanted officialspaces.RecordPath) bool {
	for _, commitment := range commitments {
		if commitment.Collection == wanted.Collection && commitment.RKey == wanted.RKey {
			return true
		}
	}
	return false
}

func writeDigestField(digest interface{ Write([]byte) (int, error) }, value string) {
	var length [binary.MaxVarintLen64]byte
	count := binary.PutUvarint(length[:], uint64(len(value)))
	_, _ = digest.Write(length[:count])
	_, _ = digest.Write([]byte(value))
}

func mutationForCertificationState(state authorityv3.MessageState, operationID string) authorityv3.StateMutation {
	return authorityv3.StateMutation{
		SnapshotID: state.SnapshotID, LogicalMessageID: state.LogicalMessageID, OperationID: operationID,
		ExpectedHeads: append([]string(nil), state.Heads...), ExpectedHeadsDigest: state.HeadsDigest,
		ExpectedStateDigest: state.StateDigest, ExpectedHeight: state.Height,
		ExpectedRevisionCount: state.RevisionCount, Version: state.Version,
		MailboxIDs: append([]string(nil), state.MailboxIDs...), Keywords: append([]string(nil), state.Keywords...),
		DeletePending: state.DeletePending,
	}
}

func certificationState(snapshot authorityv3.Snapshot, logicalID string) (authorityv3.MessageState, bool) {
	for _, state := range snapshot.States {
		if state.LogicalMessageID == logicalID {
			return state, true
		}
	}
	return authorityv3.MessageState{}, false
}

func versionsFor(snapshot authorityv3.Snapshot, logicalID string) int {
	count := 0
	for _, version := range snapshot.Messages {
		if version.LogicalMessageID == logicalID {
			count++
		}
	}
	return count
}

type applicationCreateValidator interface {
	Target() officialspaces.Target
	ValidateApplicationCreate(officialspaces.Create) error
}

type applicationValidationProbe struct {
	Name   string
	Create officialspaces.Create
}

func applicationValidationRejections(client applicationCreateValidator) (int, error) {
	if client == nil {
		return 0, ErrCertificationFailed
	}
	bases, probes, err := applicationValidationProbeSuite(client.Target().RepoDID)
	if err != nil || len(bases) != len(certificationCollections) || len(probes) != requiredApplicationValidationRejections {
		return 0, ErrCertificationFailed
	}
	for _, base := range bases {
		if err := client.ValidateApplicationCreate(base); err != nil {
			return 0, ErrCertificationFailed
		}
	}
	for _, probe := range probes {
		if !errors.Is(client.ValidateApplicationCreate(probe.Create), mailbox.ErrInvalidRecord) {
			return 0, ErrCertificationFailed
		}
	}
	return len(probes), nil
}

func applicationValidationProbeSuite(repoDID string) ([]officialspaces.Create, []applicationValidationProbe, error) {
	raw := []byte("Comail synthetic application-validation message")
	rawDigest := sha256.Sum256(raw)
	rawCID, err := (cidlib.Prefix{
		Version: 1, Codec: cidlib.Raw, MhType: multihash.SHA2_256, MhLength: sha256.Size,
	}).Sum(raw)
	if err != nil {
		return nil, nil, ErrCertificationFailed
	}
	fingerprint := mailbox.DeliveryFingerprint(repoDID, raw)
	message := mailbox.MessageRecord{
		Type: mailbox.MessageCollection,
		Raw: mailbox.BlobRef{
			Type: "blob", Ref: mailbox.CIDLink{Link: rawCID.String()},
			MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw)),
		},
		SHA256: hex.EncodeToString(rawDigest[:]), Size: int64(len(raw)),
		DeliveryFingerprint: fingerprint,
		LogicalMessageID:    mailbox.LogicalMessageID(repoDID, "", fingerprint),
		InitialMailbox:      "Inbox",
	}
	folderID, err := mailboxstate.StandardFolderID(repoDID, "inbox")
	if err != nil {
		return nil, nil, ErrCertificationFailed
	}
	revision := mailboxstate.StateRevision{Record: mailboxstate.RevisionRecord{
		Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: message.LogicalMessageID,
		OperationID: "application-validation", Parents: []string{}, Revision: 1,
		Version: fingerprint, MailboxIDs: []string{folderID},
		Keywords:  []mailboxstate.KeywordAssignment{{Name: "$seen", Present: true}},
		CreatedAt: time.Unix(0, 0).UTC().Format(time.RFC3339Nano),
	}}
	revision.RKey, err = mailboxstate.StateRevisionRKey(repoDID, revision.Record)
	if err != nil {
		return nil, nil, ErrCertificationFailed
	}
	claim, err := mailboxstate.NewOperationClaim(repoDID, revision, certificationSHA256ID("application-validation-request"))
	if err != nil {
		return nil, nil, ErrCertificationFailed
	}
	folderRevision := mailboxstate.FolderStateRevision{Record: mailboxstate.FolderRevisionRecord{
		Type: mailbox.FolderRevisionCollection, FolderID: folderID,
		OperationID: "application-validation", Parents: []string{}, Revision: 1,
		Name: "Inbox", Role: "inbox", CreatedAt: time.Unix(0, 0).UTC().Format(time.RFC3339Nano),
	}}
	folderRevision.RKey, err = mailboxstate.FolderRevisionRKey(repoDID, folderRevision.Record)
	if err != nil {
		return nil, nil, ErrCertificationFailed
	}
	folderClaim, err := mailboxstate.NewFolderOperationClaim(repoDID, folderRevision)
	if err != nil {
		return nil, nil, ErrCertificationFailed
	}
	bases := make([]officialspaces.Create, 0, len(certificationCollections))
	for _, fixture := range []struct {
		collection string
		rkey       string
		value      any
	}{
		{mailbox.MessageCollection, fingerprint, message},
		{mailbox.MessageStateRevisionCollection, revision.RKey, revision.Record},
		{mailbox.MessageStateOperationCollection, claim.RKey, claim.Record},
		{mailbox.FolderRevisionCollection, folderRevision.RKey, folderRevision.Record},
		{mailbox.FolderOperationCollection, folderClaim.RKey, folderClaim.Record},
	} {
		encoded, encodeErr := json.Marshal(fixture.value)
		if encodeErr != nil {
			return nil, nil, ErrCertificationFailed
		}
		bases = append(bases, officialspaces.Create{Collection: fixture.collection, RKey: fixture.rkey, Value: encoded})
	}
	caseFields := []string{`"deliveryFingerprint":`, `"logicalMessageId":`, `"requestDigest":`, `"folderId":`, `"revisionRkey":`}
	caseReplacements := []string{`"DeliveryFingerprint":`, `"LogicalMessageId":`, `"RequestDigest":`, `"FolderId":`, `"RevisionRkey":`}
	probes := make([]applicationValidationProbe, 0, requiredApplicationValidationRejections)
	for index, base := range bases {
		rootUnknown, mutateErr := mutateCertificationJSONRootPrefix(base.Value, `{"$type":`, `{"unexpected":true,"$type":`)
		if mutateErr != nil {
			return nil, nil, mutateErr
		}
		rootCase, mutateErr := mutateCertificationJSON(base.Value, caseFields[index], caseReplacements[index])
		if mutateErr != nil {
			return nil, nil, mutateErr
		}
		rootDuplicate, mutateErr := mutateCertificationJSONRootPrefix(
			base.Value, `{"$type":"`+base.Collection+`",`,
			`{"$type":"`+base.Collection+`","$type":"`+base.Collection+`",`,
		)
		if mutateErr != nil {
			return nil, nil, mutateErr
		}
		probes = append(probes,
			applicationValidationProbe{Name: base.Collection + "/root-unknown", Create: withValidationProbeValue(base, rootUnknown)},
			applicationValidationProbe{Name: base.Collection + "/root-case-folded", Create: withValidationProbeValue(base, rootCase)},
			applicationValidationProbe{Name: base.Collection + "/root-duplicate", Create: withValidationProbeValue(base, rootDuplicate)},
		)
	}
	for _, nested := range []struct {
		name        string
		base        officialspaces.Create
		exact       string
		replacement string
	}{
		{"nested-unknown", bases[0], `"raw":{`, `"raw":{"unexpected":true,`},
		{"nested-case-folded", bases[0], `"mimeType":`, `"MimeType":`},
		{"nested-duplicate", bases[0], `"mimeType":"message/rfc822","size":`, `"mimeType":"message/rfc822","size":1,"size":`},
		{"nested-unknown", bases[1], `"keywords":[{`, `"keywords":[{"unexpected":true,`},
		{"nested-case-folded", bases[1], `"present":true`, `"Present":true`},
		{"nested-duplicate", bases[1], `"present":true`, `"present":true,"present":true`},
	} {
		mutated, mutateErr := mutateCertificationJSON(nested.base.Value, nested.exact, nested.replacement)
		if mutateErr != nil {
			return nil, nil, mutateErr
		}
		probes = append(probes, applicationValidationProbe{
			Name:   nested.base.Collection + "/" + nested.name,
			Create: withValidationProbeValue(nested.base, mutated),
		})
	}
	return bases, probes, nil
}

func mutateCertificationJSON(value json.RawMessage, exact, replacement string) (json.RawMessage, error) {
	if strings.Count(string(value), exact) != 1 {
		return nil, ErrCertificationFailed
	}
	return json.RawMessage(strings.Replace(string(value), exact, replacement, 1)), nil
}

func mutateCertificationJSONRootPrefix(value json.RawMessage, exact, replacement string) (json.RawMessage, error) {
	if !strings.HasPrefix(string(value), exact) {
		return nil, ErrCertificationFailed
	}
	return json.RawMessage(replacement + strings.TrimPrefix(string(value), exact)), nil
}

func withValidationProbeValue(base officialspaces.Create, value json.RawMessage) officialspaces.Create {
	base.Value = value
	return base
}

func certificationSHA256ID(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256-" + hex.EncodeToString(sum[:])
}

func aggregateRawDigest(values [][]byte) string {
	items := make([][sha256.Size]byte, len(values))
	for index, value := range values {
		items[index] = sha256.Sum256(value)
	}
	sort.Slice(items, func(left, right int) bool {
		return strings.Compare(hex.EncodeToString(items[left][:]), hex.EncodeToString(items[right][:])) < 0
	})
	digest := sha256.New()
	_, _ = digest.Write([]byte("comail-certification-blob-set-v1\x00"))
	for _, item := range items {
		var length [binary.MaxVarintLen64]byte
		count := binary.PutUvarint(length[:], sha256.Size)
		_, _ = digest.Write(length[:count])
		_, _ = digest.Write(item[:])
	}
	return "sha256-" + hex.EncodeToString(digest.Sum(nil))
}

func validChallenge(challenge Challenge) bool {
	return validRunID(challenge.RunID) && len(challenge.Raw) > 0 && len(challenge.EditedRaw) > 0 &&
		len(challenge.PersistentRaw) > 0 && len(challenge.UnreferencedRaw) > 0 &&
		challenge.PhaseOneProjection != "" && challenge.RecoveryProjection != ""
}

var _ Session = (*officialSession)(nil)
