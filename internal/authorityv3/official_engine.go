package authorityv3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/space-host/internal/imapstore"
	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

var standardFolders = []struct {
	Role string
	Name string
}{
	{Role: "archive", Name: "Archive"},
	{Role: "drafts", Name: "Drafts"},
	{Role: "important", Name: "Important"},
	{Role: "inbox", Name: "Inbox"},
	{Role: "junk", Name: "Junk"},
	{Role: "sent", Name: "Sent"},
	{Role: "trash", Name: "Trash"},
}

const maxStoredRequestRevisionTraversal = 4096

type officialWriter interface {
	TransportID() string
	Target() officialspaces.Target
	UploadMessageBlob(context.Context, []byte) (mailbox.BlobRef, error)
	CreateBatch(context.Context, []officialspaces.Create) ([]officialspaces.CreateResult, error)
	InspectRecord(context.Context, string, string) (officialspaces.UnverifiedRecord, error)
	ReadSourceAuthenticatedRecords(context.Context) (officialspaces.Target, []officialspaces.SourceAuthenticatedRecord, error)
}

type snapshotReader func(context.Context) (Snapshot, error)
type messageSelector func(*mailboxstate.ReducedSourceState) (string, error)

// OfficialEngine implements the v3 authority contract using a separately
// selected official Spaces or Habitat transport profile. Its client borrows
// target-bound credentials; none cross into the relay-facing handler.
type OfficialEngine struct {
	target              Target
	client              officialWriter
	readSnapshot        snapshotReader
	readStoreSnapshot   func(context.Context, string) (Snapshot, error)
	readSelectedBlob    func(context.Context, messageSelector) (*mailboxstate.ReducedSourceState, []byte, error)
	readFolders         func(context.Context) (Target, []FolderState, error)
	readInventory       snapshotReader
	inventoryReaderDID  string
	readSubmissionHead  func(context.Context) (string, error)
	imapMailbox         func(context.Context, string) (imapstore.MailboxView, error)
	imapSubscriptions   func(context.Context) ([]imapuid.Subscription, error)
	setIMAPSubscription func(context.Context, string, string, bool) (imapuid.SubscriptionOperation, error)
	now                 func() time.Time
	writeMu             sync.Mutex
	inventoryRead       *verifiedInventory // Guarded by inventoryContinuations.mu.
}

func NewOfficialEngine(client *officialspaces.Client, target Target) (*OfficialEngine, error) {
	if target.Epoch == officialspaces.GroupMailboxEpoch {
		return newTransportEngine(client, target, officialspaces.GroupMailboxEpoch, true)
	}
	return newTransportEngine(client, target, officialspaces.PinnedEpoch, true)
}

func (engine *OfficialEngine) SubmissionCollectionsGranted(ctx context.Context) (bool, error) {
	if engine == nil || engine.client == nil {
		return false, repository.ErrTarget
	}
	source, ok := engine.client.(interface {
		SubmissionCollectionsGranted(context.Context) (bool, error)
	})
	if !ok {
		return false, nil
	}
	return source.SubmissionCollectionsGranted(ctx)
}

func (engine *OfficialEngine) SubmissionReauthorizationRequired(ctx context.Context) (bool, error) {
	if engine == nil || engine.client == nil {
		return false, repository.ErrTarget
	}
	source, ok := engine.client.(interface {
		SubmissionReauthorizationRequired(context.Context) (bool, error)
	})
	if !ok {
		return false, nil
	}
	return source.SubmissionReauthorizationRequired(ctx)
}

// NewHabitatEngine reuses the append-only mailbox engine with Habitat's exact
// wire profile. The caller must independently certify and admit the target;
// constructing an engine never registers or activates a provider. Habitat has
// no live-check login path, so its certificate pin stays mandatory.
func NewHabitatEngine(client *officialspaces.Client, target Target) (*OfficialEngine, error) {
	return newTransportEngine(client, target, officialspaces.HabitatPinnedEpoch, false)
}

func newTransportEngine(client *officialspaces.Client, target Target, epoch string, allowUncertified bool) (*OfficialEngine, error) {
	if client == nil {
		return nil, errors.New("authorityv3: official Spaces client is required")
	}
	engine, err := newMailboxEngine(client, target, nil, epoch, allowUncertified)
	if err != nil {
		return nil, err
	}
	if epoch == officialspaces.PinnedEpoch {
		store, err := imapstore.New(client)
		if err != nil {
			return nil, err
		}
		engine.imapMailbox = store.EnsureMailbox
		engine.imapSubscriptions = store.Subscriptions
		engine.setIMAPSubscription = store.SetSubscription
	}
	engine.readSnapshot = func(ctx context.Context) (Snapshot, error) {
		return readOfficialSnapshot(ctx, client, target)
	}
	engine.readStoreSnapshot = func(ctx context.Context, fingerprint string) (Snapshot, error) {
		state, raw, err := mailboxstate.ReadOfficialSpacesStoredMessage(ctx, client, fingerprint)
		if err != nil {
			return Snapshot{}, err
		}
		return engine.storeSnapshot(fingerprint, state, raw)
	}
	engine.readSelectedBlob = func(ctx context.Context, choose messageSelector) (*mailboxstate.ReducedSourceState, []byte, error) {
		return mailboxstate.ReadOfficialSpacesSelectedMessage(ctx, client, choose)
	}
	engine.readInventory = func(ctx context.Context) (Snapshot, error) { return readOfficialInventory(ctx, client, target) }
	engine.inventoryReaderDID = client.SnapshotReaderDID()
	// Group reads also recheck moderation and policy on every request.
	if engine.inventoryReaderDID != "" && epoch != officialspaces.GroupMailboxEpoch {
		engine.readSubmissionHead = client.CurrentSourceSnapshotID
	}
	engine.readFolders = func(ctx context.Context) (Target, []FolderState, error) {
		source, err := client.ReadSourceAuthenticatedRepository(ctx)
		if err != nil {
			return Target{}, nil, err
		}
		// A new group space already has a signed policy record. After checking
		// that policy, an empty mailbox has the same bootstrap path as personal mail.
		if target.Epoch == officialspaces.GroupMailboxEpoch && source.ValidateSeal() == nil && source.Target() == client.Target() && len(source.Records()) == 0 {
			return Target{}, nil, officialspaces.ErrUnwrittenRepository
		}
		reduced, err := mailboxstate.ReduceOfficialSpacesSource(ctx, source)
		if err != nil {
			return Target{}, nil, err
		}
		if reduced.Target() != client.Target() {
			return Target{}, nil, repository.ErrTarget
		}
		folders := reduced.Folders()
		result := make([]FolderState, len(folders))
		for index, folder := range folders {
			result[index] = FolderState(folder)
		}
		return target, result, nil
	}
	return engine, nil
}

func newOfficialEngine(client officialWriter, target Target, reader snapshotReader) (*OfficialEngine, error) {
	return newMailboxEngine(client, target, reader, officialspaces.PinnedEpoch, true)
}

func newMailboxEngine(client officialWriter, target Target, reader snapshotReader, epoch string, allowUncertified bool) (*OfficialEngine, error) {
	// An absent certificate identifies a live-check admission. The login flow
	// must prove the exact target before reporting readiness; engine construction
	// happens earlier and does not establish that proof. A present certificate
	// stays an exact lowercase SHA-256 pin, and transports without a live-check
	// login path keep the pin mandatory.
	if client == nil || target.ProviderID == "" || strings.ContainsAny(target.ProviderID, " \t\r\n") ||
		target.AuthorityCertificateGeneration != AuthorityGeneration ||
		(!validCertificatePin(target.AuthorityCertificateSHA256, allowUncertified)) {
		return nil, errors.New("authorityv3: invalid official target or certificate pin")
	}
	wireTarget := client.Target()
	repositoryTarget := repository.Target{
		ProviderOrigin: target.Origin, SpaceURI: target.SpaceURI, RepoDID: target.RepoDID, Epoch: target.Epoch,
	}
	if client.TransportID() != target.ProviderID || wireTarget.Origin != target.Origin || wireTarget.SpaceURI != target.SpaceURI ||
		wireTarget.RepoDID != target.RepoDID || wireTarget.Epoch != target.Epoch ||
		target.Epoch != epoch || !officialspaces.SupportsMailboxEpoch(epoch) || repositoryTarget.ValidateFor(target.RepoDID) != nil {
		return nil, repository.ErrTarget
	}
	return &OfficialEngine{target: target, client: client, readSnapshot: reader, now: time.Now}, nil
}

func (engine *OfficialEngine) Capabilities(context.Context) (Capabilities, error) {
	caps := Capabilities{
		PrivateRecords: true, ReferencedBlobs: true, AtomicCreateBatch: true,
		IdempotentOperationClaims: true, AuthenticatedStableRead: true, CompleteInventory: true,
		ConcurrentHeads: true, Tombstones: true, SourceVersioning: true,
		NativeMessageCreate:        true,
		NativeAtomicSend:           engine.readStoreSnapshot != nil,
		NativeDraftReplace:         true,
		NativeMessageRead:          true,
		NativeInventory:            true,
		NativeInventoryLookup:      true,
		NativeDeletedMail:          engine.readInventory != nil && engine.readStoreSnapshot != nil,
		NativeIMAPMailbox:          engine.imapMailbox != nil,
		AuthorityCertificateSHA256: engine.target.AuthorityCertificateSHA256,
		AuthorityGeneration:        AuthorityGeneration,
	}
	if engine.readInventory != nil {
		caps.NativeInventorySummaryVersion = inventorySummaryVersion
	}
	return caps, nil
}

func (engine *OfficialEngine) Snapshot(ctx context.Context) (Snapshot, error) {
	if engine == nil || engine.readSnapshot == nil {
		return Snapshot{}, errors.New("authorityv3: source-authenticated snapshot reader is unavailable")
	}
	return engine.snapshot(ctx, engine.readSnapshot)
}

func (engine *OfficialEngine) snapshot(ctx context.Context, reader snapshotReader) (Snapshot, error) {
	if reader == nil {
		return Snapshot{}, errors.New("authorityv3: source-authenticated snapshot reader is unavailable")
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return Snapshot{}, err
		}
		snapshot, err := reader(ctx)
		recordSnapshotAttempt(ctx, err)
		if err == nil {
			if snapshot.Target != engine.target || snapshot.Version != ProtocolVersion {
				clearSnapshot(&snapshot)
				return Snapshot{}, repository.ErrTarget
			}
			return snapshot, nil
		}
		clearSnapshot(&snapshot)
		if !retryableSnapshotRead(err) || attempt == 2 {
			return Snapshot{}, err
		}
		timer := time.NewTimer((100 * time.Millisecond) << attempt)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Snapshot{}, ctx.Err()
		case <-timer.C:
		}
	}
}

// InitializeMailbox verifies authenticated repository metadata and the standard
// folders, creating them only for a still-unwritten Space. Message bytes are
// verified by Snapshot when the mailbox is read or recovered.
func (engine *OfficialEngine) InitializeMailbox(ctx context.Context) error {
	if engine == nil {
		return errors.New("authorityv3: source-authenticated folder reader is unavailable")
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	if engine.readFolders == nil {
		return errors.New("authorityv3: source-authenticated folder reader is unavailable")
	}
	checkFolders := func() error {
		target, folders, err := engine.readFolders(ctx)
		if err != nil {
			return err
		}
		if target != engine.target {
			return repository.ErrTarget
		}
		return validateStandardFolderSet(engine.target.RepoDID, folders)
	}
	if err := checkFolders(); !errors.Is(err, officialspaces.ErrUnwrittenRepository) {
		return err
	}
	standards := make([]FolderSelection, 0, len(standardFolders))
	for _, standard := range standardFolders {
		standards = append(standards, FolderSelection{
			SourceKey: "role:" + standard.Role,
			Name:      standard.Name,
			Role:      standard.Role,
		})
	}
	if err := engine.ensureInitialFolderRecords(ctx, standards, false); err != nil {
		return err
	}
	return checkFolders()
}

func validateStandardFolderSet(repoDID string, folders []FolderState) error {
	byID := make(map[string]FolderState, len(folders))
	for _, folder := range folders {
		if _, duplicate := byID[folder.FolderID]; duplicate {
			return mailbox.ErrIntegrity
		}
		byID[folder.FolderID] = folder
	}
	for _, standard := range standardFolders {
		folderID, err := mailboxstate.StandardFolderID(repoDID, standard.Role)
		if err != nil {
			return err
		}
		folder, exists := byID[folderID]
		if !exists || folder.Name != standard.Name || folder.Role != standard.Role || folder.Tombstone {
			return mailbox.ErrIntegrity
		}
	}
	return nil
}

func (engine *OfficialEngine) Store(ctx context.Context, input StoreInput) (Receipt, error) {
	if engine == nil {
		return Receipt{}, mailbox.ErrInvalidRecord
	}
	recordStorePhase(ctx, "prepare", "not_attempted")
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	if input.RecipientDID != engine.target.RepoDID || len(input.Raw) == 0 ||
		len(input.Raw) > mailbox.MaxRawMessageBytes || !validPlacement(input.Placement) {
		return Receipt{}, mailbox.ErrInvalidRecord
	}
	ctx, endLease := spacesdk.WithLease(ctx, engine.target.RepoDID, engine.target.SpaceURI)
	defer endLease()
	if !input.DeliveredAt.IsZero() || input.DeletePending {
		grant, ok := engine.client.(interface {
			IMAPCollectionsGranted(context.Context) (bool, error)
		})
		if !ok {
			return Receipt{}, imapstore.ErrIMAPGrantMissing
		}
		allowed, err := grant.IMAPCollectionsGranted(ctx)
		if err != nil {
			return Receipt{}, err
		}
		if !allowed {
			return Receipt{}, imapstore.ErrIMAPGrantMissing
		}
	}
	var intent submissionstate.Intent
	if send := input.submission; send != nil {
		if len(input.Placement.MailboxIDs) != 1 || !input.DeliveredAt.IsZero() || input.DeletePending || input.readback == nil {
			return Receipt{}, mailbox.ErrInvalidRecord
		}
		if err := engine.requireSubmissionGrant(ctx); err != nil {
			return Receipt{}, err
		}
		var err error
		intent, err = engine.newSubmissionIntent(send.input)
		if err != nil {
			return Receipt{}, err
		}
	}
	requestDigest := StoreRequestDigest(input)
	imported := mailbox.ImportedMessage{
		RecipientDID: input.RecipientDID, SourceKey: input.Placement.SourceKey,
		Raw:      bytes.Clone(input.Raw),
		Keywords: append([]string(nil), input.Placement.Keywords...), DeliveredAt: engine.now().UTC(),
	}
	if !input.DeliveredAt.IsZero() {
		imported.DeliveredAt = input.DeliveredAt.UTC()
	}
	defer clear(imported.Raw)
	fingerprint := mailbox.ImportedFingerprint(imported)
	reader := engine.readSnapshot
	if engine.readStoreSnapshot != nil {
		reader = func(ctx context.Context) (Snapshot, error) { return engine.readStoreSnapshot(ctx, fingerprint) }
	}
	read := func(ctx context.Context) (Snapshot, error) {
		observation, observed := ctx.Value(storeObservationKey{}).(*storeObservation)
		if !observed {
			return engine.snapshot(ctx, reader)
		}
		attempts := &snapshotObservation{}
		result, err := engine.snapshot(context.WithValue(ctx, snapshotObservationKey{}, attempts), reader)
		observation.reads += attempts.attempts
		observation.retries += max(attempts.attempts-1, 0)
		if attempts.retryCategory != "" {
			observation.retryCategory, observation.retryUpstreamStatus = attempts.retryCategory, attempts.retryUpstreamStatus
		}
		return result, err
	}
	var folders []FolderState
	var current Snapshot
	var err error
	native := len(input.Placement.MailboxIDs) > 0
	if native {
		current, err = read(ctx)
		if err == nil {
			for _, id := range input.Placement.MailboxIDs {
				index := slices.IndexFunc(current.Folders, func(folder FolderState) bool { return folder.FolderID == id && !folder.Tombstone })
				if index < 0 {
					err = ErrConflict
					break
				}
				folders = append(folders, current.Folders[index])
			}
		}
	} else {
		folders, current, err = engine.ensureFolders(ctx, input.Placement.Folders, read)
	}
	defer clearSnapshot(&current)
	if err != nil {
		return Receipt{}, err
	}
	imported.Mailbox = folders[0].Name

	logicalID := mailbox.LogicalMessageID(input.RecipientDID, input.Placement.SourceKey, fingerprint)
	if input.submission != nil && (!hasSentFolder(folders) || intent.Record.LogicalMessageID != logicalID || intent.Record.Fingerprint != fingerprint) {
		return Receipt{}, ErrConflict
	}
	existingVersion, versionExists := findVersion(current, fingerprint)
	if versionExists {
		version := existingVersion
		if version.LogicalMessageID != logicalID || !bytes.Equal(version.Raw, input.Raw) {
			return Receipt{}, mailbox.ErrIntegrity
		}
	}
	prior, hasPrior := findState(current, logicalID)
	// Native Email content is immutable. A repeated creation can verify the
	// same version but must never edit or reselect a superseded source version.
	if native && hasPrior && (!versionExists || prior.Version != fingerprint) {
		return Receipt{}, ErrConflict
	}
	if versionExists && (input.Placement.SourceKey == "" || (hasPrior && prior.Version == fingerprint)) {
		if !hasPrior {
			return Receipt{}, mailbox.ErrIntegrity
		}
		exists, err := engine.storedStateRequestExists(ctx, prior, fingerprint, requestDigest)
		if err != nil {
			return Receipt{}, err
		}
		if !exists {
			return Receipt{}, ErrConflict
		}
		if send := input.submission; send != nil {
			if !slices.Equal(prior.MailboxIDs, input.Placement.MailboxIDs) || !slices.Equal(prior.Keywords, input.Placement.Keywords) {
				return Receipt{}, ErrConflict
			}
			if err := send.verify(current, intent); err != nil {
				return Receipt{}, err
			}
			selected, err := selectMessage(current, logicalID, fingerprint, false)
			if err != nil {
				return Receipt{}, err
			}
			*input.readback = selected
		}
		// Treat a retry as a no-op once the stored state request digest
		// matches. A delete or pending deletion stays in place. The existing
		// message bytes still count as committed.
		return engine.receipt(fingerprint, input.Raw), nil
	}
	if hasPrior && (prior.Tombstone || prior.DeletePending) {
		// Deletion is irreversible once its two-phase transition starts.
		// Appending or reselecting a live version from that head would
		// permanently invalidate the complete source, so reject before write.
		return Receipt{}, ErrConflict
	}
	if versionExists && !hasPrior {
		return Receipt{}, mailbox.ErrIntegrity
	}

	mailboxIDs := make([]string, 0, len(folders))
	for _, folder := range folders {
		mailboxIDs = append(mailboxIDs, folder.FolderID)
	}
	sort.Strings(mailboxIDs)
	keywords := append([]string(nil), input.Placement.Keywords...)
	sort.Strings(keywords)

	record := mailboxstate.RevisionRecord{
		Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: logicalID,
		OperationID: "initial", Parents: []string{}, Revision: 1, Version: fingerprint,
		MailboxIDs: mailboxIDs, Keywords: keywordAssignments(nil, keywords),
		CreatedAt: engine.now().UTC().Format(time.RFC3339Nano),
	}
	if input.DeletePending {
		record.DeletePending = new(bool)
		*record.DeletePending = true
	}
	if hasPrior {
		record.OperationID = "version-" + strings.TrimPrefix(fingerprint, "sha256-")
		if versionExists {
			record.OperationID = sourceReselectionOperationID(logicalID, fingerprint, prior.StateDigest)
		}
		record.Parents = append([]string(nil), prior.Heads...)
		record.Revision = prior.Height + 1
		record.Keywords = keywordAssignments(prior.Keywords, keywords)
	}
	revision, claim, err := buildStateCreates(engine.target.RepoDID, record, requestDigest)
	if err != nil {
		return Receipt{}, err
	}
	creates := []officialspaces.Create{revision, claim}
	if input.submission != nil {
		value, err := json.Marshal(intent.Record)
		if err != nil {
			return Receipt{}, err
		}
		creates = append(creates, officialspaces.Create{Collection: submissionstate.IntentCollection, RKey: intent.RKey, Value: value})
	}
	readback := ctx
	if !versionExists {
		recordStorePhase(ctx, "upload", "not_attempted")
		blob, err := engine.client.UploadMessageBlob(ctx, input.Raw)
		if err != nil {
			return Receipt{}, err
		}
		readback = officialspaces.WithUploadedMessageBlob(ctx, engine.client.Target(), blob.Ref.Link)
		pair, err := mailbox.NewMessagePair(imported, blob)
		if err != nil {
			return Receipt{}, err
		}
		messageValue, err := json.Marshal(pair.Message)
		if err != nil {
			return Receipt{}, err
		}
		creates = append([]officialspaces.Create{{Collection: mailbox.MessageCollection, RKey: pair.RKey, Value: messageValue}}, creates...)
	}
	recordStorePhase(ctx, "save", "unknown")
	if _, err := engine.client.CreateBatch(ctx, creates); err != nil {
		if errors.Is(err, officialspaces.ErrReauthorizationRequired) {
			// The PDS refused the grant before it saved anything.
			recordStorePhase(ctx, "save", "not_attempted")
		}
		if !errors.Is(err, repository.ErrExists) {
			return Receipt{}, err
		}
		recordStorePhase(ctx, "readback", "unknown")
		exists, inspectErr := engine.stateAppendExists(ctx, record, requestDigest)
		if inspectErr != nil {
			return Receipt{}, inspectErr
		}
		if !exists {
			return Receipt{}, ErrConflict
		}
	}
	recordStorePhase(ctx, "readback", "unknown")
	verified, err := read(readback)
	if err != nil {
		return Receipt{}, err
	}
	defer clearSnapshot(&verified)
	version, found := findVersion(verified, fingerprint)
	if !found || version.LogicalMessageID != logicalID || !bytes.Equal(version.Raw, input.Raw) {
		return Receipt{}, mailbox.ErrIntegrity
	}
	state, found := findState(verified, logicalID)
	if !found || state.Version != fingerprint || !slices.Equal(state.MailboxIDs, mailboxIDs) ||
		!slices.Equal(state.Keywords, keywords) || state.DeletePending != input.DeletePending {
		return Receipt{}, ErrConflict
	}
	if send := input.submission; send != nil {
		if err := send.verify(verified, intent); err != nil {
			return Receipt{}, err
		}
	}
	if input.readback != nil {
		selected, err := selectMessage(verified, logicalID, fingerprint, false)
		if err != nil {
			return Receipt{}, err
		}
		*input.readback = selected
	}
	return engine.receipt(fingerprint, input.Raw), nil
}

func (engine *OfficialEngine) storedStateRequestExists(
	ctx context.Context,
	state MessageState,
	version string,
	requestDigest string,
) (bool, error) {
	if len(state.Heads) == 0 || !strings.HasPrefix(requestDigest, "sha256-") ||
		!validLowerSHA256(strings.TrimPrefix(requestDigest, "sha256-")) {
		return false, mailbox.ErrIntegrity
	}
	target, records, err := engine.client.ReadSourceAuthenticatedRecords(ctx)
	if err != nil || target != engine.client.Target() || target.Origin != engine.target.Origin ||
		target.SpaceURI != engine.target.SpaceURI || target.RepoDID != engine.target.RepoDID || target.Epoch != engine.target.Epoch {
		return false, mailbox.ErrIntegrity
	}
	revisions := make(map[string]json.RawMessage)
	claims := make(map[string]json.RawMessage)
	seenPaths := make(map[string]struct{}, len(records))
	for _, stored := range records {
		path := stored.Collection + "\x00" + stored.RKey
		if _, duplicate := seenPaths[path]; duplicate {
			return false, mailbox.ErrIntegrity
		}
		seenPaths[path] = struct{}{}
		switch stored.Collection {
		case mailbox.MessageStateRevisionCollection:
			revisions[stored.RKey] = append(json.RawMessage(nil), stored.Value...)
		case mailbox.MessageStateOperationCollection:
			claims[stored.RKey] = append(json.RawMessage(nil), stored.Value...)
		}
	}
	queue := append([]string(nil), state.Heads...)
	seen := make(map[string]struct{}, len(queue))
	for len(queue) > 0 {
		rkey := queue[0]
		queue = queue[1:]
		if _, duplicate := seen[rkey]; duplicate {
			continue
		}
		if len(seen) >= maxStoredRequestRevisionTraversal {
			return false, mailbox.ErrIntegrity
		}
		seen[rkey] = struct{}{}
		storedRevision, exists := revisions[rkey]
		if !exists {
			return false, mailbox.ErrIntegrity
		}
		record, err := mailboxstate.DecodeRevisionRecord(storedRevision)
		if err != nil || record.LogicalMessageID != state.LogicalMessageID {
			return false, mailbox.ErrIntegrity
		}
		revision := mailboxstate.StateRevision{RKey: rkey, Record: record}
		expectedRKey, err := mailboxstate.StateRevisionRKey(engine.target.RepoDID, record)
		if err != nil || expectedRKey != rkey {
			return false, mailbox.ErrIntegrity
		}
		claimKey, err := mailboxstate.OperationClaimRKey(engine.target.RepoDID, state.LogicalMessageID, record.OperationID)
		if err != nil {
			return false, mailbox.ErrIntegrity
		}
		storedClaim, exists := claims[claimKey]
		if !exists {
			return false, mailbox.ErrIntegrity
		}
		claim, err := mailboxstate.DecodeOperationClaimRecord(storedClaim)
		if err != nil {
			return false, mailbox.ErrIntegrity
		}
		wantClaim, err := mailboxstate.NewOperationClaim(engine.target.RepoDID, revision, claim.RequestDigest)
		gotClaim := mailboxstate.OperationClaim{RKey: claimKey, Record: claim}
		if err != nil || mailboxstate.VerifyOperationClaimRetry(wantClaim, gotClaim) != nil {
			return false, mailbox.ErrIntegrity
		}
		if claim.RequestDigest == requestDigest {
			if record.Version != version {
				return false, mailbox.ErrIntegrity
			}
			return true, nil
		}
		queue = append(queue, record.Parents...)
	}
	return false, nil
}

func sourceReselectionOperationID(logicalID, fingerprint, stateDigest string) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("comail-source-version-reselection-v1\x00"))
	_, _ = hash.Write([]byte(logicalID))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(fingerprint))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(stateDigest))
	return "select-" + hex.EncodeToString(hash.Sum(nil))
}

func (engine *OfficialEngine) AppendState(ctx context.Context, mutation StateMutation) (MessageState, error) {
	if engine == nil {
		return MessageState{}, mailbox.ErrInvalidRecord
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	requestDigest := StateMutationRequestDigest(mutation)
	// Causal metadata authenticates these changes; message bytes are unchanged.
	reader := engine.readSnapshot
	if engine.readInventory != nil {
		reader = engine.readInventory
	}
	current, err := engine.snapshot(ctx, reader)
	if err != nil {
		return MessageState{}, err
	}
	defer clearSnapshot(&current)
	state, found := findState(current, mutation.LogicalMessageID)
	preconditionMatches := found && current.SnapshotID == mutation.SnapshotID && state.SnapshotID == mutation.SnapshotID &&
		state.HeadsDigest == mutation.ExpectedHeadsDigest && state.StateDigest == mutation.ExpectedStateDigest &&
		state.Height == mutation.ExpectedHeight && state.RevisionCount == mutation.ExpectedRevisionCount &&
		slices.Equal(state.Heads, mutation.ExpectedHeads)
	if !preconditionMatches {
		if found {
			replayed, exact, replayErr := engine.replayStateMutation(ctx, mutation, requestDigest, state)
			if replayErr != nil {
				return MessageState{}, replayErr
			}
			if exact {
				return replayed, nil
			}
		}
		return MessageState{}, ErrConflict
	}
	if state.Tombstone {
		// A reduced tombstone can never be resurrected. Repeated tombstones are
		// also rejected: they add no state and unnecessarily expand immutable
		// history.
		return MessageState{}, ErrConflict
	}
	if mutation.Tombstone && (mutation.Version != state.Version ||
		!slices.Equal(mutation.MailboxIDs, state.MailboxIDs) ||
		!slices.Equal(mutation.Keywords, state.Keywords) || mutation.DeletePending) {
		// Tombstone records carry no live assignments. The reducer retains the
		// existing version/folders/keywords and forces deletePending=false, so
		// require that exact projected result before the irreversible append.
		return MessageState{}, ErrConflict
	}
	selected, found := findVersion(current, mutation.Version)
	if !mutation.Tombstone && (!found || selected.LogicalMessageID != mutation.LogicalMessageID ||
		!liveFolderSet(current.Folders, mutation.MailboxIDs)) {
		return MessageState{}, mailbox.ErrInvalidRecord
	}

	record := mailboxstate.RevisionRecord{
		Type: mailbox.MessageStateRevisionCollection, LogicalMessageID: mutation.LogicalMessageID,
		OperationID: mutation.OperationID, Parents: append([]string(nil), mutation.ExpectedHeads...),
		Revision: mutation.ExpectedHeight + 1, CreatedAt: engine.now().UTC().Format(time.RFC3339Nano),
	}
	if mutation.Tombstone {
		record.Tombstone = true
	} else {
		record.Version = mutation.Version
		record.MailboxIDs = append([]string(nil), mutation.MailboxIDs...)
		record.Keywords = keywordAssignments(state.Keywords, mutation.Keywords)
		deletePending := mutation.DeletePending
		record.DeletePending = &deletePending
	}
	revision, claim, err := buildStateCreates(engine.target.RepoDID, record, requestDigest)
	if err != nil {
		return MessageState{}, err
	}
	if _, err := engine.client.CreateBatch(ctx, []officialspaces.Create{revision, claim}); err != nil {
		if !errors.Is(err, repository.ErrExists) {
			return MessageState{}, err
		}
		exists, inspectErr := engine.stateAppendExists(ctx, record, requestDigest)
		if inspectErr != nil {
			return MessageState{}, inspectErr
		}
		if !exists {
			return MessageState{}, ErrConflict
		}
	}
	verified, err := engine.snapshot(ctx, reader)
	if err != nil {
		return MessageState{}, err
	}
	defer clearSnapshot(&verified)
	result, found := findState(verified, mutation.LogicalMessageID)
	if !found || result.SnapshotID == mutation.SnapshotID || result.Version != mutation.Version ||
		!slices.Equal(result.MailboxIDs, mutation.MailboxIDs) || !slices.Equal(result.Keywords, mutation.Keywords) ||
		result.DeletePending != mutation.DeletePending || result.Tombstone != mutation.Tombstone ||
		result.Height != mutation.ExpectedHeight+1 || result.RevisionCount != mutation.ExpectedRevisionCount+1 {
		return MessageState{}, ErrConflict
	}
	return result, nil
}

// AppendFolder appends one custom folder mutation. Official Spaces does not
// offer compare-and-swap, so this engine serializes its mailbox writers while
// it verifies the complete source snapshot and appends the pair.
func (engine *OfficialEngine) AppendFolder(ctx context.Context, mutation FolderMutation) (FolderState, error) {
	if engine == nil || !validFolderMutation(engine.target, mutation) {
		return FolderState{}, mailbox.ErrInvalidRecord
	}
	engine.writeMu.Lock()
	defer engine.writeMu.Unlock()
	return engine.appendFolder(ctx, mutation)
}

func (engine *OfficialEngine) appendFolder(ctx context.Context, mutation FolderMutation) (FolderState, error) {
	folderID, err := folderMutationID(engine.target, mutation)
	if err != nil {
		return FolderState{}, err
	}
	// Causal metadata authenticates these changes; message bytes are unchanged.
	reader := engine.readSnapshot
	if engine.readInventory != nil {
		reader = engine.readInventory
	}
	current, err := engine.snapshot(ctx, reader)
	if err != nil {
		return FolderState{}, err
	}
	defer clearSnapshot(&current)
	state, found := findFolder(current, folderID)
	creating := mutation.ExpectedHeight == 0
	matches := current.SnapshotID == mutation.SnapshotID
	if creating {
		matches = matches && !found
	} else {
		matches = matches && found && state.SnapshotID == mutation.SnapshotID &&
			state.HeadsDigest == mutation.ExpectedHeadsDigest && state.StateDigest == mutation.ExpectedStateDigest &&
			state.Height == mutation.ExpectedHeight && state.RevisionCount == mutation.ExpectedRevisionCount &&
			slices.Equal(state.Heads, mutation.ExpectedHeads)
	}
	if !matches {
		replayed, exact, replayErr := engine.replayFolderMutation(ctx, mutation, folderID, current)
		if replayErr != nil {
			return FolderState{}, replayErr
		}
		if exact {
			return replayed, nil
		}
		return FolderState{}, ErrConflict
	}
	if creating {
		initial, initialErr := mailboxstate.CustomFolderInitialOperationID(mutation.Name)
		if initialErr != nil || mutation.OperationID != initial || folderNameConflict(current.Folders, "", mutation.Name) {
			return FolderState{}, ErrConflict
		}
		generation := uint64(1)
		for _, existing := range current.Folders {
			if existing.InitialName == "" {
				continue
			}
			oldName, oldErr := mailboxstate.CustomFolderInitialOperationID(existing.InitialName)
			if oldErr == nil && oldName == mutation.OperationID {
				generation = max(generation, existing.InitialNameGeneration+1)
			}
		}
		mutation.OperationID, err = mailboxstate.CustomFolderGenerationOperationID(mutation.Name, generation)
		if err != nil {
			return FolderState{}, err
		}
	} else {
		if state.Tombstone || state.Role != "" {
			return FolderState{}, ErrConflict
		}
		if mutation.Tombstone {
			if folderInUse(current.States, folderID) {
				return FolderState{}, ErrConflict
			}
		} else if folderNameConflict(current.Folders, folderID, mutation.Name) {
			return FolderState{}, ErrConflict
		}
	}

	record := mailboxstate.FolderRevisionRecord{
		Type: mailbox.FolderRevisionCollection, FolderID: folderID, OperationID: mutation.OperationID,
		Parents: append([]string{}, mutation.ExpectedHeads...), Revision: mutation.ExpectedHeight + 1,
		CreatedAt: engine.now().UTC().Format(time.RFC3339Nano), Tombstone: mutation.Tombstone,
	}
	if !mutation.Tombstone {
		record.Name = mutation.Name
	}
	revision, claim, err := buildFolderCreates(engine.target.RepoDID, record)
	if err != nil {
		return FolderState{}, err
	}
	if _, err := engine.client.CreateBatch(ctx, []officialspaces.Create{revision, claim}); err != nil {
		if !errors.Is(err, repository.ErrExists) {
			return FolderState{}, err
		}
		exists, inspectErr := engine.folderAppendExists(ctx, mailboxstate.FolderStateRevision{RKey: revision.RKey, Record: record})
		if inspectErr != nil {
			return FolderState{}, inspectErr
		}
		if !exists {
			return FolderState{}, ErrConflict
		}
	}
	verified, err := engine.snapshot(ctx, reader)
	if err != nil {
		return FolderState{}, err
	}
	defer clearSnapshot(&verified)
	result, found := findFolder(verified, folderID)
	if !found || !validFolderMutationResult(engine.target, mutation, result) || len(result.Heads) != 1 || result.Heads[0] != revision.RKey {
		return FolderState{}, ErrConflict
	}
	return result, nil
}

func folderMutationID(target Target, mutation FolderMutation) (string, error) {
	if mutation.ExpectedHeight != 0 {
		return mutation.FolderID, nil
	}
	folderID, err := folderIDFor(target.RepoDID, FolderSelection{SourceKey: mutation.SourceKey, Name: mutation.Name})
	if err != nil || (mutation.FolderID != "" && mutation.FolderID != folderID) {
		return "", mailbox.ErrInvalidRecord
	}
	return folderID, nil
}

func buildFolderCreates(repoDID string, record mailboxstate.FolderRevisionRecord) (officialspaces.Create, officialspaces.Create, error) {
	// Parents is a required JSON array. Preserve [] for a root revision instead
	// of letting a nil clone serialize as null.
	record.Parents = append([]string{}, record.Parents...)
	revision := mailboxstate.FolderStateRevision{Record: record}
	var err error
	revision.RKey, err = mailboxstate.FolderRevisionRKey(repoDID, record)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	claim, err := mailboxstate.NewFolderOperationClaim(repoDID, revision)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	revisionValue, err := json.Marshal(revision.Record)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	claimValue, err := json.Marshal(claim.Record)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	return officialspaces.Create{Collection: mailbox.FolderRevisionCollection, RKey: revision.RKey, Value: revisionValue},
		officialspaces.Create{Collection: mailbox.FolderOperationCollection, RKey: claim.RKey, Value: claimValue}, nil
}

func (engine *OfficialEngine) folderAppendExists(ctx context.Context, expected mailboxstate.FolderStateRevision) (bool, error) {
	claimKey, err := mailboxstate.FolderOperationClaimRKey(engine.target.RepoDID, expected.Record.FolderID, expected.Record.OperationID)
	if err != nil {
		return false, err
	}
	storedClaim, err := engine.client.InspectRecord(ctx, mailbox.FolderOperationCollection, claimKey)
	if errors.Is(err, repository.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	claim, err := mailboxstate.DecodeFolderOperationClaimRecord(storedClaim.Value)
	if err != nil {
		return false, mailbox.ErrIntegrity
	}
	storedRevision, err := engine.client.InspectRecord(ctx, mailbox.FolderRevisionCollection, claim.RevisionRKey)
	if err != nil {
		return false, err
	}
	record, err := mailboxstate.DecodeFolderRevisionRecord(storedRevision.Value)
	if err != nil {
		return false, mailbox.ErrIntegrity
	}
	actual := mailboxstate.FolderStateRevision{RKey: storedRevision.RKey, Record: record}
	wantClaim, err := mailboxstate.NewFolderOperationClaim(engine.target.RepoDID, actual)
	gotClaim := mailboxstate.FolderOperationClaim{RKey: storedClaim.RKey, Record: claim}
	if err != nil || mailboxstate.VerifyFolderOperationClaimRetry(wantClaim, gotClaim) != nil ||
		mailboxstate.VerifyFolderRevisionRetry(engine.target.RepoDID, expected, actual) != nil {
		return false, ErrConflict
	}
	return true, nil
}

func (engine *OfficialEngine) replayFolderMutation(ctx context.Context, mutation FolderMutation, folderID string, current Snapshot) (FolderState, bool, error) {
	operationID := mutation.OperationID
	if mutation.ExpectedHeight == 0 {
		state, found := findFolder(current, folderID)
		if !found || state.InitialName != mutation.Name || state.InitialNameGeneration == 0 {
			return FolderState{}, false, nil
		}
		var err error
		operationID, err = mailboxstate.CustomFolderGenerationOperationID(mutation.Name, state.InitialNameGeneration)
		if err != nil {
			return FolderState{}, false, err
		}
	}
	record := mailboxstate.FolderRevisionRecord{
		Type: mailbox.FolderRevisionCollection, FolderID: folderID, OperationID: operationID,
		Parents: append([]string{}, mutation.ExpectedHeads...), Revision: mutation.ExpectedHeight + 1,
		Tombstone: mutation.Tombstone,
	}
	if !mutation.Tombstone {
		record.Name = mutation.Name
	}
	revision := mailboxstate.FolderStateRevision{Record: record}
	var err error
	revision.RKey, err = mailboxstate.FolderRevisionRKey(engine.target.RepoDID, record)
	if err != nil {
		return FolderState{}, false, err
	}
	exists, err := engine.folderAppendExists(ctx, revision)
	if errors.Is(err, repository.ErrNotFound) || (err == nil && !exists) {
		return FolderState{}, false, nil
	}
	if err != nil {
		return FolderState{}, false, err
	}
	state, found := findFolder(current, folderID)
	return state, found && validFolderMutationResult(engine.target, mutation, state), nil
}

// The caller owns the returned snapshot and must clear its message bytes.
func (engine *OfficialEngine) ensureFolders(ctx context.Context, selections []FolderSelection, read snapshotReader) ([]FolderState, Snapshot, error) {
	current, err := read(ctx)
	owned := true
	defer func() {
		if owned {
			clearSnapshot(&current)
		}
	}()
	if errors.Is(err, officialspaces.ErrUnwrittenRepository) {
		standards := make([]FolderSelection, 0, len(standardFolders))
		for _, standard := range standardFolders {
			standards = append(standards, FolderSelection{SourceKey: "role:" + standard.Role, Name: standard.Name, Role: standard.Role})
		}
		if err := engine.ensureInitialFolderRecords(ctx, standards, false); err != nil {
			return nil, Snapshot{}, err
		}
		current, err = read(ctx)
	}
	if err != nil {
		return nil, Snapshot{}, err
	}
	if err := validateStandardFolderSet(engine.target.RepoDID, current.Folders); err != nil {
		return nil, Snapshot{}, err
	}
	// This authenticated metadata proves existing folder claims and
	// also supplies Store's pre-write message state. No per-folder lookups or
	// second full read are needed for an already initialized mailbox.
	byID := make(map[string]FolderState, len(current.Folders))
	for _, folder := range current.Folders {
		byID[folder.FolderID] = folder
	}
	selected := make(map[string]struct{}, len(selections))
	selectedActual := make(map[string]struct{}, len(selections))
	resolved := make(map[string]string, len(selections))
	missing := make([]FolderSelection, 0, len(selections))
	for _, selection := range selections {
		folderID, err := folderIDFor(engine.target.RepoDID, selection)
		if err != nil {
			return nil, Snapshot{}, err
		}
		if _, duplicate := selected[folderID]; duplicate {
			return nil, Snapshot{}, mailbox.ErrInvalidRecord
		}
		selected[folderID] = struct{}{}
		if prior, exists := byID[folderID]; exists {
			if prior.Name != selection.Name || prior.Role != selection.Role || prior.Tombstone {
				return nil, Snapshot{}, mailbox.ErrInvalidRecord
			}
			if _, duplicate := selectedActual[folderID]; duplicate {
				return nil, Snapshot{}, mailbox.ErrInvalidRecord
			}
			selectedActual[folderID] = struct{}{}
			resolved[folderID] = folderID
			continue
		}
		if selection.Role != "" {
			return nil, Snapshot{}, mailbox.ErrInvalidRecord
		}
		if existing, exact := exactLiveFolder(current.Folders, selection.Name, selection.Role); exact {
			if _, duplicate := selectedActual[existing.FolderID]; duplicate {
				return nil, Snapshot{}, mailbox.ErrInvalidRecord
			}
			selectedActual[existing.FolderID] = struct{}{}
			resolved[folderID] = existing.FolderID
			continue
		}
		if folderNameRecorded(current.Folders, selection.Name) {
			return nil, Snapshot{}, mailbox.ErrInvalidRecord
		}
		if _, err := mailboxstate.CustomFolderInitialOperationID(selection.Name); err != nil {
			return nil, Snapshot{}, err
		}
		for _, pending := range missing {
			if strings.EqualFold(pending.Name, selection.Name) {
				return nil, Snapshot{}, mailbox.ErrInvalidRecord
			}
		}
		if _, duplicate := selectedActual[folderID]; duplicate {
			return nil, Snapshot{}, mailbox.ErrInvalidRecord
		}
		selectedActual[folderID] = struct{}{}
		resolved[folderID] = folderID
		missing = append(missing, selection)
	}
	if len(missing) > 0 {
		if err := engine.ensureInitialFolderRecords(ctx, missing, false); err != nil {
			return nil, Snapshot{}, err
		}
		verified, err := read(ctx)
		if err != nil {
			return nil, Snapshot{}, err
		}
		clearSnapshot(&current)
		current = verified
		byID = make(map[string]FolderState, len(verified.Folders))
		for _, folder := range verified.Folders {
			byID[folder.FolderID] = folder
		}
	}
	result := make([]FolderState, 0, len(selections))
	for _, selection := range selections {
		folderID, _ := folderIDFor(engine.target.RepoDID, selection)
		folder, exists := byID[resolved[folderID]]
		if !exists || folder.Name != selection.Name || folder.Role != selection.Role || folder.Tombstone {
			return nil, Snapshot{}, mailbox.ErrIntegrity
		}
		result = append(result, folder)
	}
	owned = false
	return result, current, nil
}

func (engine *OfficialEngine) ensureInitialFolderRecords(ctx context.Context, selections []FolderSelection, retried bool) error {
	creates := make([]officialspaces.Create, 0, len(selections)*2)
	for _, selection := range selections {
		folderID, err := folderIDFor(engine.target.RepoDID, selection)
		if err != nil {
			return err
		}
		expected, revisionCreate, claimCreate, err := engine.initialFolderCreates(selection, folderID)
		if err != nil {
			return err
		}
		exists, err := engine.folderInitializationExists(ctx, expected)
		if err != nil {
			return err
		}
		if !exists {
			creates = append(creates, revisionCreate, claimCreate)
		}
	}
	if len(creates) == 0 {
		return nil
	}
	if _, err := engine.client.CreateBatch(ctx, creates); err != nil {
		if !errors.Is(err, repository.ErrExists) || retried {
			return err
		}
		// A racing initializer may have won. Verify every deterministic
		// operation claim once; repeated collisions fail closed.
		return engine.ensureInitialFolderRecords(ctx, selections, true)
	}
	return nil
}

func (engine *OfficialEngine) initialFolderCreates(
	selection FolderSelection,
	folderID string,
) (mailboxstate.FolderStateRevision, officialspaces.Create, officialspaces.Create, error) {
	operationID := "initial"
	if selection.Role == "" {
		var err error
		operationID, err = mailboxstate.CustomFolderInitialOperationID(selection.Name)
		if err != nil {
			return mailboxstate.FolderStateRevision{}, officialspaces.Create{}, officialspaces.Create{}, err
		}
	}
	revision := mailboxstate.FolderStateRevision{Record: mailboxstate.FolderRevisionRecord{
		Type: mailbox.FolderRevisionCollection, FolderID: folderID, OperationID: operationID,
		Parents: []string{}, Revision: 1, Name: selection.Name, Role: selection.Role,
		CreatedAt: engine.now().UTC().Format(time.RFC3339Nano),
	}}
	var err error
	revision.RKey, err = mailboxstate.FolderRevisionRKey(engine.target.RepoDID, revision.Record)
	if err != nil {
		return mailboxstate.FolderStateRevision{}, officialspaces.Create{}, officialspaces.Create{}, err
	}
	claim, err := mailboxstate.NewFolderOperationClaim(engine.target.RepoDID, revision)
	if err != nil {
		return mailboxstate.FolderStateRevision{}, officialspaces.Create{}, officialspaces.Create{}, err
	}
	revisionValue, err := json.Marshal(revision.Record)
	if err != nil {
		return mailboxstate.FolderStateRevision{}, officialspaces.Create{}, officialspaces.Create{}, err
	}
	claimValue, err := json.Marshal(claim.Record)
	if err != nil {
		return mailboxstate.FolderStateRevision{}, officialspaces.Create{}, officialspaces.Create{}, err
	}
	return revision,
		officialspaces.Create{Collection: mailbox.FolderRevisionCollection, RKey: revision.RKey, Value: revisionValue},
		officialspaces.Create{Collection: mailbox.FolderOperationCollection, RKey: claim.RKey, Value: claimValue}, nil
}

func (engine *OfficialEngine) folderInitializationExists(ctx context.Context, expected mailboxstate.FolderStateRevision) (bool, error) {
	claimKey, err := mailboxstate.FolderOperationClaimRKey(engine.target.RepoDID, expected.Record.FolderID, expected.Record.OperationID)
	if err != nil {
		return false, err
	}
	storedClaim, err := engine.client.InspectRecord(ctx, mailbox.FolderOperationCollection, claimKey)
	if errors.Is(err, repository.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	claim, err := mailboxstate.DecodeFolderOperationClaimRecord(storedClaim.Value)
	if err != nil || claim.FolderID != expected.Record.FolderID || claim.OperationID != expected.Record.OperationID {
		return false, mailbox.ErrIntegrity
	}
	storedRevision, err := engine.client.InspectRecord(ctx, mailbox.FolderRevisionCollection, claim.RevisionRKey)
	if err != nil {
		return false, err
	}
	record, err := mailboxstate.DecodeFolderRevisionRecord(storedRevision.Value)
	if err != nil {
		return false, mailbox.ErrIntegrity
	}
	actual := mailboxstate.FolderStateRevision{RKey: storedRevision.RKey, Record: record}
	if mailboxstate.VerifyFolderRevisionRetry(engine.target.RepoDID, expected, actual) != nil {
		return false, mailbox.ErrIntegrity
	}
	return true, nil
}

func (engine *OfficialEngine) stateAppendExists(
	ctx context.Context,
	expected mailboxstate.RevisionRecord,
	requestDigest string,
) (bool, error) {
	actual, exists, err := engine.inspectStateAppend(ctx, expected.LogicalMessageID, expected.OperationID, requestDigest)
	if err != nil || !exists {
		return false, err
	}
	expectedRevision := mailboxstate.StateRevision{Record: expected}
	expectedRevision.RKey, err = mailboxstate.StateRevisionRKey(engine.target.RepoDID, expected)
	if err != nil {
		return false, err
	}
	if mailboxstate.VerifyRevisionRetry(engine.target.RepoDID, expectedRevision, actual) != nil {
		return false, ErrConflict
	}
	return true, nil
}

func (engine *OfficialEngine) inspectStateAppend(
	ctx context.Context,
	logicalMessageID string,
	operationID string,
	requestDigest string,
) (mailboxstate.StateRevision, bool, error) {
	claimKey, err := mailboxstate.OperationClaimRKey(engine.target.RepoDID, logicalMessageID, operationID)
	if err != nil {
		return mailboxstate.StateRevision{}, false, err
	}
	storedClaim, err := engine.client.InspectRecord(ctx, mailbox.MessageStateOperationCollection, claimKey)
	if errors.Is(err, repository.ErrNotFound) {
		return mailboxstate.StateRevision{}, false, nil
	}
	if err != nil {
		return mailboxstate.StateRevision{}, false, err
	}
	claim, err := mailboxstate.DecodeOperationClaimRecord(storedClaim.Value)
	if err != nil || claim.LogicalMessageID != logicalMessageID {
		return mailboxstate.StateRevision{}, false, mailbox.ErrIntegrity
	}
	if claim.OperationID != operationID || claim.RequestDigest != requestDigest {
		return mailboxstate.StateRevision{}, false, ErrConflict
	}
	storedRevision, err := engine.client.InspectRecord(ctx, mailbox.MessageStateRevisionCollection, claim.RevisionRKey)
	if err != nil {
		return mailboxstate.StateRevision{}, false, err
	}
	record, err := mailboxstate.DecodeRevisionRecord(storedRevision.Value)
	if err != nil {
		return mailboxstate.StateRevision{}, false, mailbox.ErrIntegrity
	}
	actual := mailboxstate.StateRevision{RKey: storedRevision.RKey, Record: record}
	wantClaim, err := mailboxstate.NewOperationClaim(engine.target.RepoDID, actual, requestDigest)
	if err != nil {
		return mailboxstate.StateRevision{}, false, mailbox.ErrIntegrity
	}
	gotClaim := mailboxstate.OperationClaim{RKey: storedClaim.RKey, Record: claim}
	if mailboxstate.VerifyOperationClaimRetry(wantClaim, gotClaim) != nil {
		return mailboxstate.StateRevision{}, false, mailbox.ErrIntegrity
	}
	return actual, true, nil
}

func (engine *OfficialEngine) replayStateMutation(
	ctx context.Context,
	mutation StateMutation,
	requestDigest string,
	current MessageState,
) (MessageState, bool, error) {
	revision, exists, err := engine.inspectStateAppend(ctx, mutation.LogicalMessageID, mutation.OperationID, requestDigest)
	if err != nil || !exists {
		return MessageState{}, false, err
	}
	record := revision.Record
	if record.LogicalMessageID != mutation.LogicalMessageID || record.OperationID != mutation.OperationID ||
		record.Revision != mutation.ExpectedHeight+1 || !slices.Equal(record.Parents, mutation.ExpectedHeads) ||
		record.Tombstone != mutation.Tombstone {
		return MessageState{}, false, nil
	}
	if mutation.Tombstone {
		if record.Version != "" || len(record.MailboxIDs) != 0 || len(record.Keywords) != 0 || record.DeletePending != nil {
			return MessageState{}, false, nil
		}
	} else if record.Version != mutation.Version || !slices.Equal(record.MailboxIDs, mutation.MailboxIDs) ||
		record.DeletePending == nil || *record.DeletePending != mutation.DeletePending ||
		!slices.Equal(presentKeywords(record.Keywords), mutation.Keywords) {
		return MessageState{}, false, nil
	}
	if current.SnapshotID == mutation.SnapshotID || current.Version != mutation.Version ||
		!slices.Equal(current.MailboxIDs, mutation.MailboxIDs) || !slices.Equal(current.Keywords, mutation.Keywords) ||
		current.DeletePending != mutation.DeletePending || current.Tombstone != mutation.Tombstone ||
		current.Height != mutation.ExpectedHeight+1 || current.RevisionCount != mutation.ExpectedRevisionCount+1 ||
		len(current.Heads) != 1 || current.Heads[0] != revision.RKey {
		return MessageState{}, false, nil
	}
	return current, true, nil
}

func presentKeywords(assignments []mailboxstate.KeywordAssignment) []string {
	result := make([]string, 0, len(assignments))
	for _, assignment := range assignments {
		if assignment.Present {
			result = append(result, assignment.Name)
		}
	}
	return result
}

func readOfficialSnapshot(ctx context.Context, client *officialspaces.Client, target Target) (Snapshot, error) {
	source, err := mailboxstate.ReadOfficialSpacesRecoverySource(ctx, client)
	if err != nil {
		return Snapshot{}, err
	}
	defer source.Close()
	summary := source.Summary()
	if summary.Target != client.Target() || summary.Target.Origin != target.Origin || summary.Target.SpaceURI != target.SpaceURI ||
		summary.Target.RepoDID != target.RepoDID || summary.Target.Epoch != target.Epoch {
		return Snapshot{}, repository.ErrTarget
	}
	snapshot := Snapshot{
		Version: ProtocolVersion, Target: target, Revision: summary.Revision,
		SnapshotID: summary.SnapshotID, ManifestSHA256: summary.ManifestSHA256,
	}
	for _, folder := range source.Folders() {
		snapshot.Folders = append(snapshot.Folders, FolderState(folder))
	}
	for _, state := range source.MessageStates() {
		snapshot.States = append(snapshot.States, MessageState(state))
	}
	err = source.VisitMessages(ctx, func(message mailboxstate.ContentVerifiedMessage) error {
		version, raw, openErr := message.Open()
		if openErr != nil {
			return openErr
		}
		snapshot.Messages = append(snapshot.Messages, MessageVersion{
			URI:  target.SpaceURI + "/" + target.RepoDID + "/" + mailbox.MessageCollection + "/" + version.RKey,
			RKey: version.RKey, Fingerprint: version.RKey, LogicalMessageID: version.Record.LogicalMessageID,
			SourceKey: version.Record.SourceKey, DeliveredAt: version.Record.DeliveredAt, SHA256: version.Record.SHA256,
			Size: version.Record.Size, Raw: raw,
		})
		return nil
	})
	if err != nil || source.ValidateSeal() != nil {
		clearSnapshot(&snapshot)
		if err != nil {
			return Snapshot{}, err
		}
		return Snapshot{}, mailbox.ErrIntegrity
	}
	sort.Slice(snapshot.Folders, func(left, right int) bool { return snapshot.Folders[left].FolderID < snapshot.Folders[right].FolderID })
	sort.Slice(snapshot.Messages, func(left, right int) bool { return snapshot.Messages[left].RKey < snapshot.Messages[right].RKey })
	sort.Slice(snapshot.States, func(left, right int) bool {
		return snapshot.States[left].LogicalMessageID < snapshot.States[right].LogicalMessageID
	})
	return snapshot, nil
}

func buildStateCreates(
	repoDID string,
	record mailboxstate.RevisionRecord,
	requestDigest string,
) (officialspaces.Create, officialspaces.Create, error) {
	revision := mailboxstate.StateRevision{Record: record}
	var err error
	revision.RKey, err = mailboxstate.StateRevisionRKey(repoDID, record)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	claim, err := mailboxstate.NewOperationClaim(repoDID, revision, requestDigest)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	revisionValue, err := json.Marshal(revision.Record)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	claimValue, err := json.Marshal(claim.Record)
	if err != nil {
		return officialspaces.Create{}, officialspaces.Create{}, err
	}
	return officialspaces.Create{Collection: mailbox.MessageStateRevisionCollection, RKey: revision.RKey, Value: revisionValue},
		officialspaces.Create{Collection: mailbox.MessageStateOperationCollection, RKey: claim.RKey, Value: claimValue}, nil
}

func folderIDFor(repoDID string, selection FolderSelection) (string, error) {
	if selection.SourceKey == "" || selection.Name == "" || len(selection.SourceKey) > 512 || len(selection.Name) > 255 ||
		strings.ContainsAny(selection.SourceKey+selection.Name+selection.Role, "\r\n\x00") {
		return "", mailbox.ErrInvalidRecord
	}
	if selection.Role != "" {
		for _, standard := range standardFolders {
			if selection.Role == standard.Role && selection.Name == standard.Name {
				return mailboxstate.StandardFolderID(repoDID, selection.Role)
			}
		}
		return "", mailbox.ErrInvalidRecord
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("comail-portable-folder-v1\x00"))
	_, _ = hash.Write([]byte(repoDID))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(selection.SourceKey))
	return "folder-" + hex.EncodeToString(hash.Sum(nil)), nil
}

func keywordAssignments(current, desired []string) []mailboxstate.KeywordAssignment {
	wanted := make(map[string]bool, len(current)+len(desired))
	for _, keyword := range current {
		wanted[keyword] = false
	}
	for _, keyword := range desired {
		wanted[keyword] = true
	}
	keys := make([]string, 0, len(wanted))
	for keyword := range wanted {
		keys = append(keys, keyword)
	}
	sort.Strings(keys)
	result := make([]mailboxstate.KeywordAssignment, 0, len(keys))
	for _, keyword := range keys {
		result = append(result, mailboxstate.KeywordAssignment{Name: keyword, Present: wanted[keyword]})
	}
	return result
}

func findVersion(snapshot Snapshot, rkey string) (MessageVersion, bool) {
	for _, version := range snapshot.Messages {
		if version.RKey == rkey {
			return version, true
		}
	}
	return MessageVersion{}, false
}

func findState(snapshot Snapshot, logicalID string) (MessageState, bool) {
	for _, state := range snapshot.States {
		if state.LogicalMessageID == logicalID {
			return state, true
		}
	}
	return MessageState{}, false
}

func findFolder(snapshot Snapshot, folderID string) (FolderState, bool) {
	for _, folder := range snapshot.Folders {
		if folder.FolderID == folderID {
			return folder, true
		}
	}
	return FolderState{}, false
}

func liveFolderSet(folders []FolderState, selected []string) bool {
	available := make(map[string]bool, len(folders))
	for _, folder := range folders {
		available[folder.FolderID] = !folder.Tombstone
	}
	if len(selected) == 0 {
		return false
	}
	for _, folderID := range selected {
		if !available[folderID] {
			return false
		}
	}
	return true
}

func folderNameRecorded(folders []FolderState, name string) bool {
	for _, folder := range folders {
		if strings.EqualFold(folder.Name, name) {
			return true
		}
	}
	return false
}

func folderNameConflict(folders []FolderState, folderID, name string) bool {
	for _, folder := range folders {
		if !folder.Tombstone && folder.FolderID != folderID && strings.EqualFold(folder.Name, name) {
			return true
		}
	}
	return false
}

func folderInUse(states []MessageState, folderID string) bool {
	for _, state := range states {
		if state.Tombstone {
			continue
		}
		for _, mailboxID := range state.MailboxIDs {
			if mailboxID == folderID {
				return true
			}
		}
	}
	return false
}

func exactLiveFolder(folders []FolderState, name, role string) (FolderState, bool) {
	var result FolderState
	found := false
	for _, folder := range folders {
		if folder.Tombstone || folder.Name != name || folder.Role != role {
			continue
		}
		if found {
			return FolderState{}, false
		}
		result, found = folder, true
	}
	return result, found
}

func (engine *OfficialEngine) receipt(fingerprint string, raw []byte) Receipt {
	return Receipt{
		Target: engine.target, Fingerprint: fingerprint, SHA256: mailbox.RawSHA256(raw),
		Size: int64(len(raw)), Verified: true,
	}
}

func clearSnapshot(snapshot *Snapshot) {
	if snapshot == nil {
		return
	}
	for index := range snapshot.Messages {
		clear(snapshot.Messages[index].Raw)
		snapshot.Messages[index].Raw = nil
	}
}

func validCertificatePin(value string, allowUncertified bool) bool {
	if value == "" {
		return allowUncertified
	}
	return validLowerSHA256(value)
}

func validLowerSHA256(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && value == strings.ToLower(value)
}

var _ Engine = (*OfficialEngine)(nil)

func (target Target) String() string { return "authorityv3.Target(redacted)" }

func (target Target) GoString() string { return target.String() }

func (snapshot Snapshot) String() string {
	return fmt.Sprintf("authorityv3.Snapshot(folders=%d,messages=%d,states=%d)", len(snapshot.Folders), len(snapshot.Messages), len(snapshot.States))
}

func (snapshot Snapshot) GoString() string { return snapshot.String() }

func retryableSnapshotRead(err error) bool {
	for _, terminal := range []error{context.Canceled, context.DeadlineExceeded, repository.ErrUnauthorized, repository.ErrRevoked, repository.ErrTarget, officialspaces.ErrReauthorizationRequired, mailbox.ErrIntegrity, mailbox.ErrMessageTooLarge, mailboxstate.ErrResourceLimit, mailboxstate.ErrSourceReduction, officialspaces.ErrReadFailed} {
		if errors.Is(err, terminal) {
			return false
		}
	}
	if errors.Is(err, officialspaces.ErrSourceChanged) {
		return true
	}
	if errors.Is(err, officialspaces.ErrSnapshotVerification) {
		return false
	}
	if errors.Is(err, officialspaces.ErrReadUnavailable) {
		return true
	}
	var provider *officialspaces.ProviderError
	return errors.As(err, &provider) && (provider.Status == 502 || provider.Status == 503 || provider.Status == 504)
}

// Store reads all authenticated state but downloads only the message being
// saved. Full mailbox recovery still uses readOfficialSnapshot.
func (engine *OfficialEngine) storeSnapshot(fingerprint string, state *mailboxstate.ReducedSourceState, raw []byte) (Snapshot, error) {
	meta, err := state.StoreMetadata()
	if err != nil {
		clear(raw)
		return Snapshot{}, err
	}
	target := engine.target
	if meta.Target != engine.client.Target() || meta.Target.Origin != target.Origin || meta.Target.SpaceURI != target.SpaceURI || meta.Target.RepoDID != target.RepoDID || meta.Target.Epoch != target.Epoch {
		clear(raw)
		return Snapshot{}, repository.ErrTarget
	}
	result := storeSnapshot(meta, target, fingerprint, raw)
	result.submission = state.Submission
	return result, nil
}

func storeSnapshot(meta mailboxstate.StoreMetadata, target Target, fingerprint string, raw []byte) Snapshot {
	result := Snapshot{Version: ProtocolVersion, Target: target, Revision: meta.Revision, SnapshotID: meta.SnapshotID}
	for _, folder := range meta.Folders {
		result.Folders = append(result.Folders, FolderState(folder))
	}
	for _, reduced := range meta.States {
		result.States = append(result.States, MessageState(reduced))
	}
	for _, message := range meta.Messages {
		version := MessageVersion{URI: target.SpaceURI + "/" + target.RepoDID + "/" + mailbox.MessageCollection + "/" + message.RKey, RKey: message.RKey, Fingerprint: message.RKey, LogicalMessageID: message.Record.LogicalMessageID, SourceKey: message.Record.SourceKey, DeliveredAt: message.Record.DeliveredAt, SHA256: message.Record.SHA256, Size: message.Record.Size}
		if message.RKey == fingerprint {
			version.Raw = raw
			version.blobCID = message.Record.Raw.Ref.Link
		}
		result.Messages = append(result.Messages, version)
	}
	return result
}
