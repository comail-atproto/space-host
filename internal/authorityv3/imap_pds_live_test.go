package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/imapstore"
	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

// This opt-in test uses only a disposable loopback PDS. Owner JWT writes
// bypass member consent; delegated reads verify the signed PDS source.
// It does not certify hosted grants, an external IMAP client or deployment.
func TestIMAPIdentitiesAgainstLocalPDS(t *testing.T) {
	ctx, target, source, newAdapter := newLocalIMAPPDSFixture(t)
	started := time.Now()
	engine := newAdapter()
	if err := engine.InitializeMailbox(ctx); err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nBcc: carol@example.test\r\nSubject: synthetic IMAP recovery\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=copy-test\r\n\r\n--copy-test\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\nAAECA/8=\r\n--copy-test--\r\n")
	internalDate := time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)
	input := StoreInput{RecipientDID: target.RepoDID, Raw: raw, DeliveredAt: internalDate, Placement: Placement{SourceKey: fmt.Sprintf("imap-test-%d", time.Now().UnixNano()), Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}}
	receipt, err := engine.Store(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	source.dropCollection = "email.atmos.imapIdentity"
	folderID := standardFolderID(target.RepoDID, "inbox")
	first, err := engine.IMAPMailbox(ctx, folderID)
	if err != nil {
		t.Fatalf("first view: %v", err)
	}
	if source.dropCollection != "" || len(first.Messages) != 1 || first.Messages[0].UID != 1 || first.UIDNext != 2 {
		t.Fatal("lost-reply recovery did not preserve first UID")
	}
	t.Logf("lost identity-write reply recovered after %s", time.Since(started))
	engine = newAdapter()
	fresh, err := engine.IMAPMailbox(ctx, folderID)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.UIDValidity != first.UIDValidity || len(fresh.Messages) != 1 || fresh.Messages[0].UID != 1 {
		t.Fatal("fresh adapter changed identities")
	}
	mutation := func(view imapstore.MailboxView, op string, folders, keywords []string) {
		t.Helper()
		state := view.Messages[0].State
		_, err := engine.AppendState(ctx, StateMutation{SnapshotID: view.SnapshotID, LogicalMessageID: state.LogicalMessageID, OperationID: op, ExpectedHeads: state.Heads, ExpectedHeadsDigest: state.HeadsDigest, ExpectedStateDigest: state.StateDigest, ExpectedHeight: state.Height, ExpectedRevisionCount: state.RevisionCount, Version: state.Version, MailboxIDs: folders, Keywords: keywords})
		if err != nil {
			t.Fatal(err)
		}
	}
	mutation(fresh, "imap-seen", []string{folderID}, []string{"$seen"})
	seen, err := engine.IMAPMailbox(ctx, folderID)
	if err != nil || len(seen.Messages) != 1 || seen.Messages[0].UID != 1 {
		t.Fatalf("flag changed UID: %v", err)
	}
	archiveID := standardFolderID(target.RepoDID, "archive")
	mutation(seen, "imap-move", []string{archiveID}, nil)
	empty, err := engine.IMAPMailbox(ctx, folderID)
	if err != nil || len(empty.Messages) != 0 || empty.UIDNext != 2 {
		t.Fatalf("expunge lost UID history: %v", err)
	}
	archived, err := engine.IMAPMailbox(ctx, archiveID)
	if err != nil {
		t.Fatal(err)
	}
	mutation(archived, "imap-back", []string{folderID}, nil)
	engine = newAdapter()
	restored, err := engine.IMAPMailbox(ctx, folderID)
	if err != nil || len(restored.Messages) != 1 || restored.Messages[0].UID != 2 || restored.UIDNext != 3 || restored.UIDValidity != first.UIDValidity {
		t.Fatalf("readd reused UID: %v", err)
	}
	read, err := engine.ReadIMAPMessage(ctx, restored.Messages[0].State.LogicalMessageID, receipt.Fingerprint)
	if err != nil || !bytes.Equal(read.Message.Raw, raw) || read.DeliveredAt != internalDate.Format(time.RFC3339Nano) {
		t.Fatalf("PDS mail changed: %v", err)
	}
	clear(read.Message.Raw)
	input.DeliveredAt = internalDate.Add(time.Second)
	if _, err := engine.Store(ctx, input); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed internal date replayed the old store: %v", err)
	}
	current := restored.Messages[0].State
	_, err = engine.AppendState(ctx, StateMutation{SnapshotID: restored.SnapshotID, LogicalMessageID: current.LogicalMessageID, OperationID: "imap-copy-flags", ExpectedHeads: current.Heads, ExpectedHeadsDigest: current.HeadsDigest, ExpectedStateDigest: current.StateDigest, ExpectedHeight: current.Height, ExpectedRevisionCount: current.RevisionCount, Version: current.Version, MailboxIDs: []string{folderID}, Keywords: []string{"$seen"}, DeletePending: true})
	if err != nil {
		t.Fatal(err)
	}
	restored, err = engine.IMAPMailbox(ctx, folderID)
	if err != nil || len(restored.Messages) != 1 || !restored.Messages[0].State.DeletePending {
		t.Fatalf("mark source deleted: %v", err)
	}
	copyInput := imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy-live", SnapshotID: restored.SnapshotID, SourceFolderID: folderID, SourceUIDValidity: restored.UIDValidity, DestinationFolderID: archiveID, Items: []imapCopyItem{{UID: restored.Messages[0].UID, LogicalMessageID: restored.Messages[0].State.LogicalMessageID, Version: restored.Messages[0].State.Version}}}
	staleCopy := copyInput
	staleCopy.OperationID = "copy-stale-uid"
	staleCopy.Items = append([]imapCopyItem(nil), copyInput.Items...)
	staleCopy.Items[0].UID = 1
	if _, err := engine.CopyIMAP(ctx, staleCopy); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale source UID: %v", err)
	}
	source.dropCollection = "email.atmos.imapIdentity"
	copied, err := engine.CopyIMAP(ctx, copyInput)
	if err != nil || source.dropCollection != "" || len(copied.Items) != 1 || copied.Items[0].LogicalMessageID == copyInput.Items[0].LogicalMessageID {
		t.Fatalf("copy and lost reply recovery: %+v %v", copied, err)
	}
	engine = newAdapter()
	replayed, err := engine.CopyIMAP(ctx, copyInput)
	if err != nil || len(replayed.Items) != 1 || replayed.Items[0] != copied.Items[0] || replayed.UIDValidity != copied.UIDValidity {
		t.Fatalf("copy replay: %+v %v", replayed, err)
	}
	copyView, err := engine.IMAPMailbox(ctx, archiveID)
	if err != nil || len(copyView.Messages) != 1 || copyView.Messages[0].UID != copied.Items[0].DestinationUID || !copyView.Messages[0].State.DeletePending || len(copyView.Messages[0].State.Keywords) != 1 || copyView.Messages[0].State.Keywords[0] != "$seen" {
		t.Fatalf("copy destination: %+v %v", copyView, err)
	}
	copyRead, err := engine.ReadIMAPMessage(ctx, copied.Items[0].LogicalMessageID, copyView.Messages[0].State.Version)
	if err != nil || !bytes.Equal(copyRead.Message.Raw, raw) || copyRead.DeliveredAt != internalDate.Format(time.RFC3339Nano) {
		t.Fatalf("copy bytes or date changed: %v", err)
	}
	clear(copyRead.Message.Raw)
	changedCopy := copyInput
	changedCopy.Items = append([]imapCopyItem(nil), copyInput.Items...)
	changedCopy.Items[0].UID++
	if _, err := engine.CopyIMAP(ctx, changedCopy); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed copy replay: %v", err)
	}
	second := input
	second.Placement.SourceKey += "-second"
	second.DeletePending = false
	if _, err := engine.Store(ctx, second); err != nil {
		t.Fatal(err)
	}
	batchSource, err := engine.IMAPMailbox(ctx, folderID)
	if err != nil || len(batchSource.Messages) != 2 {
		t.Fatalf("two source messages: %v", err)
	}
	batchInput := imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy-atomic-batch", SnapshotID: batchSource.SnapshotID, SourceFolderID: folderID, SourceUIDValidity: batchSource.UIDValidity, DestinationFolderID: archiveID}
	for _, message := range batchSource.Messages {
		batchInput.Items = append(batchInput.Items, imapCopyItem{UID: message.UID, LogicalMessageID: message.State.LogicalMessageID, Version: message.State.Version})
	}
	client := engine.client.(*officialspaces.Client)
	authenticated, err := client.ReadSourceAuthenticatedRepository(ctx)
	if err != nil {
		t.Fatal(err)
	}
	records, err := authenticated.LexRecords()
	if err != nil {
		t.Fatal(err)
	}
	var collision officialspaces.Create
	for _, record := range records {
		if record.Collection == mailbox.MessageCollection {
			collision = officialspaces.Create{Collection: record.Collection, RKey: record.RKey, Value: record.Value}
			break
		}
	}
	if collision.RKey == "" {
		t.Fatal("missing existing message for collision")
	}
	engine.client = &copyCollisionClient{Client: client, collision: collision}
	if _, err := engine.CopyIMAP(ctx, batchInput); !errors.Is(err, repository.ErrExists) {
		t.Fatalf("PDS collision returned %v", err)
	}
	engine.client = client
	afterFailure, err := engine.IMAPMailbox(ctx, archiveID)
	if err != nil || len(afterFailure.Messages) != 1 {
		t.Fatalf("failed batch left copied messages visible: %v", err)
	}
	batchResult, err := engine.CopyIMAP(ctx, batchInput)
	if err != nil || len(batchResult.Items) != 2 || batchResult.Items[0].DestinationUID == batchResult.Items[1].DestinationUID {
		t.Fatalf("two-message copy after rejected batch: %+v %v", batchResult, err)
	}
	t.Logf("two fresh adapters, flags, move, readd and exact bytes verified after %s", time.Since(started))
}

func TestIMAPSubscriptionsAgainstLocalPDS(t *testing.T) {
	ctx, target, source, newAdapter := newLocalIMAPPDSFixture(t)
	engine := newAdapter()
	if err := engine.InitializeMailbox(ctx); err != nil {
		t.Fatal(err)
	}

	inboxID := standardFolderID(target.RepoDID, "inbox")
	raw := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: subscription UID test\r\n\r\nfirst\r\n")
	defer clear(raw)
	storeMessage := func(sourceKey string) {
		t.Helper()
		if _, err := engine.Store(ctx, StoreInput{RecipientDID: target.RepoDID, Raw: raw,
			Placement: Placement{SourceKey: sourceKey, Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	storeMessage("imap-subscription-first")
	first, err := engine.IMAPMailbox(ctx, inboxID)
	if err != nil || len(first.Messages) != 1 || first.Messages[0].UID != 1 {
		t.Fatalf("first message identity: %+v error=%v", first, err)
	}

	before, err := engine.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	folderSourceKey := "imap-subscription-projects"
	projectsID, err := folderIDFor(target.RepoDID, FolderSelection{SourceKey: folderSourceKey, Name: "Projects"})
	if err != nil {
		t.Fatal(err)
	}
	initialOperationID, err := mailboxstate.CustomFolderInitialOperationID("Projects")
	if err != nil {
		t.Fatal(err)
	}
	_, err = engine.AppendFolder(ctx, FolderMutation{FolderID: projectsID, SourceKey: folderSourceKey, OperationID: initialOperationID,
		SnapshotID: before.SnapshotID, ExpectedHeads: []string{}, ExpectedHeadsDigest: headsDigest("comail-folder-state-heads-v1\x00", nil), Name: "Projects"})
	if err != nil {
		t.Fatalf("create test folder: %v", err)
	}

	writeCount := source.applyWritesCalls
	if _, err := engine.SetIMAPSubscription(ctx, "imap-subscribe-projects", "Projects", true); !errors.Is(err, officialspaces.ErrReaderCompatibilityRequired) || source.applyWritesCalls != writeCount {
		t.Fatalf("subscribe without provider enforcement: writes=%d error=%v", source.applyWritesCalls-writeCount, err)
	}
	// Seed historical data through the disposable PDS owner, not a production
	// override. Independent readers must still recover valid stored records.
	subscribed := seedLocalSubscriptionHistory(t, ctx, engine, source, "imap-subscribe-projects", true, true)
	if source.dropCollection != "" || source.applyWritesCalls != writeCount+1 {
		t.Fatal("historical subscription seed did not exercise a lost reply")
	}
	engine = newAdapter()
	replayed, err := engine.SetIMAPSubscription(ctx, "imap-subscribe-projects", "Projects", true)
	if err != nil || replayed != subscribed || source.applyWritesCalls != writeCount+1 {
		t.Fatalf("fresh-engine subscription replay wrote again: result=%+v writes=%d error=%v", replayed, source.applyWritesCalls-writeCount, err)
	}
	names, err := engine.ReadIMAPSubscriptions(ctx)
	if err != nil || len(names) != 1 || names[0].MailboxName != "Projects" {
		t.Fatalf("fresh-engine subscription read: %+v error=%v", names, err)
	}

	changeFolder := func(name string, tombstone bool, operationID string) {
		t.Helper()
		snapshot, err := engine.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var current FolderState
		for _, folder := range snapshot.Folders {
			if folder.FolderID == projectsID {
				current = folder
				break
			}
		}
		if current.FolderID == "" {
			t.Fatal("custom folder disappeared from source")
		}
		_, err = engine.AppendFolder(ctx, FolderMutation{FolderID: projectsID, OperationID: operationID,
			SnapshotID: current.SnapshotID, ExpectedHeads: current.Heads, ExpectedHeadsDigest: current.HeadsDigest,
			ExpectedStateDigest: current.StateDigest, ExpectedHeight: current.Height, ExpectedRevisionCount: current.RevisionCount,
			Name: name, Tombstone: tombstone})
		if err != nil {
			t.Fatalf("change folder name %q tombstone=%t: %v", name, tombstone, err)
		}
	}
	changeFolder("Projects Renamed", false, "rename-projects-for-subscription")
	changeFolder("", true, "delete-projects-for-subscription")
	names, err = engine.ReadIMAPSubscriptions(ctx)
	if err != nil || len(names) != 1 || names[0].MailboxName != "Projects" {
		t.Fatalf("rename/delete changed name-only subscription: %+v error=%v", names, err)
	}

	beforeUnsubscribe := source.applyWritesCalls
	if _, err := engine.SetIMAPSubscription(ctx, "imap-unsubscribe-projects", "Projects", false); !errors.Is(err, officialspaces.ErrReaderCompatibilityRequired) || source.applyWritesCalls != beforeUnsubscribe {
		t.Fatalf("unsubscribe without provider enforcement: writes=%d error=%v", source.applyWritesCalls-beforeUnsubscribe, err)
	}
	seedLocalSubscriptionHistory(t, ctx, engine, source, "imap-unsubscribe-projects", false, false)
	removed, err := engine.SetIMAPSubscription(ctx, "imap-unsubscribe-projects", "Projects", false)
	if err != nil || removed.Subscribed || removed.MailboxName != "Projects" || source.applyWritesCalls != beforeUnsubscribe+1 {
		t.Fatalf("stored unsubscribe replay after folder deletion: %+v error=%v", removed, err)
	}
	afterUnsubscribe := source.applyWritesCalls
	replayed, err = engine.SetIMAPSubscription(ctx, "imap-subscribe-projects", "Projects", true)
	names, readErr := engine.ReadIMAPSubscriptions(ctx)
	if err != nil || readErr != nil || replayed != subscribed || source.applyWritesCalls != afterUnsubscribe || len(names) != 0 {
		t.Fatalf("old subscribe replay changed latest state: receipt=%+v names=%+v writes=%d error=%v readError=%v", replayed, names, source.applyWritesCalls-afterUnsubscribe, err, readErr)
	}

	storeMessage("imap-subscription-second")
	second, err := engine.IMAPMailbox(ctx, inboxID)
	if err != nil || len(second.Messages) != 2 || second.Messages[0].UID != 1 || second.Messages[1].UID != 2 || second.UIDNext != 3 {
		t.Fatalf("subscriptions changed per-folder UID allocation: %+v error=%v", second, err)
	}
}

// This creates historical fixture records with the local PDS owner's existing
// credential. It cannot enable the production transport's refused write path.
func seedLocalSubscriptionHistory(t *testing.T, ctx context.Context, engine *OfficialEngine, source *submissionPDSFixture, operationID string, subscribed, loseReply bool) imapuid.SubscriptionOperation {
	t.Helper()
	store, err := imapstore.New(engine.client.(*officialspaces.Client))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := imapuid.ReduceInventory(engine.target.RepoDID, snapshot.Records)
	if err != nil {
		t.Fatal(err)
	}
	slot, err := inventory.NextSlot()
	if err != nil {
		t.Fatal(err)
	}
	record, err := imapuid.NewSubscriptionRecord(engine.target.RepoDID, uint64(slot), operationID, "Projects", subscribed)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"repo": engine.target.RepoDID, "space": spaceuri.Wire(source.spaceURI), "validate": false,
		"writes": []map[string]any{{"$type": "com.atproto.space.applyWrites#create", "collection": imapuid.Collection, "rkey": record.RKey, "value": record.Value}},
	})
	if err != nil {
		t.Fatal(err)
	}
	doer, err := source.AcquireWriter(ctx, officialspaces.Target{Origin: source.origin, SpaceURI: source.spaceURI})
	if err != nil {
		t.Fatal(err)
	}
	defer doer.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, source.origin+"/xrpc/com.atproto.space.applyWrites", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if loseReply {
		source.dropCollection = imapuid.Collection
	}
	response, err := doer.Do(ctx, request, "com.atproto.space.applyWrites")
	if response != nil {
		defer response.Body.Close()
	}
	if loseReply {
		if err == nil || source.dropCollection != "" {
			t.Fatal("fixture did not lose the committed subscription reply")
		}
	} else if err != nil || response == nil || response.StatusCode != http.StatusOK {
		t.Fatalf("historical subscription fixture write failed: %v", err)
	}
	return imapuid.SubscriptionOperation{OperationID: operationID, Sequence: slot, MailboxName: "Projects", Subscribed: subscribed}
}

func newLocalIMAPPDSFixture(t *testing.T) (context.Context, Target, *submissionPDSFixture, func() *OfficialEngine) {
	t.Helper()
	path := os.Getenv("COMAIL_SUBMISSION_TEST_FIXTURE")
	if path == "" {
		t.Skip("requires synthetic fixture")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("fixture must be owner-only")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("read fixture")
	}
	defer clear(data)
	var fixture struct{ Origin, PLCOrigin, DID, AccessJWT string }
	if json.Unmarshal(data, &fixture) != nil || fixture.AccessJWT == "" {
		t.Fatal("invalid fixture")
	}
	for _, origin := range []string{fixture.Origin, fixture.PLCOrigin} {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			t.Fatal("nonlocal fixture")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	t.Cleanup(cancel)
	target := Target{ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch, Origin: fixture.Origin, SpaceURI: "at://" + fixture.DID + "/space/email.atmos.mailbox/primary", RepoDID: fixture.DID, Epoch: officialspaces.PinnedEpoch, AuthorityCertificateGeneration: AuthorityGeneration}
	source := &submissionPDSFixture{origin: fixture.Origin, token: fixture.AccessJWT, spaceURI: target.SpaceURI}
	t.Cleanup(func() { source.token = ""; fixture.AccessJWT = "" })
	newAdapter := func() *OfficialEngine {
		t.Helper()
		keys, err := spacecredential.NewPLCSigningKeyResolver(fixture.PLCOrigin, true)
		if err != nil {
			t.Fatal(err)
		}
		source.exchanger, err = spacecredential.New(spacecredential.Config{SpaceURI: target.SpaceURI, SpaceHostOrigin: fixture.Origin, SigningKeys: keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen})
		if err != nil {
			t.Fatal(err)
		}
		client, err := officialspaces.New(officialspaces.Config{Origin: fixture.Origin, SpaceAuthorityDID: fixture.DID, RepoDID: fixture.DID, SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch, AllowHTTP: true, RepoSigningKeys: keys, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, source, source)
		if err != nil {
			t.Fatal(err)
		}
		engine, err := NewOfficialEngine(client, target)
		if err != nil {
			t.Fatal(err)
		}
		return engine
	}
	return ctx, target, source, newAdapter
}

func (s *submissionPDSFixture) IMAPCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return true, nil
}

// copyCollisionClient adds an existing key to the real PDS batch. The PDS must
// reject every create, including both copies, rather than exposing a partial batch.
type copyCollisionClient struct {
	*officialspaces.Client
	collision officialspaces.Create
}

func (c *copyCollisionClient) CreateBatch(ctx context.Context, creates []officialspaces.Create) ([]officialspaces.CreateResult, error) {
	batch := append(append([]officialspaces.Create(nil), creates...), c.collision)
	return c.Client.CreateBatch(ctx, batch)
}
