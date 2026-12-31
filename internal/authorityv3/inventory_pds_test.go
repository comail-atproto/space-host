package authorityv3

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/submissionstate"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

var inventoryPDSReaders atomic.Uint64

const inventoryPDSDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

func TestInventoryFirstPageLocalPDS(t *testing.T) {
	origin := startInventoryPDS(t)
	handler, timing := inventoryPDSHandler(t, origin)
	cold := inventoryPDSRequest(t, handler, timing)
	warm := inventoryPDSRequest(t, handler, timing)
	if cold.Blobs != 100 || cold.Repos != 1 || cold.Heads != 4 || warm.Blobs != 0 || warm.Repos != 0 || warm.Heads != 1 {
		t.Fatalf("wrong cold/warm paths: cold=%+v warm=%+v", cold, warm)
	}
}

func TestInventoryLargeSummaryPageLocalPDS(t *testing.T) {
	origin := startInventoryPDS(t)
	handler, timing := inventoryPDSHandler(t, origin)
	query := summaryInventoryQuery(handler.(*Handler).target)
	query.Limit = maxInventoryPageEntries
	response := performRequest(t, handler, "/v3/inventory", query, "relay-secret")
	var output inventoryResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil {
		t.Fatalf("large inventory status=%d body=%s", response.Code, response.Body)
	}
	if len(output.Result.Entries) != 200 || output.Result.Total != 200 || output.Result.NextAfter != "" || timing.Blobs != 200 {
		t.Fatalf("incomplete large page: entries=%d total=%d next=%q blobs=%d", len(output.Result.Entries), output.Result.Total, output.Result.NextAfter, timing.Blobs)
	}
	if timing.Heads != 4 {
		t.Fatalf("one page needs one blob bracket: heads=%d", timing.Heads)
	}
	for _, entry := range output.Result.Entries {
		if entry.EmailSummary == nil || entry.EmailSummary.Subject != "Synthetic "+entry.Message.SourceKey {
			t.Fatal("wrong summary from verified blob")
		}
	}
}

func TestWarmInventoryLeavesNoDownloadsForWebmailLocalPDS(t *testing.T) {
	handler, timing := inventoryPDSHandler(t, startInventoryPDS(t))
	if err := handler.(*Handler).engine.(*OfficialEngine).WarmInventory(t.Context()); err != nil {
		t.Fatal(err)
	}
	if timing.Blobs != 200 {
		t.Fatalf("read ahead %d of 200 messages", timing.Blobs)
	}
	if got := inventoryPDSRequest(t, handler, timing); got.Blobs != 0 || got.Repos != 0 {
		t.Fatalf("webmail downloaded again: %+v", got)
	}
}

// These local observations are not hosted latency or a CI performance threshold.
func BenchmarkInventoryFirstPageLocalPDS(b *testing.B) {
	origin := startInventoryPDS(b)
	for _, name := range []string{"cold", "warm"} {
		b.Run(name, func(b *testing.B) {
			handler, timing := inventoryPDSHandler(b, origin)
			inventoryPDSRequest(b, handler, timing)
			var sum inventoryPDSTiming
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				if name == "cold" {
					handler, timing = inventoryPDSHandler(b, origin)
				}
				b.StartTimer()
				got := inventoryPDSRequest(b, handler, timing)
				b.StopTimer()
				if (name == "cold" && (got.Blobs != 100 || got.Repos != 1 || got.Heads != 4)) || (name == "warm" && (got.Blobs != 0 || got.Repos != 0 || got.Heads != 1)) {
					b.Fatalf("wrong benchmark path: %+v", got)
				}
				sum.Total += got.Total
				sum.Inventory += got.Inventory
				sum.Origin += got.Origin
				sum.SourceIO += got.SourceIO
				sum.HeadIO += got.HeadIO
				sum.RepoIO += got.RepoIO
				sum.ExchangeIO += got.ExchangeIO
				sum.Stream += got.Stream
				sum.Heads += got.Heads
				sum.Blobs += got.Blobs
			}
			for name, value := range map[string]time.Duration{"handler": sum.Total, "inventory-read": sum.Inventory, "origin": sum.Origin, "signed-head": sum.HeadIO, "repo-export": sum.RepoIO, "credential-exchange": sum.ExchangeIO, "inventory-residual": sum.Inventory - sum.Origin - sum.SourceIO, "blob-stream": sum.Stream, "page-and-response": sum.Total - sum.Inventory - sum.Stream} {
				b.ReportMetric(float64(value)/float64(time.Millisecond)/float64(b.N), name+"-ms/op")
			}
			b.ReportMetric(float64(sum.Heads)/float64(b.N), "heads/op")
			b.ReportMetric(float64(sum.Blobs)/float64(b.N), "blobs/op")
		})
	}
}

type inventoryPDSTiming struct {
	mu                                         *sync.Mutex
	Total, Inventory, Origin, SourceIO, Stream time.Duration
	HeadIO, RepoIO, ExchangeIO                 time.Duration
	Heads, Repos, Blobs                        int
}

func inventoryPDSRequest(t testing.TB, handler http.Handler, timing *inventoryPDSTiming) inventoryPDSTiming {
	t.Helper()
	timing.Total, timing.Inventory, timing.Origin, timing.SourceIO, timing.Stream = 0, 0, 0, 0, 0
	timing.Heads, timing.Repos, timing.Blobs = 0, 0, 0
	timing.HeadIO, timing.RepoIO, timing.ExchangeIO = 0, 0, 0
	target := handler.(*Handler).target
	input, err := json.Marshal(summaryInventoryQuery(target))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v3/inventory", bytes.NewReader(input))
	request.Header.Set("Authorization", "Bearer relay-secret")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	started := time.Now()
	handler.ServeHTTP(response, request)
	timing.Total = time.Since(started)
	var output inventoryResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil {
		t.Fatalf("inventory status=%d body=%s", response.Code, response.Body)
	}
	if len(output.Result.Entries) != 100 || output.Result.Total != 200 || len(output.Result.Folders) != 7 || output.Result.NextAfter == "" {
		t.Fatal("incomplete inventory page")
	}
	for _, entry := range output.Result.Entries {
		if entry.EmailSummary == nil || entry.EmailSummary.Subject != "Synthetic "+entry.Message.SourceKey {
			t.Fatal("wrong summary from verified blob")
		}
	}
	return inventoryPDSTiming{Total: timing.Total, Inventory: timing.Inventory, Origin: timing.Origin, SourceIO: timing.SourceIO, Stream: timing.Stream, Heads: timing.Heads, Repos: timing.Repos, Blobs: timing.Blobs, HeadIO: timing.HeadIO, RepoIO: timing.RepoIO, ExchangeIO: timing.ExchangeIO}
}

type inventoryPDSKeys struct {
	*spacecredential.DIDSigningKeyResolver
	timing *inventoryPDSTiming
}

func (r inventoryPDSKeys) ResolveRepoSource(ctx context.Context, did syntax.DID, refresh bool) (string, atcrypto.PublicKey, error) {
	started := time.Now()
	origin, key, err := r.DIDSigningKeyResolver.ResolveRepoSource(ctx, did, refresh)
	r.timing.Origin += time.Since(started)
	return origin, key, err
}

type inventoryPDSReader struct {
	exchange *spacecredential.Exchanger
	id       string
	timing   *inventoryPDSTiming
	// delegate replaces the synthetic delegation when set.
	delegate func(func(string) error) error
}

func (r inventoryPDSReader) SnapshotReaderDID() string { return r.id }
func (r inventoryPDSReader) WithDelegation(_ context.Context, exchange func(string) error) error {
	if r.delegate != nil {
		return r.delegate(exchange)
	}
	return exchange("synthetic")
}
func (r inventoryPDSReader) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return nil, errors.New("read-only fixture")
}
func (r inventoryPDSReader) AcquireReader(ctx context.Context, _ officialspaces.Target) (officialspaces.ScopedDoer, error) {
	started := time.Now()
	credential, err := r.exchange.Acquire(ctx, r)
	r.timing.mu.Lock()
	elapsed := time.Since(started)
	r.timing.SourceIO += elapsed
	r.timing.ExchangeIO += elapsed
	r.timing.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return inventoryPDSDoer{credential, r.timing}, nil
}

type inventoryPDSDoer struct {
	officialspaces.ScopedDoer
	timing *inventoryPDSTiming
}

func (d inventoryPDSDoer) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	started := time.Now()
	response, err := d.ScopedDoer.Do(ctx, request, endpoint)
	d.timing.mu.Lock()
	defer d.timing.mu.Unlock()
	elapsed := time.Since(started)
	d.timing.SourceIO += elapsed
	switch endpoint {
	case "com.atproto.space.getLatestCommit":
		d.timing.Heads++
		d.timing.HeadIO += elapsed
	case "com.atproto.space.getRepo":
		d.timing.Repos++
		d.timing.RepoIO += elapsed
	case "com.atproto.space.getBlob":
		d.timing.Blobs++
	}
	return response, err
}

func inventoryPDSHandler(t testing.TB, origin string) (http.Handler, *inventoryPDSTiming) {
	t.Helper()
	return inventoryPDSHandlerWithDelegation(t, origin, nil)
}

func inventoryPDSHandlerWithDelegation(t testing.TB, origin string, delegate func(func(string) error) error) (http.Handler, *inventoryPDSTiming) {
	t.Helper()
	timing := &inventoryPDSTiming{mu: &sync.Mutex{}}
	readerID := fmt.Sprintf("did:example:inventory-%d", inventoryPDSReaders.Add(1))
	keys, err := spacecredential.NewDIDSigningKeyResolver(origin, true)
	if err != nil {
		t.Fatal(err)
	}
	space := "at://" + inventoryPDSDID + "/space/email.atmos.mailbox/primary"
	exchange, err := spacecredential.New(spacecredential.Config{SpaceURI: space, SpaceHostOrigin: origin, SigningKeys: keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen})
	if err != nil {
		t.Fatal(err)
	}
	reader := inventoryPDSReader{exchange, readerID, timing, delegate}
	client, err := officialspaces.New(officialspaces.Config{Origin: origin, SpaceAuthorityDID: inventoryPDSDID, RepoDID: inventoryPDSDID, SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch, AllowHTTP: true, RepoSigningKeys: inventoryPDSKeys{keys, timing}, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, reader, reader)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{ProviderID: client.TransportID(), Origin: origin, SpaceURI: space, RepoDID: inventoryPDSDID, Epoch: officialspaces.PinnedEpoch, AuthorityCertificateGeneration: AuthorityGeneration}
	engine, err := NewOfficialEngine(client, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inventorySummaries.invalidate(inventorySummaryScope{target, readerID}) })
	read := engine.readInventory
	engine.readInventory = func(ctx context.Context) (Snapshot, error) {
		started := time.Now()
		snapshot, err := read(ctx)
		timing.Inventory = time.Since(started)
		// Capture only the sequential source acquisition inside this read. Blob
		// workers run later, and their cumulative times cannot be subtracted from it.
		sourceIO, sourceOrigin := timing.SourceIO, timing.Origin
		headIO, repoIO, exchangeIO := timing.HeadIO, timing.RepoIO, timing.ExchangeIO
		if err == nil {
			stream := snapshot.inventory.readBlobs
			snapshot.inventory.readBlobs = func(ctx context.Context, cids []string, consume func(int, string, []byte) error) error {
				started := time.Now()
				err := stream(ctx, cids, consume)
				timing.Stream = time.Since(started)
				timing.SourceIO, timing.Origin = sourceIO, sourceOrigin
				timing.HeadIO, timing.RepoIO, timing.ExchangeIO = headIO, repoIO, exchangeIO
				return err
			}
		}
		return snapshot, err
	}
	// The local PDS uses HTTP. Admit that exact synthetic target directly;
	// NewHandler's production HTTPS admission is deliberately outside this test.
	return &Handler{target: target, engine: engine, tokenHash: sha256.Sum256([]byte("relay-secret"))}, timing
}

func startInventoryPDS(t testing.TB) string {
	t.Helper()
	return startInventoryPDSWithSubmissions(t, 0)
}

func startInventoryPDSWithSubmissions(t testing.TB, count int) string {
	t.Helper()
	records, blobs := inventoryPDSMailbox(t, inventoryPDSDID, 200)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("send-%04d", i)
		intent, err := submissionstate.NewIntent(submissionstate.IntentInput{ActorDID: inventoryPDSDID, OperationID: id, LogicalMessageID: "sha256-" + strings.Repeat("a", 64), Fingerprint: "sha256-" + strings.Repeat("b", 64), Sender: "alice@example.test", Recipients: []string{"bob@example.test"}})
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, map[string]any{"collection": submissionstate.IntentCollection, "rkey": intent.RKey, "value": intent.Record})
	}
	return startInventoryPDSMailbox(t, records, blobs)
}

func startInventoryPDSMailbox(t testing.TB, records []map[string]any, blobs map[string][]byte) string {
	t.Helper()
	if _, err := os.Stat("../spacesdk/node_modules/@atproto/space/package.json"); errors.Is(err, os.ErrNotExist) {
		t.Skip("synthetic PDS fixture requires pinned npm packages")
	} else if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"records": records, "blobs": blobs})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mailbox.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "../spacesdk/testdata/repo-delta.mjs", "200", path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var info struct{ Origin string }
	if err := json.Unmarshal(line, &info); err != nil {
		t.Fatal(err)
	}
	return info.Origin
}

// inventoryPDSMailbox uses the production constructors for signed-repo fixtures.
func inventoryPDSMailbox(t testing.TB, did string, count int) ([]map[string]any, map[string][]byte) {
	t.Helper()
	var records []map[string]any
	blobs := make(map[string][]byte)
	add := func(collection, rkey string, value any) {
		records = append(records, map[string]any{"collection": collection, "rkey": rkey, "value": value})
	}
	const created = "2026-11-24T00:00:00Z"
	for _, folder := range standardFolders {
		id, err := mailboxstate.StandardFolderID(did, folder.Role)
		if err != nil {
			t.Fatal(err)
		}
		revision := mailboxstate.FolderStateRevision{Record: mailboxstate.FolderRevisionRecord{Type: mailboxstate.FolderRevisionCollection, FolderID: id, OperationID: "initial-" + folder.Role, Parents: []string{}, Revision: 1, Name: folder.Name, Role: folder.Role, CreatedAt: created}}
		revision.RKey, err = mailboxstate.FolderRevisionRKey(did, revision.Record)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := mailboxstate.NewFolderOperationClaim(did, revision)
		if err != nil {
			t.Fatal(err)
		}
		add(mailboxstate.FolderRevisionCollection, revision.RKey, revision.Record)
		add(mailboxstate.FolderOperationCollection, claim.RKey, claim.Record)
	}
	inbox, _ := mailboxstate.StandardFolderID(did, "inbox")
	for i := 0; i < count; i++ {
		key := fmt.Sprint(i)
		raw := []byte("From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: Synthetic " + key + "\r\n\r\nSynthetic body " + key)
		blob, err := (cid.Prefix{Version: 1, Codec: cid.Raw, MhType: multihash.SHA2_256, MhLength: 32}).Sum(raw)
		if err != nil {
			t.Fatal(err)
		}
		blobs[blob.String()] = raw
		pair, err := mailbox.NewMessagePair(mailbox.ImportedMessage{RecipientDID: did, SourceKey: key, Raw: raw}, mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: blob.String()}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))})
		if err != nil {
			t.Fatal(err)
		}
		revision := mailboxstate.StateRevision{Record: mailboxstate.RevisionRecord{Type: mailboxstate.MessageStateRevisionCollection, LogicalMessageID: pair.Message.LogicalMessageID, OperationID: "initial-" + key, Parents: []string{}, Revision: 1, Version: pair.RKey, MailboxIDs: []string{inbox}, Keywords: []mailboxstate.KeywordAssignment{}, CreatedAt: created}}
		revision.RKey, err = mailboxstate.StateRevisionRKey(did, revision.Record)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := mailboxstate.NewOperationClaim(did, revision, "sha256-"+strings.Repeat("1", 64))
		if err != nil {
			t.Fatal(err)
		}
		add(mailbox.MessageCollection, pair.RKey, pair.Message)
		add(mailboxstate.MessageStateRevisionCollection, revision.RKey, revision.Record)
		add(mailboxstate.MessageStateOperationCollection, claim.RKey, claim.Record)
	}
	return records, blobs
}

func (inventoryPDSReader) SubmissionCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return true, nil
}

func TestSubmissionLookupAmong5000Sends(t *testing.T) {
	origin := startInventoryPDSWithSubmissions(t, 5000)
	var denyRead bool
	rawHandler, timing := inventoryPDSHandlerWithDelegation(t, origin, func(exchange func(string) error) error {
		if denyRead {
			return errors.New("synthetic reader revoked")
		}
		return exchange("synthetic")
	})
	h := rawHandler.(*Handler)
	engine := h.engine.(*OfficialEngine)
	fullReads := 0
	engine.client = &submissionPDSCountingClient{Client: engine.client.(*officialspaces.Client), reads: &fullReads}
	t.Cleanup(func() { submissionIndexes.Remove(inventorySummaryScope{engine.target, engine.inventoryReaderDID}) })
	h.submissionInboxHash = sha256.Sum256([]byte("inbox"))
	h.submissionRelayHash = sha256.Sum256([]byte("relay"))
	request := func(operationID json.RawMessage) SubmissionPage {
		t.Helper()
		query := submissionInventoryRequest{Version: ProtocolVersion, Target: h.target, Limit: 1, OperationID: operationID}
		response := performRequest(t, h, "/v3/submissions/inventory", query, "inbox")
		var output submissionInventoryResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil {
			t.Fatalf("status %d: %s", response.Code, response.Body)
		}
		return output.Result
	}
	if page := request(nil); page.Total != 5000 {
		t.Fatalf("inventory total %d", page.Total)
	}
	for _, value := range []string{`""`, `null`, `42`} {
		query := submissionInventoryRequest{Version: ProtocolVersion, Target: h.target, Limit: 1, OperationID: json.RawMessage(value)}
		invalid := performRequest(t, h, "/v3/submissions/inventory", query, "inbox")
		var failure map[string]string
		if invalid.Code != http.StatusBadRequest || json.Unmarshal(invalid.Body.Bytes(), &failure) != nil || failure["error"] != "InvalidRequest" {
			t.Fatalf("operation ID %s: status %d, body %.120s", value, invalid.Code, invalid.Body)
		}
	}
	for _, id := range []string{"send-0000", "send-4999", "missing"} {
		timing.Heads, timing.Repos, fullReads = 0, 0, 0
		operationID, _ := json.Marshal(id)
		page := request(operationID)
		if id == "missing" {
			if page.Total != 0 || len(page.Entries) != 0 {
				t.Fatalf("missing send returned %d entries", len(page.Entries))
			}
		} else if page.Total != 1 || len(page.Entries) != 1 || page.Entries[0].OperationID != id || page.Entries[0].Status != "queued" {
			t.Fatalf("wrong state for %s: %+v", id, page)
		}
		if page.NextAfter != "" || timing.Heads != 1 || timing.Repos != 0 || fullReads != 0 {
			t.Fatalf("%s: next=%q, heads=%d, repository exports=%d, journal reads=%d", id, page.NextAfter, timing.Heads, timing.Repos, fullReads)
		}
	}
	// Eviction requires a verified inventory even for an absent operation.
	submissionIndexes.Remove(inventorySummaryScope{engine.target, engine.inventoryReaderDID})
	if page := request(json.RawMessage(`"missing"`)); page.Total != 0 || fullReads != 1 {
		t.Fatalf("cold miss: total=%d journal reads=%d", page.Total, fullReads)
	}
	fullReads = 0
	denyRead = true
	q := submissionInventoryRequest{Version: ProtocolVersion, Target: h.target, Limit: 1, OperationID: json.RawMessage(`"send-4999"`)}
	response := performRequest(t, h, "/v3/submissions/inventory", q, "inbox")
	if response.Code == http.StatusOK {
		t.Fatal("revoked reader received cached state")
	}
	denyRead = false
	// This fixture's next commit contains a message that cannot be read. The
	// send is still found, from a new read and not from the old index.
	switched, err := http.Post(origin+"/fixture?mode=append", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	switched.Body.Close()
	response = performRequest(t, h, "/v3/submissions/inventory", q, "inbox")
	if response.Code != http.StatusOK || fullReads != 1 {
		t.Fatalf("changed head: status %d, journal reads %d", response.Code, fullReads)
	}
}
