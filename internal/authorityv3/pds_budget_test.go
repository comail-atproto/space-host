//go:build capacity

package authorityv3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// Count the actual provider calls with the existing signed PDS fixture. Like
// production, reuse the reader during these operations; OAuth is synthetic.
type budgetSource struct {
	*capacityReader
	mu      sync.Mutex
	reader  *spacecredential.Credential
	counts  map[string]int
	revoked bool
}

func (s *budgetSource) count(endpoint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counts[endpoint]++
}
func (s *budgetSource) AcquireReader(ctx context.Context, _ officialspaces.Target) (officialspaces.ScopedDoer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reader == nil {
		reader, err := s.exchange.Acquire(ctx, s.capacityReader)
		if err != nil {
			return nil, err
		}
		s.reader = reader
		s.counts["com.atproto.space.authorizeSpaceSync"]++
	}
	return budgetDoer{s.reader, s}, nil
}
func (s *budgetSource) AcquireWriter(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	w, err := s.capacityReader.AcquireWriter(ctx, target)
	return budgetDoer{w, s}, err
}
func (s *budgetSource) SubmissionCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return !s.revoked, nil
}

type budgetDoer struct {
	officialspaces.ScopedDoer
	source *budgetSource
}

func (d budgetDoer) Close() {}
func (d budgetDoer) Do(ctx context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	d.source.count(endpoint)
	return d.ScopedDoer.Do(ctx, r, endpoint)
}

func TestPDSRequestBudget(t *testing.T) {
	for _, size := range []int{200, 2000} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			c := capacityOptions
			c.Accounts, c.Mailbox, c.Latency, c.Slow, c.Tail = 1, size, 0, 0, 0
			origin := capacityPDS(t, c)
			keys, err := spacecredential.NewDIDSigningKeyResolver(origin, true)
			if err != nil {
				t.Fatal(err)
			}
			did := capacityDID(0)
			x, err := spacecredential.New(spacecredential.Config{SpaceURI: "at://" + did + "/space/email.atmos.mailbox/primary", SpaceHostOrigin: origin, SigningKeys: keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen})
			if err != nil {
				t.Fatal(err)
			}
			source := &budgetSource{capacityReader: &capacityReader{exchange: x, did: did, origin: origin}, counts: make(map[string]int)}
			t.Cleanup(func() {
				if source.reader != nil {
					source.reader.Close()
				}
			})
			client, err := officialspaces.New(officialspaces.Config{Origin: origin, SpaceAuthorityDID: did, RepoDID: did, SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch, AllowHTTP: true, RepoSigningKeys: keys, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, source, source)
			if err != nil {
				t.Fatal(err)
			}
			target := Target{ProviderID: client.TransportID(), Origin: origin, SpaceURI: client.Target().SpaceURI, RepoDID: did, Epoch: officialspaces.PinnedEpoch, AuthorityCertificateGeneration: AuthorityGeneration}
			engine, err := NewOfficialEngine(client, target)
			if err != nil {
				t.Fatal(err)
			}
			// Admit only the fixture's exact synthetic loopback target.
			handler := &Handler{target: target, engine: engine, tokenHash: sha256.Sum256([]byte("relay-secret"))}
			measure := func(name string, f func()) {
				source.mu.Lock()
				source.counts = make(map[string]int)
				source.mu.Unlock()
				f()
				source.mu.Lock()
				defer source.mu.Unlock()
				data, _ := json.Marshal(source.counts)
				t.Logf("%s: %s", name, data)
			}
			var selected InventoryMessage
			measure("cold-all-summary-pages", func() {
				q := summaryInventoryQuery(target)
				q.Limit = 500
				for {
					r := performRequest(t, handler, "/v3/inventory", q, "relay-secret")
					var page inventoryResponse
					if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
						t.Fatalf("cold page: %d %s", r.Code, r.Body)
					}
					selected = page.Result.Entries[0].Message
					if page.Result.NextAfter == "" {
						break
					}
					q.After, q.SnapshotID = page.Result.NextAfter, page.Result.SnapshotID
				}
			})
			measure("warm-inventory", func() {
				mailboxstate.CapacityReductions(true)
				r := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(target), "relay-secret")
				if r.Code != 200 {
					t.Fatalf("warm inventory: %d", r.Code)
				}
				// Each seal check encodes and hashes the whole mailbox. A warm
				// list made 11 of them before the fields were taken together.
				if seals := mailboxstate.CapacityReductions(true)["seals"]; seals > 3 {
					t.Fatalf("warm inventory rehashed the mailbox %d times", seals)
				}
			})
			measure("warm-message", func() {
				mailboxstate.CapacityReductions(true)
				_, err := engine.ReadMessage(t.Context(), selected.LogicalMessageID, selected.Fingerprint)
				if err != nil {
					t.Fatal(err)
				}
				if seals := mailboxstate.CapacityReductions(true)["seals"]; seals > 5 {
					t.Fatalf("warm message rehashed the mailbox %d times", seals)
				}
				source.mu.Lock()
				defer source.mu.Unlock()
				if checks := source.counts["com.atproto.space.getLatestCommit"]; checks != 1 {
					t.Fatalf("opening a message checked the commit %d times", checks)
				}
			})
			measure("idle-submission-check", func() {
				_, err := engine.SubmissionInventory(t.Context(), "", "", 100)
				if err != nil {
					t.Fatal(err)
				}
			})
			measure("inbound-store", func() {
				_, err := engine.Store(t.Context(), StoreInput{RecipientDID: did, Raw: []byte("From: sender@example.test\r\nTo: alice@example.test\r\nSubject: Synthetic inbound\r\n\r\nSynthetic inbound body"), Placement: Placement{SourceKey: "budget-inbound", Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}, Keywords: []string{}}})
				if err != nil {
					t.Fatal(err)
				}
			})
			var logicalID, fingerprint string
			var sentRaw []byte
			measure("store-sent-message", func() {
				input := StoreInput{RecipientDID: did, Raw: []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Synthetic send\r\n\r\nSynthetic body"), Placement: Placement{SourceKey: "budget-send", Folders: []FolderSelection{{SourceKey: "role:sent", Name: "Sent", Role: "sent"}}, Keywords: []string{}}}
				r, err := engine.Store(t.Context(), input)
				if err != nil {
					t.Fatal(err)
				}
				fingerprint = r.Fingerprint
				sentRaw = input.Raw
			})
			// Find the ID with a verified inventory, outside the measured intent.
			inventory, err := engine.readStoreSnapshot(t.Context(), fingerprint)
			if err != nil {
				t.Fatal(err)
			}
			for _, message := range inventory.Messages {
				if message.Fingerprint == fingerprint {
					logicalID = message.LogicalMessageID
				}
			}
			clearSnapshot(&inventory)
			var state SubmissionState
			measure("send-intent", func() {
				state, err = engine.CreateSubmission(t.Context(), SubmissionIntentInput{OperationID: "budget-send", LogicalMessageID: logicalID, Fingerprint: fingerprint, Sender: "alice@example.test", Recipients: []string{"bob@example.test"}})
				if err != nil {
					t.Fatal(err)
				}
			})
			measure("atomic-send", func() {
				raw := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Synthetic send\r\n\r\nSynthetic body")
				key := "budget-atomic-send"
				fp := sourceFingerprint(did, key, raw)
				send := &storeSubmission{input: SubmissionIntentInput{
					OperationID: key, LogicalMessageID: logicalMessageID(did, key, fp), Fingerprint: fp,
					Sender: "alice@example.test", Recipients: []string{"bob@example.test"},
				}}
				selection := &MessageSelection{}
				_, err := engine.Store(t.Context(), StoreInput{
					RecipientDID: did, Raw: raw, submission: send, readback: selection,
					Placement: Placement{SourceKey: key, MailboxIDs: []string{standardFolderID(did, "sent")}, Keywords: []string{"$seen"}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if send.result.Status != "queued" || send.result.Intent.Fingerprint != fp || selection.Message.Fingerprint != fp {
					t.Fatal("missing message or submission")
				}
				source.mu.Lock()
				defer source.mu.Unlock()
				if source.counts["com.atproto.space.applyWrites"] != 1 || source.counts["com.atproto.repo.uploadBlob"] != 1 {
					t.Fatalf("send calls: %v", source.counts)
				}
			})
			claimToken := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			var sourceReads int
			ctx := countSubmissionReads(t.Context(), &sourceReads)
			handler.submissionRelayHash = sha256.Sum256([]byte("delivery-secret"))
			handler.submissionInboxHash = sha256.Sum256([]byte("inbox-secret"))
			claim := func(mode string) *submissionMessageResponse {
				t.Helper()
				body, err := json.Marshal(submissionClaimRequest{Version: ProtocolVersion, Target: target, SubmissionClaimInput: SubmissionClaimInput{OperationID: "budget-send", RequestDigest: state.RequestDigest, Attempt: 1, ClaimToken: claimToken, Recipients: []string{"bob@example.test"}}})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v3/submissions/claim", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer delivery-secret")
				req.Header.Set("Content-Type", "application/json")
				if mode != "" {
					req.Header.Set("X-Comail-Claim-Message", mode)
				}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, req)
				var reply struct {
					Message *submissionMessageResponse `json:"message"`
				}
				if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &reply) != nil {
					t.Fatalf("claim status %d", response.Code)
				}
				return reply.Message
			}
			measure("send-claim", func() {
				message := claim("1")
				if sourceReads != 2 {
					t.Errorf("claim read the source %d times, want 2", sourceReads)
				}
				if message == nil || message.SnapshotID != "" || message.Target != target || message.OperationID != "budget-send" || message.Attempt != 1 ||
					message.SubmissionID != state.SubmissionID || message.Fingerprint != fingerprint || message.LogicalMessageID != logicalID || !bytes.Equal(message.Raw, sentRaw) {
					t.Fatal("missing or incorrect claimed message")
				}
				source.mu.Lock()
				defer source.mu.Unlock()
				if source.counts["com.atproto.space.getBlob"] != 1 || source.counts["com.atproto.space.applyWrites"] != 1 {
					t.Fatalf("claim calls: %v", source.counts)
				}
				if source.counts["com.atproto.space.getLatestCommit"] != 4 {
					t.Errorf("expected one commit pair for the blob and one for the claim: %v", source.counts)
				}
			})
			if claim("") != nil {
				t.Fatal("legacy response included the message")
			}
			if claim("1") == nil || source.counts["com.atproto.space.applyWrites"] != 1 {
				t.Fatal("replaying a claim should return the message without another write")
			}
			read := SubmissionMessageInput{OperationID: "budget-send", RequestDigest: state.RequestDigest, Attempt: 1, ClaimToken: claimToken}
			measure("send-relay-read", func() {
				sourceReads = 0
				message, err := engine.ReadSubmissionMessage(ctx, read)
				if sourceReads != 1 {
					t.Errorf("message read the source %d times, want 1", sourceReads)
				}
				defer clear(message.Raw)
				if err != nil || !bytes.Equal(message.Raw, sentRaw) {
					t.Fatalf("incorrect delivery message: %v", err)
				}
				if source.counts["com.atproto.space.getLatestCommit"] != 2 || source.counts["com.atproto.space.getBlob"] != 1 {
					t.Errorf("expected one signed commit pair around the blob: %v", source.counts)
				}
			})
			claimed := claim("revalidate")
			if claimed == nil || !bytes.Equal(claimed.Raw, sentRaw) || !validPrefixedSHA256(claimed.SnapshotID, "sha256-") {
				t.Fatal("missing claimed message or snapshot")
			}
			revalidate := func(token string, want int) submissionMessageResponse {
				t.Helper()
				input := read
				input.ClaimToken = token
				body, err := json.Marshal(submissionMessageRequest{Version: ProtocolVersion, Target: target, SubmissionMessageInput: input})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v3/submissions/message", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer delivery-secret")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Comail-Claim-Snapshot", claimed.SnapshotID)
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, req)
				var result submissionMessageResponse
				if response.Code != want || json.Unmarshal(response.Body.Bytes(), &result) != nil {
					t.Fatalf("revalidation status %d, want %d", response.Code, want)
				}
				if want != 200 && (result.SnapshotID != "" || result.Raw != nil) {
					t.Fatal("failed revalidation returned message data")
				}
				return result
			}
			measure("send-revalidate", func() {
				sourceReads = 0
				result := revalidate(claimToken, 200)
				if sourceReads != 1 {
					t.Errorf("revalidation read the source %d times, want 1", sourceReads)
				}
				if result.SnapshotID != claimed.SnapshotID || result.Raw != nil || result.Fingerprint != fingerprint ||
					result.LogicalMessageID != logicalID || result.SubmissionID != state.SubmissionID || result.Attempt != 1 ||
					result.OperationID != read.OperationID || result.Target != target {
					t.Fatal("unconfirmed claim or unexpected message bytes")
				}
				if source.counts["com.atproto.space.getLatestCommit"] != 1 || source.counts["com.atproto.space.getBlob"] != 0 {
					t.Fatalf("expected one fresh head check: %v", source.counts)
				}
			})
			source.revoked = true
			revalidate(claimToken, http.StatusNotImplemented)
			source.revoked = false
			measure("send-wrong-token", func() {
				revalidate(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), http.StatusConflict)
				if source.counts["com.atproto.space.getBlob"] != 0 {
					t.Fatal("wrong token downloaded the message")
				}
			})
			current, err := engine.readInventory(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			sent, found := findState(current, logicalID)
			if !found {
				t.Fatal("missing Sent message")
			}
			flagged, err := engine.AppendState(t.Context(), capacityFlagMutation(sent, "flag-after-claim"))
			if err != nil {
				t.Fatal(err)
			}
			if result := revalidate(claimToken, 200); result.SnapshotID != "" || !bytes.Equal(result.Raw, sentRaw) {
				t.Fatal("changed mailbox did not return a fresh message")
			}
			move := mutationForState(flagged, "move-after-claim")
			move.MailboxIDs = []string{standardFolderID(did, "inbox")}
			moved, err := engine.AppendState(t.Context(), move)
			if err != nil {
				t.Fatal(err)
			}
			revalidate(claimToken, http.StatusConflict)
			restore := mutationForState(moved, "restore-to-sent")
			restore.MailboxIDs = sent.MailboxIDs
			restored, err := engine.AppendState(t.Context(), restore)
			if err != nil {
				t.Fatal(err)
			}
			remove := mutationForState(restored, "delete-after-claim")
			remove.Tombstone = true
			if _, err := engine.AppendState(t.Context(), remove); err != nil {
				t.Fatal(err)
			}
			revalidate(claimToken, http.StatusConflict)
			measure("send-result", func() {
				_, err := engine.RecordSubmissionResult(t.Context(), SubmissionResultInput{OperationID: "budget-send", RequestDigest: state.RequestDigest, Attempt: 1, ClaimToken: claimToken, Outcomes: []SubmissionRecipientOutcome{{Recipient: "bob@example.test", Status: "accepted", SMTPCode: 250}}})
				if err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}
