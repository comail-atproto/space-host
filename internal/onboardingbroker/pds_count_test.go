//go:build capacity

package onboardingbroker

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type countSession struct{ client *http.Client }

func (s countSession) Close() {}
func (s countSession) WithDelegation(_ context.Context, f func(string) error) error {
	return f("synthetic")
}
func (s countSession) Do(ctx context.Context, r *http.Request, _ string) (*http.Response, error) {
	return s.client.Do(r.Clone(ctx))
}
func (s countSession) SubmissionCollectionsGranted() bool { return true }
func (s countSession) IMAPCollectionsGranted() bool       { return true }

type countRuntime struct{ countSession }

func (s countRuntime) ResumeMember(context.Context, string) (memberSession, error) {
	return s.countSession, nil
}

// This is the capacity fixture's acquisition policy, with the same grant and
// snapshot identity as the production source so only credential reuse differs.
type uncachedCountSource struct{ *OfficialCredentialSource }

func (s uncachedCountSource) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	member, err := s.resumeReadyMember(ctx)
	if err != nil {
		return nil, err
	}
	defer member.Close()
	return s.issuer.AcquireReader(ctx, member)
}

// The broker uses real ten-minute signed credentials, DID documents, signed
// heads, repository exports, blobs and writes. Only OAuth and time are synthetic.
// The small mailbox and zero network delay measure requests, not capacity.
func TestProductionHourlyPDSCounts(t *testing.T) {
	for _, profile := range []string{"active tab", "IMAP IDLE"} {
		results := make(map[bool]map[string]int)
		for _, reuse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reuse=%t", profile, reuse), func(t *testing.T) {
				var clock sync.RWMutex
				now := time.Now().UTC().Truncate(time.Second)
				getNow := func() time.Time { clock.RLock(); defer clock.RUnlock(); return now }
				account := Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Handle: "alice.example.test", PDSOrigin: "https://pds.example.test", SpaceKey: "primary"}
				seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var records []map[string]any
					for _, folder := range []struct{ name, role string }{{"Archive", "archive"}, {"Drafts", "drafts"}, {"Important", "important"}, {"Inbox", "inbox"}, {"Junk", "junk"}, {"Sent", "sent"}, {"Trash", "trash"}} {
						id, _ := mailboxstate.StandardFolderID(account.DID, folder.role)
						revision := mailboxstate.FolderStateRevision{Record: mailboxstate.FolderRevisionRecord{Type: mailboxstate.FolderRevisionCollection, FolderID: id, OperationID: "initial-" + folder.role, Parents: []string{}, Revision: 1, Name: folder.name, Role: folder.role, CreatedAt: "2026-11-24T00:00:00Z"}}
						revision.RKey, _ = mailboxstate.FolderRevisionRKey(account.DID, revision.Record)
						claim, err := mailboxstate.NewFolderOperationClaim(account.DID, revision)
						if err != nil {
							t.Error(err)
							w.WriteHeader(500)
							return
						}
						records = append(records, map[string]any{"collection": mailboxstate.FolderRevisionCollection, "rkey": revision.RKey, "value": revision.Record}, map[string]any{"collection": mailboxstate.FolderOperationCollection, "rkey": claim.RKey, "value": claim.Record})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"records": records, "blobs": map[string]string{}})
				}))
				defer seed.Close()
				pds := exec.Command("node", "--max-old-space-size=128", "../spacesdk/testdata/capacity-pds.mjs", seed.URL, "0", "0", "0", "1", "true")
				stdout, err := pds.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				pds.Stderr = os.Stderr
				if err := pds.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = pds.Process.Kill(); _ = pds.Wait() }()
				line, err := bufio.NewReader(stdout).ReadBytes('\n')
				if err != nil {
					t.Fatal(err)
				}
				var info struct{ Origin string }
				if err := json.Unmarshal(line, &info); err != nil {
					t.Fatal(err)
				}
				issuer, err := atcrypto.GeneratePrivateKeyP256()
				if err != nil {
					t.Fatal(err)
				}
				public, _ := issuer.PublicKey()
				var mu sync.Mutex
				counts := map[string]int{}
				var front *httptest.Server
				client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				front = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					counts[r.URL.Path]++
					mu.Unlock()
					if strings.HasSuffix(r.URL.Path, ".authorizeSpaceSync") {
						var input struct{ Space, CredentialKey, DelegationToken string }
						if json.NewDecoder(r.Body).Decode(&input) != nil || input.DelegationToken != "synthetic" {
							w.WriteHeader(400)
							return
						}
						encode := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
						at := getNow()
						token := encode(map[string]string{"alg": "ES256", "typ": "atproto-space-credential+jwt", "kid": "#atproto"}) + "." + encode(map[string]any{"iss": account.DID, "sub": input.Space, "cnf": map[string]string{"kid": input.CredentialKey}, "iat": at.Unix(), "exp": at.Add(10 * time.Minute).Unix(), "jti": "0123456789abcdef0123456789abcdef"})
						sig, err := issuer.HashAndSign([]byte(token))
						if err != nil {
							t.Error(err)
							w.WriteHeader(500)
							return
						}
						_ = json.NewEncoder(w).Encode(map[string]string{"credential": token + "." + base64.RawURLEncoding.EncodeToString(sig)})
						return
					}
					request, err := http.NewRequestWithContext(r.Context(), r.Method, info.Origin+r.URL.RequestURI(), r.Body)
					if err != nil {
						t.Error(err)
						w.WriteHeader(500)
						return
					}
					request.Header = r.Header.Clone()
					request.Header.Set("X-Capacity-Member", account.DID)
					response, err := client.Do(request)
					if err != nil {
						t.Error(err)
						w.WriteHeader(502)
						return
					}
					defer response.Body.Close()
					if strings.HasPrefix(r.URL.Path, "/did:") {
						var doc map[string]any
						if err := json.NewDecoder(response.Body).Decode(&doc); err != nil {
							t.Error(err)
							w.WriteHeader(500)
							return
						}
						for _, value := range doc["verificationMethod"].([]any) {
							method := value.(map[string]any)
							if method["id"] == account.DID+"#atproto" {
								method["publicKeyMultibase"] = public.Multibase()
							}
						}
						doc["service"].([]any)[0].(map[string]any)["serviceEndpoint"] = front.URL
						_ = json.NewEncoder(w).Encode(doc)
						return
					}
					for name, values := range response.Header {
						w.Header()[name] = values
					}
					w.WriteHeader(response.StatusCode)
					_, _ = io.Copy(w, response.Body)
				}))
				defer front.Close()
				defer client.CloseIdleConnections()
				keys, err := spacecredential.NewDIDSigningKeyResolverWithClock(front.URL, true, getNow)
				if err != nil {
					t.Fatal(err)
				}
				x, err := spacecredential.New(spacecredential.Config{SpaceURI: "at://" + account.DID + "/space/email.atmos.mailbox/primary", SpaceHostOrigin: front.URL, SigningKeys: keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen, Now: getNow})
				if err != nil {
					t.Fatal(err)
				}
				vault := newCredentialTestStore(t)
				putReadyRecord(t, vault, account, "synthetic-session", nil)
				source, err := newOfficialCredentialSource(account, vault, countRuntime{countSession{client}}, exchangerReaderIssuer{x})
				if err != nil {
					t.Fatal(err)
				}
				source.now = getNow
				// Keep the ready record's HTTPS account validation. Only this
				// synthetic session's transport target uses explicit loopback HTTP.
				source.target.Origin = front.URL
				defer source.dropReader(nil)
				var readers officialspaces.CredentialSource = source
				if !reuse {
					readers = uncachedCountSource{source}
				}
				provider, err := officialspaces.New(officialspaces.Config{Origin: front.URL, SpaceAuthorityDID: account.DID, RepoDID: account.DID, SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch, AllowHTTP: true, RepoSigningKeys: keys, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, source, readers)
				if err != nil {
					t.Fatal(err)
				}
				target := authorityv3.Target{ProviderID: provider.TransportID(), Origin: front.URL, SpaceURI: provider.Target().SpaceURI, RepoDID: account.DID, Epoch: officialspaces.PinnedEpoch, AuthorityCertificateGeneration: authorityv3.AuthorityGeneration}
				engine, err := authorityv3.NewOfficialEngine(provider, target)
				if err != nil {
					t.Fatal(err)
				}
				store := func(key string) {
					_, err := engine.Store(t.Context(), authorityv3.StoreInput{RecipientDID: account.DID, Raw: []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Synthetic\r\n\r\nSynthetic message"), Placement: authorityv3.Placement{SourceKey: key, Folders: []authorityv3.FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}, Keywords: []string{}}})
					if err != nil {
						t.Fatal(err)
					}
				}
				store("initial")
				snapshot, err := engine.Snapshot(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				selected := snapshot.Messages[0]
				inbox, _ := mailboxstate.StandardFolderID(account.DID, "inbox")
				if _, err := engine.IMAPMailbox(t.Context(), inbox); err != nil {
					t.Fatal(err)
				}
				// Start both policies with a cold credential and DID cache; mailbox
				// records and snapshots remain warm, as in a busy admitted mailbox.
				source.dropReader(nil)
				clock.Lock()
				now = now.Add(2 * time.Minute)
				clock.Unlock()
				mu.Lock()
				counts = map[string]int{}
				mu.Unlock()
				for tick := range 120 {
					if tick%2 == 0 {
						if _, err := engine.SubmissionInventory(t.Context(), "", "", 100); err != nil {
							t.Fatal(err)
						}
					}
					if profile == "IMAP IDLE" {
						if _, err := engine.IMAPMailbox(t.Context(), inbox); err != nil {
							t.Fatal(err)
						}
					} else if tick%2 == 0 {
						if _, err := provider.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
							t.Fatal(err)
						}
						if _, err := engine.ReadMessage(t.Context(), selected.LogicalMessageID, selected.Fingerprint); err != nil {
							t.Fatal(err)
						}
						if tick%8 == 0 {
							snapshot, err := engine.Snapshot(t.Context())
							if err != nil {
								t.Fatal(err)
							}
							state := snapshot.States[0]
							_, err = engine.AppendState(t.Context(), authorityv3.StateMutation{SnapshotID: snapshot.SnapshotID, LogicalMessageID: state.LogicalMessageID, OperationID: fmt.Sprintf("flag-%d", tick), ExpectedHeads: state.Heads, ExpectedHeadsDigest: state.HeadsDigest, ExpectedStateDigest: state.StateDigest, ExpectedHeight: state.Height, ExpectedRevisionCount: state.RevisionCount, Version: state.Version, MailboxIDs: state.MailboxIDs, Keywords: []string{"$seen"}})
							if err != nil {
								t.Fatal(err)
							}
							if _, err := provider.ReadSourceAuthenticatedRepository(t.Context()); err != nil {
								t.Fatal(err)
							}
						}
					}
					if tick == 40 || tick == 80 {
						store(fmt.Sprintf("inbound-%d", tick))
					}
					clock.Lock()
					now = now.Add(30 * time.Second)
					clock.Unlock()
				}
				mu.Lock()
				defer mu.Unlock()
				exchanges, resolutions, heads := counts["/xrpc/com.atproto.space.authorizeSpaceSync"], counts["/"+account.DID], counts["/xrpc/com.atproto.space.getLatestCommit"]
				t.Logf("per member/hour: exchanges=%d DID_resolutions=%d heads=%d routes=%v", exchanges, resolutions, heads, counts)
				wantExchanges, wantDIDs := 6, 36
				if profile == "IMAP IDLE" {
					wantExchanges, wantDIDs = 7, 33
				}
				if reuse && (exchanges != wantExchanges || resolutions != wantDIDs) {
					t.Fatalf("production exchanges=%d DID=%d; want %d and %d", exchanges, resolutions, wantExchanges, wantDIDs)
				}
				if !reuse && exchanges < 180 {
					t.Fatalf("uncached fixture unexpectedly reused credentials: %d", exchanges)
				}
				if heads < 180 {
					t.Fatalf("signed head checks missing: %d", heads)
				}
				results[reuse] = counts
			})
		}
		for route, count := range results[false] {
			if strings.HasPrefix(route, "/did:") || strings.HasSuffix(route, ".authorizeSpaceSync") {
				continue
			}
			if got := results[true][route]; got != count {
				t.Errorf("%s changed %s requests: before=%d after=%d", profile, route, count, got)
			}
		}
	}
}
