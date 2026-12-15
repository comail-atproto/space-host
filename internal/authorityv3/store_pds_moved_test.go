package authorityv3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// No mailbox request can follow a completed moved-PDS comparison.
type movedPDSCredentials struct {
	t          *testing.T
	reader     officialspaces.ScopedDoer
	beforeRead func()
	acquire    func(context.Context) (officialspaces.ScopedDoer, error)
}

func (c movedPDSCredentials) AcquireReader(ctx context.Context, _ officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if c.acquire != nil {
		return c.acquire(ctx)
	}
	if c.reader == nil {
		c.t.Fatal("moved PDS acquired a reader")
	}
	if c.beforeRead != nil {
		c.beforeRead()
	}
	return c.reader, nil
}
func (c movedPDSCredentials) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	c.t.Fatal("moved PDS acquired a writer")
	return nil, nil
}
func (movedPDSCredentials) IMAPCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return true, nil
}
func (movedPDSCredentials) SubmissionCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return true, nil
}

func TestWriteHandlersResolveMovedMemberPDS(t *testing.T) {
	target := testOfficialEngineTarget()
	target.RepoDID = inventoryPDSDID
	key, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	var lookups atomic.Int32
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lookups.Add(1)
		if r.URL.Path != "/"+target.RepoDID {
			t.Errorf("unexpected identity lookup: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                 target.RepoDID,
			"verificationMethod": []map[string]string{{"id": target.RepoDID + "#atproto", "type": "Multikey", "controller": target.RepoDID, "publicKeyMultibase": public.Multibase()}},
			"service":            []map[string]string{{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://moved.example.test"}},
		})
	}))
	defer plc.Close()
	heads := []string{"state-" + strings.Repeat("3", 64)}
	digest := "sha256-" + strings.Repeat("1", 64)
	folder := "folder-" + strings.Repeat("2", 64)
	store := storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID,
		Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: []byte("Subject: synthetic\r\n\r\nbody")}}
	appendStore := store
	appendStore.DeliveredAt = "2026-12-01T00:00:00Z"
	for _, test := range []struct {
		name, route, token, code string
		input                    any
	}{
		{"store", "/v3/messages/store", "authority", "StoreFailed", store},
		{"IMAP append", "/v3/messages/store", "authority", "StoreFailed", appendStore},
		{"IMAP copy", "/v3/imap/copy", "authority", "CopyFailed", imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy", SnapshotID: digest, SourceFolderID: folder, SourceUIDValidity: 1, DestinationFolderID: "folder-" + strings.Repeat("4", 64), Items: []imapCopyItem{{UID: 1, LogicalMessageID: digest, Version: digest}}}},
		{"state append", "/v3/state/append", "authority", "AppendFailed", stateRequest{Version: ProtocolVersion, Target: target, Mutation: StateMutation{SnapshotID: digest, LogicalMessageID: digest, OperationID: "append", ExpectedHeads: heads, ExpectedHeadsDigest: headsDigest("comail-message-state-heads-v1\x00", heads), ExpectedStateDigest: digest, ExpectedHeight: 1, ExpectedRevisionCount: 1, Version: digest, MailboxIDs: []string{folder}, Keywords: []string{}}}},
		{"submission claim", "/v3/submissions/claim", "relay", "SubmissionFailed", submissionClaimRequest{Version: ProtocolVersion, Target: target, SubmissionClaimInput: SubmissionClaimInput{OperationID: "send", RequestDigest: digest, Attempt: 1, ClaimToken: strings.Repeat("A", 43), Recipients: []string{"bob@example.test"}}}},
		{"submission intent", "/v3/submissions/intent", "inbox", "SubmissionFailed", submissionIntentRequest{Version: ProtocolVersion, Target: target, SubmissionIntentInput: SubmissionIntentInput{OperationID: "send", LogicalMessageID: digest, Fingerprint: digest, Sender: "alice@example.test", Recipients: []string{"bob@example.test"}}}},
		{"submission cancel", "/v3/submissions/cancel", "inbox", "SubmissionFailed", submissionCancelRequest{Version: ProtocolVersion, Target: target, SubmissionCancelInput: SubmissionCancelInput{OperationID: "send", RequestDigest: digest, Attempt: 1}}},
		{"submission result", "/v3/submissions/result", "relay", "SubmissionFailed", submissionResultRequest{Version: ProtocolVersion, Target: target, SubmissionResultInput: SubmissionResultInput{OperationID: "send", RequestDigest: digest, Attempt: 1}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			keys, err := spacecredential.NewDIDSigningKeyResolver(plc.URL, true)
			if err != nil {
				t.Fatal(err)
			}
			credentials := movedPDSCredentials{t: t}
			client, err := officialspaces.New(officialspaces.Config{Origin: target.Origin, SpaceAuthorityDID: target.RepoDID, RepoDID: target.RepoDID, SpaceKey: "primary", Epoch: target.Epoch, RepoSigningKeys: keys, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, credentials, credentials)
			if err != nil {
				t.Fatal(err)
			}
			engine, err := NewOfficialEngine(client, target)
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			handler := mustHandler(t, Config{Token: "authority", SubmissionInboxToken: "inbox", SubmissionRelayToken: "relay", Target: target, Engine: engine})
			before := lookups.Load()
			for range 2 {
				for _, aware := range []bool{true, false} {
					body, err := json.Marshal(test.input)
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequest(http.MethodPost, test.route, bytes.NewReader(body))
					req.Header.Set("Authorization", "Bearer "+test.token)
					req.Header.Set("Content-Type", "application/json")
					status, code := http.StatusBadGateway, test.code
					if aware {
						req.Header.Set("X-Comail-PDS-Moved", "1")
						status, code = http.StatusConflict, "PDSMoved"
					}
					resp := httptest.NewRecorder()
					handler.ServeHTTP(resp, req)
					if resp.Code != status || resp.Body.String() != "{\"error\":\""+code+"\"}\n" {
						t.Fatalf("aware=%t status=%d body=%s; want %d %s", aware, resp.Code, resp.Body, status, code)
					}
				}
			}
			if lookups.Load()-before != 1 {
				t.Errorf("identity lookups=%d; want one cold lookup and cached retries", lookups.Load()-before)
			}
			var event map[string]any
			if json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &event) != nil || event["msg"] != "member PDS moved; reads refused until an operator rebinds" || event["binding_id"] == "" || event["binding_id"] == nil {
				t.Fatalf("want one moved-PDS warning per binding: %s", logs.String())
			}
		})
	}
}

func (movedPDSCredentials) WithDelegation(_ context.Context, exchange func(string) error) error {
	return exchange("synthetic-delegation")
}

type movedPDSCopyEngine struct{ *storeFailureEngine }

func (e *movedPDSCopyEngine) CopyIMAP(context.Context, imapCopyRequest) (imapCopyResult, error) {
	return imapCopyResult{}, e.cause
}

func TestWriteHandlersKeepRateLimitWithMovedPDS(t *testing.T) {
	target := testTarget()
	caps := fullCapabilities(target)
	caps.NativeIMAPMailbox = true
	limited := repository.NewRateLimitError(http.Header{"Retry-After": {"17"}})
	moved := repository.TargetMismatch("repo_pds_origin")
	for _, cause := range []error{errors.Join(limited, moved), errors.Join(moved, limited)} {
		for _, aware := range []bool{false, true} {
			for _, route := range []string{"store", "copy"} {
				t.Run(fmt.Sprintf("%s/aware=%t/%v", route, aware, cause), func(t *testing.T) {
					engine := &movedPDSCopyEngine{&storeFailureEngine{fakeEngine: &fakeEngine{capabilities: caps}, cause: cause}}
					handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: engine})
					var input any = storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: []byte("synthetic mail")}}
					path, code := "/v3/messages/store", "StoreFailed"
					if route == "copy" {
						path, code = "/v3/imap/copy", "CopyFailed"
						input = imapCopyRequest{Version: ProtocolVersion, Target: target, OperationID: "copy", SnapshotID: "sha256-" + strings.Repeat("1", 64), SourceFolderID: "folder-" + strings.Repeat("2", 64), SourceUIDValidity: 1, DestinationFolderID: "folder-" + strings.Repeat("3", 64), Items: []imapCopyItem{{UID: 1, LogicalMessageID: "sha256-" + strings.Repeat("4", 64), Version: "sha256-" + strings.Repeat("5", 64)}}}
					}
					body, err := json.Marshal(input)
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
					req.Header.Set("Authorization", "Bearer authority")
					req.Header.Set("Content-Type", "application/json")
					if aware {
						req.Header.Set("X-Comail-PDS-Moved", "1")
					}
					resp := httptest.NewRecorder()
					handler.ServeHTTP(resp, req)
					if resp.Code != http.StatusTooManyRequests || resp.Header().Get("Retry-After") != "17" || resp.Body.String() != "{\"error\":\""+code+"\"}\n" {
						t.Fatalf("status=%d retry=%s body=%s", resp.Code, resp.Header().Get("Retry-After"), resp.Body)
					}
				})
			}
		}
	}
}

func TestStoreHandlerMovedPDSAfterCommit(t *testing.T) {
	for _, aware := range []bool{false, true} {
		t.Run(fmt.Sprintf("aware=%t", aware), func(t *testing.T) {
			target := testOfficialEngineTarget()
			writer := newFakeOfficialWriter(target)
			raw := []byte("synthetic mail")
			writer.upload = mailbox.BlobRef{Type: "blob", Ref: mailbox.CIDLink{Link: "bafkreiengine"}, MIMEType: mailbox.MessageMIMEType, Size: int64(len(raw))}
			engine, err := newOfficialEngine(writer, target, func(context.Context) (Snapshot, error) {
				if len(writer.batches) > 0 {
					return Snapshot{}, repository.TargetMismatch("repo_pds_origin")
				}
				return testEngineSnapshot(target, "sha256-"+strings.Repeat("1", 64)), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			handler := mustHandler(t, Config{Token: "authority", Target: target, Engine: engine})
			body, err := json.Marshal(storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: raw}})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/v3/messages/store", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer authority")
			req.Header.Set("Content-Type", "application/json")
			status, code := http.StatusBadGateway, "StoreFailed"
			if aware {
				req.Header.Set("X-Comail-PDS-Moved", "1")
				status, code = http.StatusConflict, "PDSMoved"
			}
			resp := httptest.NewRecorder()
			handler.ServeHTTP(resp, req)
			if resp.Code != status || resp.Body.String() != "{\"error\":\""+code+"\"}\n" || len(writer.batches) != 1 || len(writer.records) != 3 {
				t.Fatalf("status=%d body=%s batches=%d records=%d", resp.Code, resp.Body, len(writer.batches), len(writer.records))
			}
		})
	}
}

func TestStoreHandlerDetectsPDSMoveDuringCredentialRead(t *testing.T) {
	for _, phase := range []string{"credential read", "missing read signing key", "invalid read signing key", "reader renewal", "failed renewal lookup", "missing renewal signing key", "invalid renewal signing key"} {
		t.Run(phase, func(t *testing.T) {
			for _, firstAware := range []bool{true, false} {
				name := "legacy"
				if firstAware {
					name = "aware"
				}
				t.Run(name, func(t *testing.T) {
					key, err := atcrypto.GeneratePrivateKeyP256()
					if err != nil {
						t.Fatal(err)
					}
					public, err := key.PublicKey()
					if err != nil {
						t.Fatal(err)
					}
					var moved atomic.Bool
					var now atomic.Int64
					now.Store(time.Now().Unix())
					clock := func() time.Time { return time.Unix(now.Load(), 0) }
					var mailboxRequests atomic.Int32
					var exchanges atomic.Int32
					renewals := 0
					pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path != "/xrpc/com.atproto.space.authorizeSpaceSync" {
							mailboxRequests.Add(1)
							http.Error(w, "unexpected mailbox request", 500)
							return
						}
						var input struct{ Space, CredentialKey string }
						exchanges.Add(1)
						if json.NewDecoder(r.Body).Decode(&input) != nil {
							t.Error("invalid exchange request")
							w.WriteHeader(400)
							return
						}
						encode := func(v any) string {
							b, err := json.Marshal(v)
							if err != nil {
								t.Error(err)
							}
							return base64.RawURLEncoding.EncodeToString(b)
						}
						token := encode(map[string]string{"alg": "ES256", "typ": "atproto-space-credential+jwt", "kid": "#atproto"}) + "." + encode(map[string]any{"iss": inventoryPDSDID, "sub": input.Space, "cnf": map[string]string{"kid": input.CredentialKey}, "iat": clock().Unix(), "exp": clock().Add(10 * time.Minute).Unix(), "jti": "synthetic-credential"})
						sig, err := key.HashAndSign([]byte(token))
						if err != nil {
							t.Error(err)
							w.WriteHeader(500)
							return
						}
						_ = json.NewEncoder(w).Encode(map[string]string{"credential": token + "." + base64.RawURLEncoding.EncodeToString(sig)})
					}))
					defer pds.Close()
					plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if moved.Load() && phase == "failed renewal lookup" {
							http.Error(w, "directory unavailable", http.StatusServiceUnavailable)
							return
						}
						origin := pds.URL
						if moved.Load() {
							origin = "https://moved.example.test"
						}
						signingKeyID, signingKey := inventoryPDSDID+"#atproto", public.Multibase()
						if moved.Load() && (phase == "missing renewal signing key" || phase == "missing read signing key") {
							signingKeyID = inventoryPDSDID + "#other"
						}
						if moved.Load() && (phase == "invalid renewal signing key" || phase == "invalid read signing key") {
							signingKey = "invalid"
						}
						_ = json.NewEncoder(w).Encode(map[string]any{
							"id": inventoryPDSDID,
							"verificationMethod": []map[string]string{
								{"id": signingKeyID, "type": "Multikey", "controller": inventoryPDSDID, "publicKeyMultibase": signingKey},
								{"id": inventoryPDSDID + "#atproto_kem", "type": "Multikey", "controller": inventoryPDSDID, "publicKeyMultibase": public.Multibase()},
							},
							"service": []map[string]string{{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": origin}},
						})
					}))
					defer plc.Close()
					keys, err := spacecredential.NewDIDSigningKeyResolverWithClock(plc.URL, true, clock)
					if err != nil {
						t.Fatal(err)
					}
					space := "at://" + inventoryPDSDID + "/space/email.atmos.mailbox/primary"
					exchange, err := spacecredential.New(spacecredential.Config{SpaceURI: space, SpaceHostOrigin: pds.URL, SigningKeys: keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen, Now: clock})
					if err != nil {
						t.Fatal(err)
					}
					credential, err := exchange.Acquire(t.Context(), movedPDSCredentials{t: t})
					if err != nil {
						t.Fatal(err)
					}
					defer credential.Close()
					credentials := movedPDSCredentials{t: t, reader: credential, beforeRead: func() {
						// The preflight used the admitted document. Let it expire before the KEM lookup.
						moved.Store(true)
						now.Add(int64((3 * time.Minute) / time.Second))
					}}
					if strings.Contains(phase, "renewal") {
						cache := &spacecredential.ReaderCache{Now: clock}
						defer cache.Drop()
						lease, err := cache.Acquire(t.Context(), space, func(context.Context) (spacecredential.Reader, error) {
							return credential, nil
						})
						if err != nil {
							t.Fatal(err)
						}
						lease.Close()
						now.Add(int64((9*time.Minute + 45*time.Second) / time.Second))
						if !credential.NeedsRenewal(clock()) {
							t.Fatal("fixture reader does not need renewal")
						}
						// Refresh the old document, then move the PDS while it remains cached.
						if _, _, err := keys.ResolveRepoSource(t.Context(), inventoryPDSDID, false); err != nil {
							t.Fatal(err)
						}
						moved.Store(true)
						credentials = movedPDSCredentials{t: t, acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) {
							return cache.Acquire(ctx, space, func(ctx context.Context) (spacecredential.Reader, error) {
								renewals++
								return exchange.Acquire(ctx, movedPDSCredentials{t: t})
							})
						}}
					}
					client, err := officialspaces.New(officialspaces.Config{Origin: pds.URL, SpaceAuthorityDID: inventoryPDSDID, RepoDID: inventoryPDSDID, SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch, AllowHTTP: true, RepoSigningKeys: keys, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, credentials, credentials)
					if err != nil {
						t.Fatal(err)
					}
					target := Target{ProviderID: client.TransportID(), Origin: pds.URL, SpaceURI: space, RepoDID: inventoryPDSDID, Epoch: officialspaces.PinnedEpoch, AuthorityCertificateGeneration: AuthorityGeneration}
					engine, err := NewOfficialEngine(client, target)
					if err != nil {
						t.Fatal(err)
					}
					var logs bytes.Buffer
					previous := slog.Default()
					slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
					t.Cleanup(func() { slog.SetDefault(previous) })
					// Admit the exact loopback HTTP fixture; the production constructor requires HTTPS.
					handler := &Handler{target: target, engine: engine, tokenHash: sha256.Sum256([]byte("authority")), logger: slog.Default(), bindingID: "synthetic-binding"}
					body, err := json.Marshal(storeRequest{Version: ProtocolVersion, Target: target, RecipientDID: target.RepoDID, Placement: Placement{Folders: []FolderSelection{{SourceKey: "role:inbox", Name: "Inbox", Role: "inbox"}}}, Message: protocolMessage{Raw: []byte("synthetic mail")}})
					if err != nil {
						t.Fatal(err)
					}
					for _, aware := range []bool{firstAware, !firstAware, firstAware} {
						req := httptest.NewRequest(http.MethodPost, "/v3/messages/store", bytes.NewReader(body))
						req.Header.Set("Authorization", "Bearer authority")
						req.Header.Set("Content-Type", "application/json")
						status, code := http.StatusBadGateway, "StoreFailed"
						if aware {
							req.Header.Set("X-Comail-PDS-Moved", "1")
						}
						if aware && (phase == "credential read" || phase == "reader renewal") {
							status, code = http.StatusConflict, "PDSMoved"
						}
						resp := httptest.NewRecorder()
						handler.ServeHTTP(resp, req)
						if resp.Code != status || resp.Body.String() != "{\"error\":\""+code+"\"}\n" {
							t.Fatalf("aware=%t status=%d body=%s; want %d %s", aware, resp.Code, resp.Body, status, code)
						}
					}
					if mailboxRequests.Load() != 0 {
						t.Fatal("moved PDS sent a mailbox request")
					}
					if exchanges.Load() != 1 {
						t.Fatalf("credential exchanges=%d; want only the initial exchange", exchanges.Load())
					}
					wantRenewals := 0
					if phase == "reader renewal" || phase == "missing renewal signing key" || phase == "invalid renewal signing key" {
						wantRenewals = 1
					} else if phase == "failed renewal lookup" {
						wantRenewals = 3
					}
					if renewals != wantRenewals {
						t.Fatalf("renewals=%d; want %d", renewals, wantRenewals)
					}
					if phase != "credential read" && phase != "reader renewal" {
						if strings.Contains(logs.String(), "member PDS moved") {
							t.Fatal("failed lookup reported a move")
						}
						return
					}
					var event map[string]any
					if json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &event) != nil || event["msg"] != "member PDS moved; reads refused until an operator rebinds" {
						t.Fatalf("want one moved-PDS warning: %s", logs.String())
					}
				})
			}
		})
	}
}
