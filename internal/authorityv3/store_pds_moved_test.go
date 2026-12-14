package authorityv3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

// No mailbox request can follow a completed moved-PDS comparison.
type movedPDSCredentials struct {
	t          *testing.T
	reader     officialspaces.ScopedDoer
	beforeRead func()
}

func (c movedPDSCredentials) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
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

func TestStoreHandlerDetectsPDSMoveDuringCredentialRead(t *testing.T) {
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
			pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/xrpc/com.atproto.space.authorizeSpaceSync" {
					mailboxRequests.Add(1)
					http.Error(w, "unexpected mailbox request", 500)
					return
				}
				var input struct{ Space, CredentialKey string }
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
				origin := pds.URL
				if moved.Load() {
					origin = "https://moved.example.test"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": inventoryPDSDID,
					"verificationMethod": []map[string]string{
						{"id": inventoryPDSDID + "#atproto", "type": "Multikey", "controller": inventoryPDSDID, "publicKeyMultibase": public.Multibase()},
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
			var event map[string]any
			if json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &event) != nil || event["msg"] != "member PDS moved; reads refused until an operator rebinds" {
				t.Fatalf("want one moved-PDS warning: %s", logs.String())
			}
		})
	}
}
