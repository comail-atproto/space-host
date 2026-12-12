package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const testOrigin = "http://127.0.0.1:2583"
const testOwner = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
const testSender = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
const testThird = "did:plc:cccccccccccccccccccccccc"
const testSpace = "at://" + testOwner + "/space/network.atmail.mailbox/atmail-proof"

type handlerWriter struct {
	handler http.HandlerFunc
	closed  int
}

func (d *handlerWriter) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	return d, nil
}
func (d *handlerWriter) Do(_ context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	if r.URL.Path != "/xrpc/"+endpoint {
		return nil, errors.New("wrong endpoint")
	}
	w := httptest.NewRecorder()
	d.handler(w, r)
	response := w.Result()
	response.Request = r
	return response, nil
}
func (d *handlerWriter) Close() { d.closed++ }

func TestProvisionUsesAtmailPolicyAndDeclarationBeforeFinalVerify(t *testing.T) {
	var calls []string
	doer := &handlerWriter{handler: func(w http.ResponseWriter, r *http.Request) {
		endpoint := strings.TrimPrefix(r.URL.Path, "/xrpc/")
		calls = append(calls, endpoint)
		switch endpoint {
		case "com.atproto.space.createSpace":
			var input map[string]any
			if json.NewDecoder(r.Body).Decode(&input) != nil || input["spaceType"] != atmail.MailboxSpaceType || input["skey"] != "atmail-proof" {
				t.Fatal("wrong mailbox create target")
			}
			policy := input["policy"].(map[string]any)
			if policy["$type"] != "com.atproto.memberspace.policy" || policy["publicRead"] != false || policy["publicWrite"] != true {
				t.Fatal("wrong policy")
			}
			json.NewEncoder(w).Encode(map[string]any{"space": spaceuri.Wire(testSpace)})
		case "com.atproto.space.getSpace":
			if r.URL.Query().Get("space") != spaceuri.Wire(testSpace) {
				t.Fatal("wrong verify target")
			}
			json.NewEncoder(w).Encode(map[string]any{"space": spaceuri.Wire(testSpace), "policy": map[string]any{"$type": "com.atproto.memberspace.policy", "publicWrite": true}})
		case "com.atproto.memberspace.listMembers":
			io.WriteString(w, `{"members":[]}`)
		case "com.atproto.repo.putRecord":
			var input struct {
				Repo, Collection, Rkey string
				Record                 struct {
					Mailbox  string
					Versions []int
				}
			}
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.Repo != testOwner || input.Collection != atmail.DeclarationCollection || input.Rkey != "self" || input.Record.Mailbox != spaceuri.Wire(testSpace) || !reflect.DeepEqual(input.Record.Versions, []int{1}) {
				t.Fatal("wrong declaration")
			}
			json.NewEncoder(w).Encode(map[string]any{"uri": "at://" + testOwner + "/" + atmail.DeclarationCollection + "/self", "cid": "bafkreibcgsmioidvboqp3q67cya5bannbghmf3avj7pfux5prjhev2bxdi"})
		default:
			t.Fatal("unexpected provisioning request")
		}
	}}
	if err := provision(t.Context(), testOrigin, testOwner, doer); err != nil {
		t.Fatal(err)
	}
	put := -1
	for i, call := range calls {
		if call == "com.atproto.repo.putRecord" {
			put = i
		}
	}
	if calls[0] != "com.atproto.space.createSpace" || put < 1 || !reflect.DeepEqual(calls[put+1:], []string{"com.atproto.space.getSpace", "com.atproto.memberspace.listMembers"}) {
		t.Fatal("missing final verify")
	}
}

func testMessage() atmail.Message {
	return atmail.Message{ID: "e44c7a2c-6395-4556-bbc6-a93ceb6eb35d", Sender: testSender, To: []string{testOwner}, Subject: "Synthetic Atmail", Markdown: "Hello **recipient**.", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Extensions: map[string]any{"labProof": map[string]any{"text": "kept"}}}
}

func TestPublishBindsReceiptToExactDelivery(t *testing.T) {
	for _, mode := range []string{"valid", "wrong uri", "wrong cid", "server failure", "trailing JSON"} {
		t.Run(mode, func(t *testing.T) {
			message := testMessage()
			doer := &handlerWriter{handler: func(w http.ResponseWriter, r *http.Request) {
				var input struct {
					Space, Repo, Collection, Rkey string
					Validate                      *bool
					Record                        json.RawMessage
				}
				if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&input) != nil || input.Space != spaceuri.Wire(testSpace) || input.Repo != testSender || input.Collection != atmail.DeliveryCollection || input.Rkey != "delivery" || input.Validate == nil || *input.Validate {
					t.Fatal("wrong publish request")
				}
				received, err := atmail.ReadDelivery(testSpace, testSender, input.Record, atmail.Ceilings())
				if err != nil || !reflect.DeepEqual(received.Message.Extensions, message.Extensions) {
					t.Fatal("delivery lost its extension")
				}
				cid := recordCID(t, input.Record)
				uri := spaceuri.Wire(testSpace + "/" + testSender + "/" + atmail.DeliveryCollection + "/delivery")
				if mode == "wrong uri" {
					uri += "-other"
				}
				if mode == "wrong cid" {
					cid = "bafkreibcgsmioidvboqp3q67cya5bannbghmf3avj7pfux5prjhev2bxdi"
				}
				if mode == "server failure" {
					w.WriteHeader(500)
				}
				json.NewEncoder(w).Encode(map[string]any{"uri": uri, "cid": cid})
				if mode == "trailing JSON" {
					io.WriteString(w, `{}`)
				}
			}}
			got, err := publish(t.Context(), doer, officialspaces.Target{Origin: testOrigin, SpaceURI: testSpace, RepoDID: testSender}, message, "delivery")
			if (err == nil) != (mode == "valid") || doer.closed != 1 {
				t.Fatalf("publish accepted=%t closed=%d", err == nil, doer.closed)
			}
			if err == nil && (got.URI != testSpace+"/"+testSender+"/"+atmail.DeliveryCollection+"/delivery" || got.Message.ID != message.ID) {
				t.Fatal("wrong receipt")
			}
		})
	}
}

func TestReadRequiresExactDeliveryAndInvalidCount(t *testing.T) {
	m := testMessage()
	want := published{URI: testSpace + "/delivery", CID: "expected", Message: m}
	valid := officialspaces.AtmailRead{Deliveries: []officialspaces.AtmailDelivery{{URI: want.URI, CID: want.CID, Delivery: atmail.Received{Message: m}}}, Invalid: 1}
	if err := verifyRead(valid, []published{want}, 1); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"missing", "duplicate", "cid", "uri", "sender", "id", "markdown", "extension", "invalid count", "unsupported", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			got := valid
			got.Deliveries = append([]officialspaces.AtmailDelivery{}, valid.Deliveries...)
			switch mode {
			case "missing":
				got.Deliveries = nil
			case "duplicate":
				got.Deliveries = append(got.Deliveries, got.Deliveries[0])
			case "cid":
				got.Deliveries[0].CID = "other"
			case "uri":
				got.Deliveries[0].URI = "other"
			case "sender":
				got.Deliveries[0].Delivery.Message.Sender = testThird
			case "id":
				got.Deliveries[0].Delivery.Message.ID = "other"
			case "markdown":
				got.Deliveries[0].Delivery.Message.Markdown = "other"
			case "extension":
				got.Deliveries[0].Delivery.Message.Extensions = nil
			case "invalid count":
				got.Invalid = 0
			case "unsupported":
				got.Unsupported = 1
			case "unavailable":
				got.UnavailableWriters = []string{testSender}
			}
			if verifyRead(got, []published{want}, 1) == nil {
				t.Fatal("accepted incomplete or different delivery")
			}
		})
	}
}

func TestReadDenialRequiresExactPDSRefusal(t *testing.T) {
	for _, tc := range []struct {
		status  int
		code    string
		allowed bool
	}{{400, "RepoNotFound", true}, {200, "RepoNotFound", false}, {500, "RepoNotFound", false}, {401, "InvalidToken", false}, {400, "RecordNotFound", false}} {
		doer := &handlerWriter{handler: func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Query().Get("repo") != testSender || r.URL.Query().Get("space") != spaceuri.Wire(testSpace) {
				t.Fatal("wrong denial target")
			}
			w.WriteHeader(tc.status)
			json.NewEncoder(w).Encode(map[string]any{"error": tc.code})
		}}
		err := requireReadDenied(t.Context(), doer, testOrigin, testSpace, testSender, "delivery")
		if (err == nil) != tc.allowed {
			t.Fatal("wrong denial classification")
		}
	}
	for _, tc := range []struct {
		stage, reason, code string
		status              int
		allowed             bool
	}{{"credential_exchange", "http_status", "SpaceNotFound", 400, true}, {"credential_delegation", "http_status", "SpaceNotFound", 400, false}, {"credential_exchange", "http_status", "SpaceNotFound", 500, false}, {"credential_exchange", "http_status", "InvalidToken", 401, false}} {
		err := spacecredential.AcquisitionFailure(tc.stage, tc.reason, tc.status, namedRefusal(tc.code))
		if credentialDenied(err) != tc.allowed {
			t.Fatal("wrong credential denial classification")
		}
	}
	if credentialDenied(nil) || credentialDenied(errors.New("network failed")) {
		t.Fatal("failure counted as denial")
	}
}

type namedRefusal string

func (e namedRefusal) Error() string         { return "synthetic refusal" }
func (e namedRefusal) XRPCErrorName() string { return string(e) }

func recordCID(t *testing.T, raw []byte) string {
	t.Helper()
	value, err := atdata.UnmarshalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := atmail.CID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}

func TestRunRejectsDuplicateAccountsAndReturnsOnlyBooleans(t *testing.T) {
	file := filepath.Join(t.TempDir(), "account.json")
	data, err := json.Marshal(accountFile{DID: testSender, AccessJWT: "private-synthetic-token"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := run(t.Context(), testOrigin, "http://127.0.0.1:3001", file, file, file)
	if err == nil || strings.Contains(err.Error(), "private-synthetic-token") || strings.Contains(err.Error(), testSender) {
		t.Fatal("invalid account failure leaked private data")
	}
	raw, err := json.Marshal(output)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 10 {
		t.Fatal("missing proof checks")
	}
	for _, value := range fields {
		if value != false {
			t.Fatal("failure output was not a false boolean")
		}
	}
}

func TestReaderRejectsAnotherTargetBeforeAcquisition(t *testing.T) {
	source := &credentialReaderSource{origin: testOrigin, space: testSpace, authority: true}
	for _, target := range []officialspaces.Target{
		{Origin: testOrigin, SpaceURI: testSpace + "other", RepoDID: testOwner, Epoch: officialspaces.AtmailMailboxPinnedEpoch},
		{Origin: testOrigin, SpaceURI: testSpace, RepoDID: testThird, Epoch: officialspaces.AtmailMailboxPinnedEpoch},
		{Origin: "http://127.0.0.1:2584", SpaceURI: testSpace, RepoDID: testOwner, Epoch: officialspaces.AtmailMailboxPinnedEpoch},
		{Origin: testOrigin, SpaceURI: testSpace, RepoDID: testOwner, Epoch: officialspaces.PinnedEpoch},
	} {
		if _, err := source.AcquireReader(t.Context(), target); err == nil {
			t.Fatal("accepted another reader target")
		}
	}
}
