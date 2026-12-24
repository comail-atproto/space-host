package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	cidlib "github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

const (
	testSpaceDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	testDID      = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	testSpaceURI = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.mailbox/primary"
	testCID      = "bafyreid3uyzt4jcdm5b5x7czizehgqbxp4pmztqv55c4n3z7s2xmq2lm2e"
)

func TestNewPinsOfficialAlphaTargetAndAuthLanes(t *testing.T) {
	if strings.HasPrefix(PinnedEpoch, "atproto-") || PinnedCompatibilityBaseCommit != "89deb9faca20e56fa2a262fe9746ed52bc1095ba" {
		t.Fatalf("hosted behavior epoch must not masquerade as a deployed source commit: %q / %q", PinnedEpoch, PinnedCompatibilityBaseCommit)
	}
	writer := &scriptedWriterSource{}
	reader := &scriptedSource{}
	client, err := New(Config{
		Origin: "https://SPACES.EXAMPLE:443/", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch,
		ApplicationRecordValidator: acceptTestApplicationRecord,
	}, writer, reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := client.TransportID(); got != "official-spaces-transport@"+PinnedEpoch {
		t.Fatalf("transport id = %q", got)
	}
	if got := client.Target(); got.Origin != "https://spaces.example" || got.SpaceURI != testSpaceURI || got.RepoDID != testDID || got.Epoch != PinnedEpoch {
		t.Fatalf("target = %#v", got)
	}

	tests := []struct {
		name   string
		config Config
		writer WriterSource
		reader CredentialSource
	}{
		{name: "missing writer", config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch}, reader: reader},
		{name: "missing reader", config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch}, writer: writer},
		{name: "wrong epoch", config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: "moving"}, writer: writer, reader: reader},
		{name: "pathful origin", config: Config{Origin: "https://spaces.example/x", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch}, writer: writer, reader: reader},
		{name: "public HTTP", config: Config{Origin: "http://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch, AllowHTTP: true}, writer: writer, reader: reader},
		{name: "wildcard key", config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "*", Epoch: PinnedEpoch}, writer: writer, reader: reader},
		{name: "missing application validator", config: Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch}, writer: writer, reader: reader},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.config, test.writer, test.reader); err == nil {
				t.Fatal("expected constructor rejection")
			}
		})
	}
	for _, limit := range []int{-1, MaxApplicationValidatedCreateTranscriptPaths + 1} {
		if _, err := New(Config{
			Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID,
			SpaceKey: "primary", Epoch: PinnedEpoch, ApplicationValidatedCreateTranscriptLimit: limit,
			ApplicationRecordValidator: acceptTestApplicationRecord,
		}, writer, reader); err == nil {
			t.Fatalf("unsafe transcript limit accepted: %d", limit)
		}
	}
}

func TestUploadMessageBlobUsesMemberOAuthAndValidatesReceipt(t *testing.T) {
	raw := []byte("From: sender@example.test\r\nTo: user@example.test\r\n\r\nhello\r\n")
	blobCID := testBlobCID(t, raw)
	writer := &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		if endpoint != uploadBlobEndpoint || request.Method != http.MethodPost || request.URL.String() != "https://spaces.example/xrpc/"+uploadBlobEndpoint ||
			request.Header.Get("Content-Type") != mailbox.MessageMIMEType || request.Header.Get("Cache-Control") != "no-store" || string(body) != string(raw) {
			t.Fatalf("unexpected upload request: endpoint=%q method=%q url=%q headers=%v body=%q", endpoint, request.Method, request.URL, request.Header, body)
		}
		return jsonResponse(request, http.StatusOK, `{"blob":{"$type":"blob","ref":{"$link":"`+blobCID+`"},"mimeType":"message/rfc822","size":`+fmt.Sprint(len(raw))+`}}`), nil
	}}
	source := &scriptedWriterSource{doer: writer}
	client, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch,
		ApplicationRecordValidator: acceptTestApplicationRecord,
	}, source, &scriptedSource{})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := client.UploadMessageBlob(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if blob.Ref.Link != blobCID || blob.MIMEType != mailbox.MessageMIMEType || blob.Size != int64(len(raw)) {
		t.Fatalf("blob = %#v", blob)
	}
	if source.acquired != 1 || source.closed != 1 {
		t.Fatalf("acquired=%d closed=%d", source.acquired, source.closed)
	}

	for _, bad := range [][]byte{nil, make([]byte, mailbox.MaxRawMessageBytes+1)} {
		if _, err := client.UploadMessageBlob(context.Background(), bad); err == nil {
			t.Fatal("expected invalid message rejection")
		}
	}
}

func TestUploadMessageBlobRejectsCIDForDifferentBytes(t *testing.T) {
	raw := []byte("synthetic message")
	wrongCID := testBlobCID(t, []byte("different bytes"))
	writer := &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
		return jsonResponse(request, http.StatusOK, `{"blob":{"$type":"blob","ref":{"$link":"`+wrongCID+`"},"mimeType":"message/rfc822","size":`+fmt.Sprint(len(raw))+`}}`), nil
	}}
	client := newTestClient(t, writer, &scriptedSource{})
	if _, err := client.UploadMessageBlob(context.Background(), raw); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("error = %v", err)
	}
}

func TestCreateBatchIsApplicationValidatedAndExplicitlyBypassesHostedLexiconValidation(t *testing.T) {
	value := json.RawMessage(`{"$type":"email.atmos.message","raw":{"$type":"blob","ref":{"$link":"` + testCID + `"},"mimeType":"message/rfc822","size":1},"sha256":"x","size":1,"deliveryFingerprint":"x","logicalMessageId":"x","initialMailbox":"Inbox"}`)
	validated := 0
	writer := &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
		if endpoint != applyWritesEndpoint || request.Method != http.MethodPost || request.URL.String() != "https://spaces.example/xrpc/"+applyWritesEndpoint || request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected apply request: endpoint=%q method=%q url=%q", endpoint, request.Method, request.URL)
		}
		var input struct {
			Space    string `json:"space"`
			Repo     string `json:"repo"`
			Validate *bool  `json:"validate"`
			Writes   []struct {
				Type       string          `json:"$type"`
				Collection string          `json:"collection"`
				RKey       string          `json:"rkey"`
				Value      json.RawMessage `json:"value"`
			} `json:"writes"`
		}
		if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
			t.Fatal(err)
		}
		if input.Space != spaceuri.Wire(testSpaceURI) || input.Repo != testDID || input.Validate == nil || *input.Validate || len(input.Writes) != 1 ||
			input.Writes[0].Type != createType || input.Writes[0].Collection != mailbox.MessageCollection || input.Writes[0].RKey != "one" || string(input.Writes[0].Value) != string(value) {
			t.Fatalf("input = %#v", input)
		}
		return jsonResponse(request, http.StatusOK, `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+testSpaceURI+`/`+testDID+`/email.atmos.message/one","cid":"`+testCID+`"}]}`), nil
	}}
	client, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID,
		SpaceKey: "primary", Epoch: PinnedEpoch,
		ApplicationValidatedCreateTranscriptLimit: MaxApplicationValidatedCreateTranscriptPaths,
		ApplicationRecordValidator: func(repoDID, collection, rkey string, got json.RawMessage) error {
			validated++
			if repoDID != testDID || collection != mailbox.MessageCollection || rkey != "one" || string(got) != string(value) {
				t.Fatalf("unexpected application validation target: %q %q %q %s", repoDID, collection, rkey, got)
			}
			return nil
		},
	}, &scriptedWriterSource{doer: writer}, &scriptedSource{})
	if err != nil {
		t.Fatal(err)
	}
	results, err := client.CreateBatch(context.Background(), []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: value}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].URI != testSpaceURI+"/"+testDID+"/email.atmos.message/one" || results[0].CID != testCID {
		t.Fatalf("results = %#v", results)
	}
	if validated != 1 {
		t.Fatalf("application validations=%d; want 1", validated)
	}
	commitments, enabled := client.ApplicationValidatedCreateCommitments()
	valueSHA256, err := ApplicationValueSHA256(value)
	if err != nil {
		t.Fatal(err)
	}
	wantCommitment := RecordCommitment{Collection: mailbox.MessageCollection, RKey: "one", ValueSHA256: valueSHA256}
	if !enabled || len(commitments) != 1 || commitments[0] != wantCommitment {
		t.Fatalf("enabled=%v validated commitments=%#v", enabled, commitments)
	}
	commitments[0].RKey = "mutated"
	if got, gotEnabled := client.ApplicationValidatedCreateCommitments(); !gotEnabled || len(got) != 1 || got[0] != wantCommitment {
		t.Fatalf("validated commitment transcript was mutable: %#v", got)
	}
}

func TestApplicationValueSHA256CanonicalizesObjectOrderAndBindsValue(t *testing.T) {
	first, err := ApplicationValueSHA256(json.RawMessage(`{"$type":"email.atmos.message","initialMailbox":"Inbox","size":1}`))
	if err != nil {
		t.Fatal(err)
	}
	reordered, err := ApplicationValueSHA256(json.RawMessage(`{"size":1,"initialMailbox":"Inbox","$type":"email.atmos.message"}`))
	if err != nil {
		t.Fatal(err)
	}
	changed, err := ApplicationValueSHA256(json.RawMessage(`{"$type":"email.atmos.message","initialMailbox":"Archive","size":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if first != reordered || first == changed || !strings.HasPrefix(first, "sha256-") {
		t.Fatalf("first=%q reordered=%q changed=%q", first, reordered, changed)
	}
	for _, invalid := range []json.RawMessage{nil, json.RawMessage(`{`), json.RawMessage(`{} {}`)} {
		if _, err := ApplicationValueSHA256(invalid); err == nil {
			t.Fatalf("invalid value was committed: %q", invalid)
		}
	}
}

func TestApplicationValidatedCreateTranscriptIsDefaultOffAndOverflowFailsBeforeWrite(t *testing.T) {
	value := json.RawMessage(`{"$type":"email.atmos.message"}`)
	writes := 0
	writer := &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
		writes++
		return jsonResponse(request, http.StatusOK, `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+testSpaceURI+`/`+testDID+`/email.atmos.message/one","cid":"`+testCID+`"}]}`), nil
	}}
	production := newTestClient(t, writer, &scriptedSource{})
	if _, err := production.CreateBatch(t.Context(), []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: value}}); err != nil {
		t.Fatal(err)
	}
	if commitments, enabled := production.ApplicationValidatedCreateCommitments(); enabled || commitments != nil {
		t.Fatalf("production transcript enabled=%v commitments=%#v", enabled, commitments)
	}

	certification, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID,
		SpaceKey: "primary", Epoch: PinnedEpoch,
		ApplicationValidatedCreateTranscriptLimit: MaxApplicationValidatedCreateTranscriptPaths,
		ApplicationRecordValidator:                acceptTestApplicationRecord,
	}, &scriptedWriterSource{doer: writer}, &scriptedSource{})
	if err != nil {
		t.Fatal(err)
	}
	certification.applicationValidatedCreates = make([]RecordCommitment, MaxApplicationValidatedCreateTranscriptPaths)
	if _, err := certification.CreateBatch(t.Context(), []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: value}}); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("overflow error=%v", err)
	}
	if writes != 1 {
		t.Fatalf("overflow reached writer: calls=%d", writes)
	}
	if commitments, enabled := certification.ApplicationValidatedCreateCommitments(); !enabled || len(commitments) != MaxApplicationValidatedCreateTranscriptPaths {
		t.Fatalf("overflow transcript enabled=%v count=%d", enabled, len(commitments))
	}
}

func TestApplicationValidatedCreateTranscriptReservesCapacityWithoutHoldingLockAcrossWrite(t *testing.T) {
	value := json.RawMessage(`{"$type":"email.atmos.message"}`)
	entered := make(chan struct{})
	release := make(chan struct{})
	writes := 0
	writer := &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
		writes++
		close(entered)
		<-release
		return jsonResponse(request, http.StatusOK, `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+testSpaceURI+`/`+testDID+`/email.atmos.message/one","cid":"`+testCID+`"}]}`), nil
	}}
	client, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID,
		SpaceKey: "primary", Epoch: PinnedEpoch, ApplicationValidatedCreateTranscriptLimit: 1,
		ApplicationRecordValidator: acceptTestApplicationRecord,
	}, &scriptedWriterSource{doer: writer}, &scriptedSource{})
	if err != nil {
		t.Fatal(err)
	}
	firstErr := make(chan error, 1)
	go func() {
		_, createErr := client.CreateBatch(context.Background(), []Create{{
			Collection: mailbox.MessageCollection, RKey: "one", Value: value,
		}})
		firstErr <- createErr
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first write did not reach provider")
	}

	readDone := make(chan struct{})
	go func() {
		commitments, enabled := client.ApplicationValidatedCreateCommitments()
		if !enabled || len(commitments) != 0 {
			t.Errorf("pending transcript enabled=%v commitments=%#v", enabled, commitments)
		}
		close(readDone)
	}()
	select {
	case <-readDone:
	case <-time.After(time.Second):
		t.Fatal("transcript mutex was held across provider write")
	}
	if _, err := client.CreateBatch(t.Context(), []Create{{
		Collection: mailbox.MessageCollection, RKey: "two", Value: value,
	}}); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("pending-capacity overflow error=%v", err)
	}
	if writes != 1 {
		t.Fatalf("pending overflow reached provider: calls=%d", writes)
	}
	close(release)
	if err := <-firstErr; err != nil {
		t.Fatal(err)
	}
	if commitments, enabled := client.ApplicationValidatedCreateCommitments(); !enabled || len(commitments) != 1 || commitments[0].RKey != "one" {
		t.Fatalf("final transcript enabled=%v commitments=%#v", enabled, commitments)
	}
}

func TestCreateBatchRejectsUnsafeInputsBeforeMemberOAuth(t *testing.T) {
	writer := &scriptedDoer{handle: func(*http.Request, string) (*http.Response, error) {
		t.Fatal("writer must not be called")
		return nil, nil
	}}
	client := newTestClient(t, writer, &scriptedSource{})
	tests := []struct {
		name    string
		creates []Create
	}{
		{name: "empty"},
		{name: "too many", creates: make([]Create, maxWrites+1)},
		{name: "legacy collection", creates: []Create{{Collection: mailbox.MessageStateCollection, RKey: "one", Value: json.RawMessage(`{"$type":"email.atmos.messageState"}`)}}},
		{name: "invalid key", creates: []Create{{Collection: mailbox.MessageCollection, RKey: "bad/key", Value: json.RawMessage(`{"$type":"email.atmos.message"}`)}}},
		{name: "wrong type", creates: []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: json.RawMessage(`{"$type":"email.atmos.folderRevision"}`)}}},
		{name: "missing type", creates: []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: json.RawMessage(`{"value":true}`)}}},
		{name: "invalid JSON", creates: []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: json.RawMessage(`{`)}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := client.CreateBatch(context.Background(), test.creates); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestCreateBatchAcceptsBlackskyCommitMetadata(t *testing.T) {
	uri := testSpaceURI + "/" + testDID + "/email.atmos.message/one"
	writer := &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
		return jsonResponse(request, http.StatusOK, `{
			"commit":{"rev":"3m4q2zz5fns2k","hash":"`+strings.Repeat("ab", 32)+`"},
			"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+spaceuri.Wire(uri)+`","cid":"`+testCID+`"}]
		}`), nil
	}}
	client := newTestClient(t, writer, &scriptedSource{})
	results, err := client.CreateBatch(t.Context(), []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: json.RawMessage(`{"$type":"email.atmos.message"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].URI != uri || results[0].CID != testCID {
		t.Fatalf("results = %#v", results)
	}
}

func TestCreateBatchRejectsUntrustedReceiptsWithoutLeakingBodies(t *testing.T) {
	value := json.RawMessage(`{"$type":"email.atmos.message"}`)
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "unexpected unknown provider validation", status: http.StatusOK, body: `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"` + testSpaceURI + `/` + testDID + `/email.atmos.message/one","cid":"` + testCID + `","validationStatus":"unknown"}]}`},
		{name: "unexpected valid provider validation", status: http.StatusOK, body: `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"` + testSpaceURI + `/` + testDID + `/email.atmos.message/one","cid":"` + testCID + `","validationStatus":"valid"}]}`},
		{name: "wrong result type", status: http.StatusOK, body: `{"results":[{"$type":"com.atproto.space.applyWrites#updateResult","uri":"` + testSpaceURI + `/` + testDID + `/email.atmos.message/one","cid":"` + testCID + `","validationStatus":"valid"}]}`},
		{name: "wrong author", status: http.StatusOK, body: `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"` + testSpaceURI + `/did:plc:other/email.atmos.message/one","cid":"` + testCID + `","validationStatus":"valid"}]}`},
		{name: "invalid CID", status: http.StatusOK, body: `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"` + testSpaceURI + `/` + testDID + `/email.atmos.message/one","cid":"not-a-cid","validationStatus":"valid"}]}`},
		{name: "unknown output field", status: http.StatusOK, body: `{"results":[],"secret":"DO-NOT-LEAK"}`},
		{name: "commit without results", status: http.StatusOK, body: `{"commit":{"rev":"3m4q2zz5fns2k","hash":"` + strings.Repeat("ab", 32) + `"}}`},
		{name: "unknown commit field", status: http.StatusOK, body: `{"commit":{"secret":"DO-NOT-LEAK"},"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"` + testSpaceURI + `/` + testDID + `/email.atmos.message/one","cid":"` + testCID + `"}]}`},
		{name: "provider error", status: http.StatusBadRequest, body: `{"error":"UnknownLexicon","message":"DO-NOT-LEAK"}`},
		{name: "opaque error code", status: http.StatusBadRequest, body: `{"error":"abc.def:ghi","message":"synthetic"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			writer := &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
				return jsonResponse(request, test.status, test.body), nil
			}}
			client, err := New(Config{
				Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID,
				SpaceKey: "primary", Epoch: PinnedEpoch, ApplicationValidatedCreateTranscriptLimit: 1,
				ApplicationRecordValidator: acceptTestApplicationRecord,
			}, &scriptedWriterSource{doer: writer}, &scriptedSource{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.CreateBatch(context.Background(), []Create{{Collection: mailbox.MessageCollection, RKey: "one", Value: value}}); err == nil {
				t.Fatal("expected receipt rejection")
			} else if strings.Contains(err.Error(), "DO-NOT-LEAK") || strings.Contains(err.Error(), "abc.def:ghi") || strings.Contains(err.Error(), test.body) {
				t.Fatalf("error leaked provider body: %v", err)
			}
			if commitments, _ := client.ApplicationValidatedCreateCommitments(); len(commitments) != 0 {
				t.Fatalf("rejected batch entered validated transcript: %#v", commitments)
			}
		})
	}
}

func TestReadsUseOneFreshCredentialPerOperationAndCloseIt(t *testing.T) {
	blobCID := testBlobCID(t, []byte("x"))
	reader := &scriptedSource{newDoer: func(call int) *scriptedDoer {
		return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			switch call {
			case 1:
				if endpoint != getRecordEndpoint || request.URL.Query().Get("space") != spaceuri.Wire(testSpaceURI) || request.URL.Query().Get("repo") != testDID || request.URL.Query().Get("collection") != mailbox.MessageCollection || request.URL.Query().Get("rkey") != "one" {
					t.Fatalf("unexpected getRecord request: %s endpoint=%q", request.URL, endpoint)
				}
				return jsonResponse(request, http.StatusOK, `{"uri":"`+testSpaceURI+`/`+testDID+`/email.atmos.message/one","cid":"`+testCID+`","value":{"$type":"email.atmos.message"}}`), nil
			case 2:
				if endpoint != getBlobEndpoint || request.URL.Query().Get("cid") != blobCID {
					t.Fatalf("unexpected getBlob request: %s endpoint=%q", request.URL, endpoint)
				}
				response := rawResponse(request, http.StatusOK, "message/rfc822", "x")
				return response, nil
			default:
				t.Fatalf("unexpected credential acquisition %d", call)
				return nil, nil
			}
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	record, err := client.InspectRecord(context.Background(), mailbox.MessageCollection, "one")
	if err != nil {
		t.Fatal(err)
	}
	if record.URI != testSpaceURI+"/"+testDID+"/email.atmos.message/one" || record.CID != testCID || string(record.Value) != `{"$type":"email.atmos.message"}` {
		t.Fatalf("record = %#v", record)
	}
	blob, err := client.GetBlob(context.Background(), blobCID)
	if err != nil {
		t.Fatal(err)
	}
	if string(blob) != "x" || reader.acquired != 2 || reader.closed != 2 {
		t.Fatalf("blob=%q acquired=%d closed=%d", blob, reader.acquired, reader.closed)
	}
}

func TestListRecordsAndBlobsExhaustBoundedPagination(t *testing.T) {
	blobCID := testBlobCID(t, []byte("x"))
	reader := &scriptedSource{newDoer: func(call int) *scriptedDoer {
		return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			cursor := request.URL.Query().Get("cursor")
			switch {
			case call == 1 && endpoint == listRecordsEndpoint && cursor == "":
				return jsonResponse(request, http.StatusOK, `{"cursor":"`+spaceuri.Wire(testSpaceURI)+`/`+testDID+`/email.atmos.message/one","records":[{"collection":"email.atmos.message","rkey":"one","cid":"`+testCID+`","value":{"$type":"email.atmos.message"}}]}`), nil
			case call == 1 && endpoint == listRecordsEndpoint && cursor == spaceuri.Wire(testSpaceURI)+"/"+testDID+"/email.atmos.message/one":
				return jsonResponse(request, http.StatusOK, `{"records":[]}`), nil
			case call == 2 && endpoint == listBlobsEndpoint && cursor == "":
				return jsonResponse(request, http.StatusOK, `{"cids":["`+blobCID+`"]}`), nil
			default:
				t.Fatalf("unexpected paged request call=%d endpoint=%q cursor=%q", call, endpoint, cursor)
				return nil, nil
			}
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	records, err := client.InspectRecords(context.Background(), mailbox.MessageCollection, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].URI != testSpaceURI+"/"+testDID+"/email.atmos.message/one" {
		t.Fatalf("records = %#v", records)
	}
	cids, err := client.ListBlobs(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cids) != 1 || cids[0] != blobCID || reader.acquired != 2 || reader.closed != 2 {
		t.Fatalf("cids=%v acquired=%d closed=%d", cids, reader.acquired, reader.closed)
	}
}

func TestInspectRecordsRejectsMissingRequiredInventory(t *testing.T) {
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		return &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
			return jsonResponse(request, http.StatusOK, `{}`), nil
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	if _, err := client.InspectRecords(context.Background(), mailbox.MessageCollection, true); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("error = %v", err)
	}
	if reader.closed != 1 {
		t.Fatalf("closed = %d", reader.closed)
	}
}

func TestStreamRepoKeepsCredentialScopedToConsumer(t *testing.T) {
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		return &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			if endpoint != getRepoEndpoint || request.URL.Query().Get("space") != spaceuri.Wire(testSpaceURI) || request.URL.Query().Get("repo") != testDID || request.URL.Query().Get("excludeValues") != "true" {
				t.Fatalf("unexpected getRepo request: %s endpoint=%q", request.URL, endpoint)
			}
			return rawResponse(request, http.StatusOK, "application/vnd.ipld.car", "synthetic-car"), nil
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	var got string
	err := client.StreamRepo(context.Background(), true, func(input io.Reader) error {
		if reader.closed != 0 {
			t.Fatal("credential closed before CAR consumer returned")
		}
		data, err := io.ReadAll(input)
		got = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != "synthetic-car" || reader.closed != 1 {
		t.Fatalf("got=%q closed=%d", got, reader.closed)
	}
}

func TestStreamRepoRejectsConsumerThatDoesNotExhaustSnapshot(t *testing.T) {
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		return &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
			return rawResponse(request, http.StatusOK, "application/vnd.ipld.car", "synthetic-car"), nil
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	if err := client.StreamRepo(context.Background(), false, func(io.Reader) error { return nil }); !errors.Is(err, mailbox.ErrIntegrity) {
		t.Fatalf("error = %v", err)
	}
	if reader.closed != 1 {
		t.Fatalf("closed = %d", reader.closed)
	}
}

func TestReadRejectsResponseTargetDriftAndStillClosesCredential(t *testing.T) {
	reader := &scriptedSource{newDoer: func(int) *scriptedDoer {
		return &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
			drifted, _ := http.NewRequest(http.MethodGet, "https://evil.example/xrpc/com.atproto.space.getRecord", nil)
			return jsonResponse(drifted, http.StatusOK, `{"uri":"x","cid":"x","value":{}}`), nil
		}}
	}}
	client := newTestClient(t, &scriptedDoer{}, reader)
	_, err := client.InspectRecord(context.Background(), mailbox.MessageCollection, "one")
	if !errors.Is(err, repository.ErrTarget) {
		t.Fatalf("error = %v", err)
	}
	requireTargetMismatchReason(t, err, "response_url")
	if reader.closed != 1 {
		t.Fatalf("closed = %d", reader.closed)
	}
}

func TestReadClosesCredentialReturnedAlongsideAcquireError(t *testing.T) {
	reader := &scriptedSource{acquireErr: fmt.Errorf("DO-NOT-LEAK: %w", repository.ErrRevoked)}
	client := newTestClient(t, &scriptedDoer{}, reader)
	if _, err := client.InspectRecord(context.Background(), mailbox.MessageCollection, "one"); !errors.Is(err, repository.ErrRevoked) || strings.Contains(err.Error(), "DO-NOT-LEAK") {
		t.Fatalf("error = %v", err)
	}
	if reader.closed != 1 {
		t.Fatalf("closed = %d", reader.closed)
	}
}

func TestProviderHTTPNotFoundIsSemanticWithoutKnownErrorCode(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusNotFound,
		Body:       io.NopCloser(strings.NewReader(`{"error":"ImplementationSpecificNotFound"}`)),
	}
	err := decodeProviderError(response)
	if !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("not-found error = %v", err)
	}
	var providerErr *ProviderError
	if !errors.As(err, &providerErr) || providerErr.Status != http.StatusNotFound || providerErr.Code != "" {
		t.Fatalf("provider error = %#v", providerErr)
	}
	if strings.Contains(err.Error(), "ImplementationSpecificNotFound") {
		t.Fatalf("implementation-specific code leaked: %v", err)
	}
}

func TestProviderMissingScopeRequiresReauthorization(t *testing.T) {
	for _, tc := range []struct {
		status      int
		name        string
		reauthorize bool
	}{
		{http.StatusForbidden, "ScopeMissing", true},
		{http.StatusForbidden, "ScopeMissingError", true},
		{http.StatusForbidden, "NotAuthorized", false},
		{http.StatusBadGateway, "ScopeMissing", false},
	} {
		response := &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(`{"error":"` + tc.name + `","message":"DO-NOT-LEAK"}`))}
		err := decodeProviderError(response)
		var providerErr *ProviderError
		if errors.Is(err, ErrReauthorizationRequired) != tc.reauthorize || !errors.As(err, &providerErr) || providerErr.Status != tc.status || strings.Contains(err.Error(), "DO-NOT-LEAK") {
			t.Fatalf("%d %s: error = %v", tc.status, tc.name, err)
		}
	}
}

func TestWriteClosesCapabilityReturnedAlongsideReauthorizationError(t *testing.T) {
	source := &scriptedWriterSource{
		doer: &scriptedDoer{handle: func(*http.Request, string) (*http.Response, error) {
			t.Fatal("writer must not be used")
			return nil, nil
		}},
		acquireErr: fmt.Errorf("DO-NOT-LEAK: %w", ErrReauthorizationRequired),
	}
	client, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch,
		ApplicationRecordValidator: acceptTestApplicationRecord,
	}, source, &scriptedSource{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.UploadMessageBlob(context.Background(), []byte("synthetic")); !errors.Is(err, ErrReauthorizationRequired) || strings.Contains(err.Error(), "DO-NOT-LEAK") {
		t.Fatalf("error = %v", err)
	}
	if source.acquired != 1 || source.closed != 1 {
		t.Fatalf("acquired=%d closed=%d", source.acquired, source.closed)
	}
}

func newTestClient(t *testing.T, writer *scriptedDoer, reader CredentialSource) *Client {
	t.Helper()
	client, err := New(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "primary", Epoch: PinnedEpoch,
		ApplicationRecordValidator: acceptTestApplicationRecord,
	}, &scriptedWriterSource{doer: writer}, reader)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func acceptTestApplicationRecord(string, string, string, json.RawMessage) error { return nil }

type scriptedDoer struct {
	handle func(*http.Request, string) (*http.Response, error)
	closed func()
}

func (d *scriptedDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	if d.handle == nil {
		return nil, errors.New("unexpected authenticated request")
	}
	return d.handle(request, endpoint)
}

func (d *scriptedDoer) Close() {
	if d.closed != nil {
		d.closed()
	}
}

type scriptedSource struct {
	newDoer    func(int) *scriptedDoer
	acquireErr error
	acquired   int
	closed     int
}

func (s *scriptedSource) AcquireReader(_ context.Context, target Target) (ScopedDoer, error) {
	if target.Origin != "https://spaces.example" || target.SpaceURI != testSpaceURI || target.RepoDID != testDID || target.Epoch != PinnedEpoch {
		return nil, repository.ErrTarget
	}
	s.acquired++
	if s.newDoer == nil {
		return &scriptedDoer{closed: func() { s.closed++ }}, s.acquireErr
	}
	doer := s.newDoer(s.acquired)
	doer.closed = func() { s.closed++ }
	return doer, s.acquireErr
}

type scriptedWriterSource struct {
	doer       *scriptedDoer
	acquireErr error
	acquired   int
	closed     int
}

func (s *scriptedWriterSource) AcquireWriter(_ context.Context, target Target) (ScopedDoer, error) {
	if target.Origin != "https://spaces.example" || target.SpaceURI != testSpaceURI || target.RepoDID != testDID || target.Epoch != PinnedEpoch {
		return nil, repository.ErrTarget
	}
	s.acquired++
	doer := s.doer
	if doer == nil {
		doer = &scriptedDoer{}
	}
	doer.closed = func() { s.closed++ }
	return doer, s.acquireErr
}

func jsonResponse(request *http.Request, status int, body string) *http.Response {
	return rawResponse(request, status, "application/json", body)
}

func rawResponse(request *http.Request, status int, contentType, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {contentType}},
		Request:    request,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func testBlobCID(t *testing.T, data []byte) string {
	t.Helper()
	value, err := (cidlib.Prefix{Version: 1, Codec: cidlib.Raw, MhType: multihash.SHA2_256, MhLength: 32}).Sum(data)
	if err != nil {
		t.Fatal(err)
	}
	return value.String()
}

func TestSnapshotReadTimeoutIsRedactedAndDoesNotRetryWrites(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		private := "private-request-url-token"
		doer := &scriptedDoer{handle: func(*http.Request, string) (*http.Response, error) {
			return nil, fmt.Errorf("%s: %w", private, context.DeadlineExceeded)
		}}
		client := newTestClient(t, doer, &scriptedSource{})
		_, err := client.request(t.Context(), doer, method, getLatestCommitEndpoint, nil, nil, "", "")
		if strings.Contains(err.Error(), private) {
			t.Fatal("transport error leaked private context")
		}
		if method == http.MethodGet && err.Error() != "officialspaces: snapshot read unavailable" {
			t.Fatalf("GET timeout not classified: %v", err)
		}
		if method == http.MethodPost && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("write failure classification changed: %v", err)
		}
	}
}

func TestReadTimeoutClassificationKeepsCanceledAndRevokedAccessTerminal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := redactReadTransportError(ctx, context.DeadlineExceeded); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled parent=%v", err)
	}
	for _, terminal := range []error{repository.ErrRevoked, repository.ErrUnauthorized, repository.ErrTarget, ErrReauthorizationRequired} {
		err := redactReadTransportError(t.Context(), errors.Join(context.DeadlineExceeded, terminal))
		if !errors.Is(err, terminal) || errors.Is(err, ErrReadUnavailable) {
			t.Fatalf("terminal failure=%v", err)
		}
	}
}

func TestUnknownReadFailureIsRedactedWithoutIntegrityClassification(t *testing.T) {
	doer := &scriptedDoer{handle: func(*http.Request, string) (*http.Response, error) {
		return nil, errors.New("private-network-url-token")
	}}
	client := newTestClient(t, doer, &scriptedSource{})
	_, err := client.request(t.Context(), doer, http.MethodGet, getLatestCommitEndpoint, nil, nil, "", "")
	normalized := normalizeSnapshotError(err)
	if !errors.Is(normalized, ErrReadFailed) || errors.Is(normalized, ErrSnapshotVerification) || strings.Contains(normalized.Error(), "private-network-url-token") {
		t.Fatalf("unknown read reported as integrity: %v", normalized)
	}
}

func TestUnknownReadCredentialFailureIsRedactedWithoutIntegrityClassification(t *testing.T) {
	reader := &scriptedSource{acquireErr: errors.New("private-credential-token")}
	client := newTestClient(t, &scriptedDoer{}, reader)
	err := client.withReader(t.Context(), func(ScopedDoer) error { t.Fatal("read ran without credential"); return nil })
	if !errors.Is(err, ErrReadFailed) || errors.Is(err, ErrSnapshotVerification) || strings.Contains(err.Error(), "private-credential-token") {
		t.Fatalf("classification=%v", err)
	}
}

func TestReadCredentialFailuresKeepTerminalClassification(t *testing.T) {
	for _, terminal := range []error{context.Canceled, context.DeadlineExceeded, repository.ErrUnauthorized, repository.ErrRevoked, repository.ErrTarget, ErrReauthorizationRequired} {
		reader := &scriptedSource{acquireErr: fmt.Errorf("private-credential-token: %w", terminal)}
		client := newTestClient(t, &scriptedDoer{}, reader)
		err := normalizeSnapshotError(client.withReader(t.Context(), func(ScopedDoer) error { t.Fatal("read ran without credential"); return nil }))
		if !errors.Is(err, terminal) || errors.Is(err, ErrSnapshotVerification) || strings.Contains(err.Error(), "private-credential-token") {
			t.Fatalf("terminal=%v classification=%v", terminal, err)
		}
	}
}

func requireTargetMismatchReason(t *testing.T, err error, want string) {
	t.Helper()
	var mismatch *repository.TargetMismatchError
	if !errors.As(err, &mismatch) || mismatch.Reason() != want {
		t.Fatalf("target mismatch reason for %v; want %q", err, want)
	}
}
