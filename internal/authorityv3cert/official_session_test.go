package authorityv3cert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

func TestInspectCertificationTargetAllowsOnlyAuthenticatedEmptyUnwrittenRepository(t *testing.T) {
	unwritten := fmt.Errorf("%w: %w", officialspaces.ErrUnwrittenRepository, &officialspaces.ProviderError{
		Status: http.StatusBadRequest, Code: "RepoNotFound",
	})
	client := &fakeCertificationInventoryClient{sourceErr: unwritten, records: []officialspaces.UnverifiedRecord{}, blobs: []string{}}
	inventory, err := inspectCertificationTarget(t.Context(), client)
	if err != nil || inventory != (Inventory{}) {
		t.Fatalf("inventory=%+v error=%v", inventory, err)
	}
	if client.sourceCalls != 1 || client.recordCalls != 1 || client.blobCalls != 1 {
		t.Fatalf("calls source=%d records=%d blobs=%d", client.sourceCalls, client.recordCalls, client.blobCalls)
	}

	client = &fakeCertificationInventoryClient{
		sourceErr: unwritten,
		records:   []officialspaces.UnverifiedRecord{{Collection: mailbox.MessageCollection, RKey: "existing"}},
		blobs:     []string{"existing"},
	}
	inventory, err = inspectCertificationTarget(t.Context(), client)
	if err != nil || inventory != (Inventory{Records: 1, Blobs: 1}) {
		t.Fatalf("nonempty inventory=%+v error=%v", inventory, err)
	}
}

func TestInspectCertificationTargetRejectsOtherNotFoundStates(t *testing.T) {
	spaceNotFound := &officialspaces.ProviderError{
		Status: http.StatusBadRequest, Code: "SpaceNotFound",
	}
	client := &fakeCertificationInventoryClient{sourceErr: spaceNotFound}
	if _, err := inspectCertificationTarget(t.Context(), client); FailureStageOf(err) != FailureStageInspectSourceInventory {
		t.Fatalf("error=%v", err)
	}
	if client.recordCalls != 0 || client.blobCalls != 0 {
		t.Fatalf("unsafe fallback calls records=%d blobs=%d", client.recordCalls, client.blobCalls)
	}
}

func TestProbePublicRecordChallengesListAndKnownGet(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		calls++
		if request.Method != http.MethodGet || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" ||
			request.Header.Get("Accept") != "application/json" ||
			request.URL.Query().Get("space") != "at:space/did:plc:test/email.atmos.mailbox/cert" ||
			request.URL.Query().Get("repo") != "did:plc:test" ||
			request.URL.Query().Get("collection") != mailbox.MessageCollection {
			t.Fatalf("unexpected public probe: %s headers=%v", request.URL, request.Header)
		}
		switch request.URL.Path {
		case "/xrpc/com.atproto.space.listRecords":
			if request.URL.Query().Get("limit") != "1" || request.URL.Query().Get("rkey") != "" {
				t.Fatalf("unexpected list query: %s", request.URL.RawQuery)
			}
			response.WriteHeader(http.StatusUnauthorized)
		case "/xrpc/com.atproto.space.getRecord":
			if request.URL.Query().Get("rkey") != "known-message" || request.URL.Query().Get("limit") != "" {
				t.Fatalf("unexpected get query: %s", request.URL.RawQuery)
			}
			response.WriteHeader(http.StatusForbidden)
		default:
			t.Fatalf("unexpected path: %s", request.URL.Path)
		}
	}))
	defer server.Close()
	target := officialspaces.Target{
		Origin: server.URL, SpaceURI: "at://did:plc:test/space/email.atmos.mailbox/cert",
		RepoDID: "did:plc:test", Epoch: officialspaces.PinnedEpoch,
	}
	listStatus, getStatus, err := probePublicRecord(
		t.Context(), server.Client(), target, mailbox.MessageCollection, "known-message",
	)
	if err != nil || listStatus != http.StatusUnauthorized || getStatus != http.StatusForbidden || calls != 2 {
		t.Fatalf("list=%d get=%d calls=%d err=%v", listStatus, getStatus, calls, err)
	}
}

func TestProbePublicMailboxDataChallengesKnownBlobInventoryAndRepo(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		calls++
		if request.Method != http.MethodGet || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" ||
			request.URL.Query().Get("space") != "at:space/did:plc:test/email.atmos.mailbox/cert" ||
			request.URL.Query().Get("repo") != "did:plc:test" {
			t.Fatalf("unexpected public data probe: %s headers=%v", request.URL, request.Header)
		}
		switch request.URL.Path {
		case "/xrpc/com.atproto.space.getBlob":
			if request.Header.Get("Accept") != mailbox.MessageMIMEType || request.URL.Query().Get("cid") != testRawCID ||
				request.URL.Query().Get("limit") != "" || request.URL.Query().Get("excludeValues") != "" {
				t.Fatalf("unexpected blob query: %s headers=%v", request.URL.RawQuery, request.Header)
			}
			response.WriteHeader(http.StatusUnauthorized)
		case "/xrpc/com.atproto.space.listBlobs":
			if request.Header.Get("Accept") != "application/json" || request.URL.Query().Get("limit") != "1" ||
				request.URL.Query().Get("cid") != "" || request.URL.Query().Get("excludeValues") != "" {
				t.Fatalf("unexpected blob inventory query: %s headers=%v", request.URL.RawQuery, request.Header)
			}
			response.WriteHeader(http.StatusForbidden)
		case "/xrpc/com.atproto.space.getRepo":
			if request.Header.Get("Accept") != "application/octet-stream" || len(request.URL.Query()) != 2 {
				t.Fatalf("unexpected repo query: %s headers=%v", request.URL.RawQuery, request.Header)
			}
			response.WriteHeader(http.StatusUnauthorized)
		default:
			t.Fatalf("unexpected path: %s", request.URL.Path)
		}
	}))
	defer server.Close()
	target := officialspaces.Target{
		Origin: server.URL, SpaceURI: "at://did:plc:test/space/email.atmos.mailbox/cert",
		RepoDID: "did:plc:test", Epoch: officialspaces.PinnedEpoch,
	}
	blobStatus, listBlobsStatus, repoStatus, err := probePublicMailboxData(
		t.Context(), server.Client(), target, testRawCID,
	)
	if err != nil || blobStatus != http.StatusUnauthorized || listBlobsStatus != http.StatusForbidden ||
		repoStatus != http.StatusUnauthorized || calls != 3 {
		t.Fatalf("blob=%d listBlobs=%d repo=%d calls=%d err=%v", blobStatus, listBlobsStatus, repoStatus, calls, err)
	}
}

func TestProbeWrongSpaceCredentialUsesExactTargetCredentialAndRejectsWrongSpace(t *testing.T) {
	target := officialspaces.Target{
		Origin:   "https://spaces.example.test",
		SpaceURI: "at://did:plc:test/space/email.atmos.mailbox/comail-cert-v3-test-run",
		RepoDID:  "did:plc:test", Epoch: officialspaces.PinnedEpoch,
	}
	probeCalls := 0
	doer := &fakeCertificationProbeCredential{
		fakeCertificationScopedDoer: &fakeCertificationScopedDoer{handle: func(context.Context, *http.Request, string) (*http.Response, error) {
			return nil, repository.ErrTarget
		}},
		probe: func(ctx context.Context, cid string) (*http.Response, error) {
			probeCalls++
			if ctx != t.Context() || cid != testRawCID {
				t.Fatal("probe changed context or known blob")
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet,
				"https://spaces.example.test/xrpc/com.atproto.space.getBlob?cid="+testRawCID+
					"&repo=did%3Aplc%3Atest&space=at%3Aspace%2Fdid%3Aplc%3Atest%2Femail.atmos.mailbox%2Fcomail-cert-v3-test-run-wrong-space", nil)
			if err != nil {
				t.Fatal(err)
			}
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Body:       io.NopCloser(bytes.NewBufferString(`{"error":"InvalidCredential","message":"wrong space"}`)),
				Request:    request,
			}, nil
		},
	}
	source := &fakeCertificationReaderSource{doer: doer}
	status, code, err := probeWrongSpaceCredential(t.Context(), source, target, testRawCID)
	if err != nil || status != http.StatusBadRequest || code != "InvalidCredential" {
		t.Fatalf("status=%d code=%q error=%v", status, code, err)
	}
	if source.target != target || source.calls != 1 || probeCalls != 1 || !doer.closed {
		t.Fatalf("acquired=%+v calls=%d closed=%v", source.target, source.calls, doer.closed)
	}
}

func TestWrongSpaceProbeDoesNotCountLocalTargetDenialAsProviderEvidence(t *testing.T) {
	target := officialspaces.Target{
		Origin: "https://spaces.example.test", RepoDID: "did:plc:test",
		SpaceURI: "at://did:plc:test/space/email.atmos.mailbox/comail-cert-v3-test-run", Epoch: officialspaces.PinnedEpoch,
	}
	doer := &fakeCertificationScopedDoer{handle: func(context.Context, *http.Request, string) (*http.Response, error) {
		return nil, repository.ErrTarget
	}}
	status, code, err := probeWrongSpaceCredential(t.Context(), &fakeCertificationReaderSource{doer: doer}, target, testRawCID)
	if err == nil || status != 0 || code != "" || !doer.closed {
		t.Fatalf("local refusal counted as evidence: status=%d code=%q err=%v closed=%v", status, code, err, doer.closed)
	}
}

type fakeCertificationProbeCredential struct {
	*fakeCertificationScopedDoer
	probe func(context.Context, string) (*http.Response, error)
}

func (credential *fakeCertificationProbeCredential) ProbeWrongSpaceCredential(ctx context.Context, cid string) (*http.Response, error) {
	return credential.probe(ctx, cid)
}

func TestDecodeCertificationProviderErrorRequiresExactBoundedJSON(t *testing.T) {
	for name, body := range map[string]string{
		"case folded": `{"Error":"InvalidCredential"}`,
		"duplicate":   `{"error":"InvalidCredential","error":"InvalidCredential"}`,
		"unknown":     `{"error":"InvalidCredential","unexpected":true}`,
		"trailing":    `{"error":"InvalidCredential"}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			if code, err := decodeCertificationProviderError(strings.NewReader(body)); err == nil || code != "" {
				t.Fatalf("code=%q error=%v", code, err)
			}
		})
	}
}

func TestApplicationValidationProbeSuiteIsFixedAndRejectsOnlyInexactJSON(t *testing.T) {
	const repoDID = "did:plc:certificationtest"
	bases, probes, err := applicationValidationProbeSuite(repoDID)
	if err != nil {
		t.Fatal(err)
	}
	if len(bases) != 5 || len(probes) != requiredApplicationValidationRejections {
		t.Fatalf("bases=%d probes=%d want probes=%d", len(bases), len(probes), requiredApplicationValidationRejections)
	}
	wantNames := []string{
		"email.atmos.message/root-unknown", "email.atmos.message/root-case-folded", "email.atmos.message/root-duplicate",
		"email.atmos.messageStateRevision/root-unknown", "email.atmos.messageStateRevision/root-case-folded", "email.atmos.messageStateRevision/root-duplicate",
		"email.atmos.messageStateOperation/root-unknown", "email.atmos.messageStateOperation/root-case-folded", "email.atmos.messageStateOperation/root-duplicate",
		"email.atmos.folderRevision/root-unknown", "email.atmos.folderRevision/root-case-folded", "email.atmos.folderRevision/root-duplicate",
		"email.atmos.folderOperation/root-unknown", "email.atmos.folderOperation/root-case-folded", "email.atmos.folderOperation/root-duplicate",
		"email.atmos.message/nested-unknown", "email.atmos.message/nested-case-folded", "email.atmos.message/nested-duplicate",
		"email.atmos.messageStateRevision/nested-unknown", "email.atmos.messageStateRevision/nested-case-folded", "email.atmos.messageStateRevision/nested-duplicate",
	}
	gotNames := make([]string, len(probes))
	for index, base := range bases {
		if err := mailboxstate.ValidateOfficialCreate(repoDID, base.Collection, base.RKey, base.Value); err != nil {
			t.Fatalf("base %d (%s): %v", index, base.Collection, err)
		}
	}
	for index, probe := range probes {
		gotNames[index] = probe.Name
		if err := mailboxstate.ValidateOfficialCreate(repoDID, probe.Create.Collection, probe.Create.RKey, probe.Create.Value); !errors.Is(err, mailbox.ErrInvalidRecord) {
			t.Fatalf("probe %q error=%v", probe.Name, err)
		}
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("probe names=%q want=%q", gotNames, wantNames)
	}
}

type fakeCertificationReaderSource struct {
	target officialspaces.Target
	doer   officialspaces.ScopedDoer
	calls  int
}

func (source *fakeCertificationReaderSource) AcquireReader(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	source.calls++
	source.target = target
	return source.doer, nil
}

type fakeCertificationScopedDoer struct {
	handle func(context.Context, *http.Request, string) (*http.Response, error)
	closed bool
}

func (doer *fakeCertificationScopedDoer) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	return doer.handle(ctx, request, endpoint)
}

func (doer *fakeCertificationScopedDoer) Close() { doer.closed = true }

const testRawCID = "bafkreibm6jg4df3h2c2szxktmuxyhcuufvdu7z63kmmvsk5z67xqngck7i"

type fakeCertificationInventoryClient struct {
	target        officialspaces.Target
	sourceRecords []officialspaces.SourceAuthenticatedRecord
	sourceErr     error
	records       []officialspaces.UnverifiedRecord
	recordErr     error
	blobs         []string
	blobErr       error
	sourceCalls   int
	recordCalls   int
	blobCalls     int
}

func (client *fakeCertificationInventoryClient) Target() officialspaces.Target { return client.target }

func (client *fakeCertificationInventoryClient) ReadSourceAuthenticatedRecords(context.Context) (
	officialspaces.Target,
	[]officialspaces.SourceAuthenticatedRecord,
	error,
) {
	client.sourceCalls++
	return officialspaces.Target{}, client.sourceRecords, client.sourceErr
}

func (client *fakeCertificationInventoryClient) InspectRecords(context.Context, string, bool) ([]officialspaces.UnverifiedRecord, error) {
	client.recordCalls++
	return client.records, client.recordErr
}

func (client *fakeCertificationInventoryClient) ListBlobs(context.Context, string) ([]string, error) {
	client.blobCalls++
	return client.blobs, client.blobErr
}

func TestRecordCommitmentDigestBindsValueAndRejectsUnsafeInventory(t *testing.T) {
	commitments := []officialspaces.RecordCommitment{
		{Collection: mailbox.MessageStateOperationCollection, RKey: "operation-one", ValueSHA256: digest("one")},
		{Collection: mailbox.MessageCollection, RKey: "message-one", ValueSHA256: digest("two")},
	}
	first, err := recordCommitmentDigest(commitments)
	if err != nil {
		t.Fatal(err)
	}
	second, err := recordCommitmentDigest([]officialspaces.RecordCommitment{commitments[1], commitments[0]})
	if err != nil || second != first {
		t.Fatalf("first=%q second=%q err=%v", first, second, err)
	}
	changed := append([]officialspaces.RecordCommitment(nil), commitments...)
	changed[0].ValueSHA256 = digest("changed")
	if changedDigest, err := recordCommitmentDigest(changed); err != nil || changedDigest == first {
		t.Fatalf("value mutation was not bound: first=%q changed=%q err=%v", first, changedDigest, err)
	}
	for name, inventory := range map[string][]officialspaces.RecordCommitment{
		"duplicate":            {commitments[0], commitments[0]},
		"unknown collection":   {{Collection: "app.example.record", RKey: "one", ValueSHA256: digest("one")}},
		"invalid key":          {{Collection: mailbox.MessageCollection, RKey: "bad/key", ValueSHA256: digest("one")}},
		"invalid value digest": {{Collection: mailbox.MessageCollection, RKey: "one", ValueSHA256: "not-a-digest"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := recordCommitmentDigest(inventory); err == nil {
				t.Fatal("unsafe record inventory was accepted")
			}
		})
	}
}
