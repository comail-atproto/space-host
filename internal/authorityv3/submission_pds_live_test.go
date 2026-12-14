package authorityv3

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"github.com/comail-atproto/space-host/internal/submissionstate"
)

// This opt-in test uses a disposable local PDS. Its synthetic owner JWT bypasses
// member OAuth consent; delegated reads use production credential exchange and
// verified signed source records.
// It does not certify OAuth grants, a hosted provider, SMTP, or deployment.
func TestSubmissionRoundTripAgainstLocalPDS(t *testing.T) {
	path := os.Getenv("COMAIL_SUBMISSION_TEST_FIXTURE")
	if path == "" {
		t.Skip("requires a disposable local PDS fixture")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("fixture must be an owner-only regular file")
	}
	rawFixture, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read fixture")
	}
	defer clear(rawFixture)
	var fixture struct{ Origin, PLCOrigin, DID, AccessJWT string }
	if json.Unmarshal(rawFixture, &fixture) != nil || fixture.AccessJWT == "" {
		t.Fatal("invalid fixture")
	}
	for _, origin := range []string{fixture.Origin, fixture.PLCOrigin} {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1") || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			t.Fatal("fixture must use local loopback services")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	defer cancel()
	target := Target{ProviderID: "official-spaces-transport@" + officialspaces.PinnedEpoch, Origin: fixture.Origin,
		SpaceURI: "at://" + fixture.DID + "/space/email.atmos.mailbox/primary", RepoDID: fixture.DID,
		Epoch: officialspaces.PinnedEpoch, AuthorityCertificateGeneration: AuthorityGeneration}
	source := &submissionPDSFixture{origin: fixture.Origin, token: fixture.AccessJWT, spaceURI: target.SpaceURI}
	t.Cleanup(func() { source.token = ""; fixture.AccessJWT = "" })
	clock := time.Now().UTC().Truncate(time.Second)
	newEngine := func() *OfficialEngine {
		t.Helper()
		keys, err := spacecredential.NewPLCSigningKeyResolver(fixture.PLCOrigin, true)
		if err != nil {
			t.Fatal(err)
		}
		source.exchanger, err = spacecredential.New(spacecredential.Config{SpaceURI: target.SpaceURI,
			SpaceHostOrigin: fixture.Origin, SigningKeys: keys, AllowHTTP: true, AppAccess: spacecredential.AppAccessOpen})
		if err != nil {
			t.Fatal(err)
		}
		client, err := officialspaces.New(officialspaces.Config{Origin: fixture.Origin, SpaceAuthorityDID: fixture.DID,
			RepoDID: fixture.DID, SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch, AllowHTTP: true,
			RepoSigningKeys: keys, ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate}, source, source)
		if err != nil {
			t.Fatal(err)
		}
		engine, err := NewOfficialEngine(client, target)
		if err != nil {
			t.Fatal(err)
		}
		engine.now = func() time.Time { return clock }
		return engine
	}
	started := time.Now()
	engine := newEngine()
	reader, err := source.AcquireReader(ctx, officialspaces.Target{Origin: target.Origin, SpaceURI: target.SpaceURI})
	if err != nil {
		t.Fatalf("delegated reader: %v", err)
	}
	reader.Close()
	t.Logf("delegated reader verified after %s", time.Since(started))
	if err := engine.InitializeMailbox(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	t.Logf("mailbox initialized after %s", time.Since(started))
	op := fmt.Sprintf("local-roundtrip-%d", time.Now().UnixNano())
	raw := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nBcc: carol@example.test\r\nSubject: synthetic recovery\r\n\r\nexact synthetic bytes\r\n")
	receipt, err := engine.Store(ctx, StoreInput{RecipientDID: fixture.DID, Raw: raw,
		Placement: Placement{SourceKey: op, Folders: []FolderSelection{{SourceKey: "role:sent", Name: "Sent", Role: "sent"}}, Keywords: []string{"$seen"}}})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Logf("message stored after %s", time.Since(started))
	snapshot, err := engine.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var logicalID string
	for _, message := range snapshot.Messages {
		if message.Fingerprint == receipt.Fingerprint {
			logicalID = message.LogicalMessageID
		}
	}
	clearSnapshot(&snapshot)
	if logicalID == "" {
		t.Fatal("stored message missing")
	}
	t.Logf("message recovered after %s", time.Since(started))
	intent := SubmissionIntentInput{OperationID: op, LogicalMessageID: logicalID, Fingerprint: receipt.Fingerprint,
		Sender: "alice@example.test", Recipients: []string{"bob@example.test", "carol@example.test"}}
	source.dropCollection = submissionstate.IntentCollection
	_, _ = engine.CreateSubmission(ctx, intent)
	if source.dropCollection != "" {
		t.Fatal("intent fault was not exercised")
	}
	state, err := engine.CreateSubmission(ctx, intent)
	if err != nil || state.Status != "queued" {
		t.Fatalf("intent replay: %s, %v", state.Status, err)
	}
	t.Logf("intent replay verified after %s", time.Since(started))
	claim := SubmissionClaimInput{OperationID: op, RequestDigest: state.RequestDigest, Attempt: 1,
		ClaimToken: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), Recipients: intent.Recipients}
	source.dropCollection = submissionstate.AttemptCollection
	_, _ = engine.ClaimSubmission(ctx, claim)
	if source.dropCollection != "" {
		t.Fatal("claim fault was not exercised")
	}
	clock = clock.Add(2 * time.Second)
	claimed, err := engine.ClaimSubmission(ctx, claim)
	if err != nil || claimed.Status != "ambiguous" {
		t.Fatalf("claim replay: %s, %v", claimed.Status, err)
	}
	t.Logf("claim replay verified after %s", time.Since(started))
	message, err := engine.ReadSubmissionMessage(ctx, SubmissionMessageInput{OperationID: op,
		RequestDigest: state.RequestDigest, Attempt: 1, ClaimToken: claim.ClaimToken})
	if err != nil || !bytes.Equal(message.Raw, raw) {
		t.Fatalf("claimed bytes differ: %v", err)
	}
	clear(message.Raw)
	result := SubmissionResultInput{OperationID: op, RequestDigest: state.RequestDigest, Attempt: 1,
		ClaimToken: claim.ClaimToken, Outcomes: []SubmissionRecipientOutcome{
			{Recipient: "bob@example.test", Status: "accepted", SMTPCode: 250},
			{Recipient: "carol@example.test", Status: "retry", SMTPCode: 451}}}
	source.dropCollection = submissionstate.ResultCollection
	_, _ = engine.RecordSubmissionResult(ctx, result)
	if source.dropCollection != "" {
		t.Fatal("result fault was not exercised")
	}
	completed, err := engine.RecordSubmissionResult(ctx, result)
	if err != nil {
		t.Fatalf("result replay: %v", err)
	}
	t.Logf("result replay verified after %s", time.Since(started))
	clock = clock.Add(10 * time.Second)
	engine = newEngine()
	replayed, err := engine.RecordSubmissionResult(ctx, result)
	if err != nil || !reflect.DeepEqual(replayed, completed) {
		t.Fatalf("fresh engine changed result: %v", err)
	}
	second := claim
	second.Attempt, second.Recipients = 2, []string{"carol@example.test"}
	second.ClaimToken = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	if _, err := engine.ClaimSubmission(ctx, second); !errors.Is(err, ErrSubmissionNotBefore) {
		t.Fatalf("early retry accepted: %v", err)
	}
	clock = clock.Add(time.Minute)
	var sourceReads int
	if _, err := engine.ClaimSubmission(countSubmissionReads(ctx, &sourceReads), second); err != nil {
		t.Fatalf("due retry: %v", err)
	}
	// One source read checks the current claim; one verifies the committed write.
	if sourceReads != 2 {
		t.Fatalf("claim read the source %d times, want 2", sourceReads)
	}
	engine = newEngine()
	page, err := engine.SubmissionInventory(ctx, "", "", 100)
	if err != nil {
		t.Fatalf("second fresh engine: %v", err)
	}
	var recovered SubmissionState
	for _, entry := range page.Entries {
		if entry.OperationID == op {
			recovered = entry
		}
	}
	if recovered.Status != "ambiguous" || recovered.Attempt != 2 || len(recovered.Decisions) != 2 ||
		!reflect.DeepEqual(recovered.Decisions[1].Recipients, []string{"carol@example.test"}) {
		t.Fatal("fresh engine lost the unfinished retry or its recipient set")
	}
	second.Attempt = 3
	if _, err := engine.ClaimSubmission(ctx, second); err == nil {
		t.Fatal("fresh engine retried an unfinished claim")
	}
	read, err := engine.ReadMessage(ctx, logicalID, receipt.Fingerprint)
	if err != nil || !bytes.Equal(read.Message.Raw, raw) {
		t.Fatalf("fresh engine changed mail: %v", err)
	}
	clear(read.Message.Raw)
}

func countSubmissionReads(ctx context.Context, reads *int) context.Context {
	return messageread.WithObserver(ctx, func(step messageread.Step, _ time.Duration) {
		if step == messageread.CommitFirst {
			*reads++
		}
	})
}

type submissionPDSCountingClient struct {
	*officialspaces.Client
	reads *int
}

func (c *submissionPDSCountingClient) ReadSourceAuthenticatedRepository(ctx context.Context) (*officialspaces.SourceAuthenticatedRepository, error) {
	*c.reads++
	return c.Client.ReadSourceAuthenticatedRepository(ctx)
}

type submissionPDSFixture struct {
	origin, token, spaceURI, dropCollection string
	exchanger                               *spacecredential.Exchanger
	applyWritesCalls                        int
}

func (s *submissionPDSFixture) SubmissionCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return true, nil
}
func (s *submissionPDSFixture) SubmissionReauthorizationRequired(context.Context, officialspaces.Target) (bool, error) {
	return false, nil
}
func (s *submissionPDSFixture) AcquireWriter(_ context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if target.Origin != s.origin || target.SpaceURI != s.spaceURI {
		return nil, errors.New("fixture target mismatch")
	}
	client, _, err := oauthclient.NewPinnedHTTPClient(s.origin, true)
	return &submissionPDSDoer{source: s, client: client}, err
}
func (s *submissionPDSFixture) AcquireReader(ctx context.Context, target officialspaces.Target) (officialspaces.ScopedDoer, error) {
	if target.Origin != s.origin || target.SpaceURI != s.spaceURI {
		return nil, errors.New("fixture target mismatch")
	}
	return s.exchanger.Acquire(ctx, s)
}
func (s *submissionPDSFixture) WithDelegation(ctx context.Context, exchange func(string) error) error {
	doer, err := s.AcquireWriter(ctx, officialspaces.Target{Origin: s.origin, SpaceURI: s.spaceURI})
	if err != nil {
		return err
	}
	defer doer.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.origin+"/xrpc/com.atproto.space.getDelegationToken?space="+url.QueryEscape(spaceuri.Wire(s.spaceURI)), nil)
	if err != nil {
		return err
	}
	response, err := doer.Do(ctx, request, "com.atproto.space.getDelegationToken")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("delegation HTTP %d", response.StatusCode)
	}
	var value struct {
		Token string `json:"token"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 16*1024)).Decode(&value) != nil || value.Token == "" {
		return errors.New("invalid fixture delegation")
	}
	return exchange(value.Token)
}

type submissionPDSDoer struct {
	source *submissionPDSFixture
	client *http.Client
}

func (d *submissionPDSDoer) Close() { d.client.CloseIdleConnections() }
func (d *submissionPDSDoer) Do(ctx context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	if request.URL.Scheme+"://"+request.URL.Host != d.source.origin || request.URL.EscapedPath() != "/xrpc/"+endpoint {
		return nil, errors.New("fixture endpoint mismatch")
	}
	attempt := request.Clone(ctx)
	attempt.Header = request.Header.Clone()
	attempt.Header.Set("Authorization", "Bearer "+d.source.token)
	if endpoint == "com.atproto.space.applyWrites" {
		d.source.applyWritesCalls++
	}
	drop := false
	if endpoint == "com.atproto.space.applyWrites" && d.source.dropCollection != "" && request.GetBody != nil {
		body, err := request.GetBody()
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(body)
		body.Close()
		if err != nil {
			return nil, err
		}
		drop = strings.Contains(string(raw), `"collection":"`+d.source.dropCollection+`"`)
	}
	response, err := d.client.Do(attempt)
	if err == nil && drop && response.StatusCode >= 200 && response.StatusCode < 300 {
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		d.source.dropCollection = ""
		return nil, errors.New("synthetic lost write reply")
	}
	return response, err
}
