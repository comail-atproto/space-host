package communitycalendar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/oauthclient"
)

const (
	testOrganizer = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	testEventURI  = "at://" + testOrganizer + "/community.lexicon.calendar.event/3m3z2a2b3c4d5"
)

type resolverStub struct{ origin string }

func (r resolverStub) ResolveRepoSource(context.Context, syntax.DID, bool) (string, atcrypto.PublicKey, error) {
	return r.origin, nil, nil
}

func TestRSVPConcurrentUpdatesUseTheObservedCID(t *testing.T) {
	publicEvent := map[string]any{"$type": EventCollection, "name": "Public meeting", "startsAt": "2030-03-04T10:00:00Z", "createdAt": "2030-03-01T10:00:00Z"}
	publicCID, _ := exactRecordCID(publicEvent)
	rsvpKey := RSVPCollection + "/" + stableRKey(testOrganizer+"\x00"+testEventURI)
	records := map[string]map[string]any{
		EventCollection + "/3m3z2a2b3c4d5": publicEvent,
		rsvpKey:                            {"$type": RSVPCollection, "subject": map[string]any{"uri": testEventURI, "cid": publicCID}, "status": RSVPCollection + "#going"},
	}
	expected, _ := exactRecordCID(records[rsvpKey])
	var mu sync.Mutex
	ready := make(chan struct{})
	reads, writes := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xrpc/com.atproto.repo.getRecord" {
			key := r.URL.Query().Get("collection") + "/" + r.URL.Query().Get("rkey")
			mu.Lock()
			value := records[key]
			if key == rsvpKey {
				reads++
				if reads == 2 {
					close(ready)
				}
			}
			mu.Unlock()
			if key == rsvpKey {
				<-ready
			}
			if value == nil {
				http.Error(w, `{"error":"RecordNotFound"}`, http.StatusBadRequest)
				return
			}
			cid, _ := exactRecordCID(value)
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "at://" + testOrganizer + "/" + key, "cid": cid, "value": value})
			return
		}
		var input struct {
			Repo, Collection, RKey, SwapRecord string
			Record                             map[string]any
		}
		if r.URL.Path != "/xrpc/com.atproto.repo.putRecord" || json.NewDecoder(r.Body).Decode(&input) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		key := input.Collection + "/" + input.RKey
		mu.Lock()
		currentCID, _ := exactRecordCID(records[key])
		if input.SwapRecord != currentCID {
			mu.Unlock()
			http.Error(w, `{"error":"InvalidSwap"}`, http.StatusBadRequest)
			return
		}
		records[key] = input.Record
		writes++
		cid, _ := exactRecordCID(input.Record)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"uri": "at://" + testOrganizer + "/" + key, "cid": cid})
	}))
	defer server.Close()
	client, _ := New(resolverStub{server.URL}, true, nil)
	if err := client.WithWriter(testOrganizer, server.URL, writerStub{&oauthDoer{server.Client()}}); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	for _, update := range []struct{ request, status string }{{"rsvp-race-request-1", "interested"}, {"rsvp-race-request-2", "notgoing"}} {
		go func() {
			_, err := client.RSVP(t.Context(), update.request, testEventURI, publicCID, expected, update.status)
			errs <- err
		}()
	}
	succeeded, conflicted := 0, 0
	for range 2 {
		err := <-errs
		if err == nil {
			succeeded++
		} else if errors.Is(err, ErrConflict) {
			conflicted++
		} else {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if succeeded != 1 || conflicted != 1 || writes != 1 {
		t.Fatalf("CAS race: succeeded=%d conflicted=%d writes=%d", succeeded, conflicted, writes)
	}
}

type oauthDoer struct{ client *http.Client }

func (d *oauthDoer) Do(ctx context.Context, request *http.Request, _ string) (*http.Response, error) {
	return d.client.Do(request.WithContext(ctx))
}
func (*oauthDoer) Close() {}

type writerStub struct{ doer *oauthDoer }

func (w writerStub) Acquire(context.Context) (AuthenticatedDoer, error) { return w.doer, nil }

type writerErrorSource struct{ err error }

func (w writerErrorSource) Acquire(context.Context) (AuthenticatedDoer, error) { return nil, w.err }

func TestClientVerifiesAndProjectsPublicEvent(t *testing.T) {
	value := map[string]any{
		"$type": "community.lexicon.calendar.event", "name": "Public meeting",
		"description": "Organizer copy", "startsAt": "2030-03-04T10:00:00-05:00",
		"endsAt": "2030-03-04T11:30:00-05:00", "createdAt": "2030-03-01T10:00:00Z",
		"status": "community.lexicon.calendar.event#rescheduled",
	}
	cid, err := exactRecordCID(value)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/xrpc/com.atproto.repo.getRecord" || r.URL.Query().Get("repo") != testOrganizer || r.URL.Query().Get("collection") != EventCollection || r.URL.Query().Get("rkey") != "3m3z2a2b3c4d5" {
			t.Fatalf("unexpected source request: %s", r.URL)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"uri": testEventURI, "cid": cid, "value": value})
	}))
	defer server.Close()
	client, err := New(resolverStub{server.URL}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	event, err := client.Event(t.Context(), testEventURI, cid)
	if err != nil {
		t.Fatal(err)
	}
	if event.Source.URI != testEventURI || event.Source.CID != cid || event.Private["uid"] != testEventURI || event.Private["title"] != "Public meeting" || event.Private["start"] != "2030-03-04T15:00:00" || event.Private["timeZone"] != "UTC" || event.Private["duration"] != "PT1H30M" || event.Private["status"] != "confirmed" {
		t.Fatalf("unexpected linked event: %#v", event)
	}
	if source, ok := event.Private["publicSource"].(map[string]any); !ok || source["cid"] != cid {
		t.Fatalf("source binding missing: %#v", event.Private)
	}
}

func TestClientAcceptsAnyValidEventRecordKey(t *testing.T) {
	readableURI := "at://" + testOrganizer + "/community.lexicon.calendar.event/ats26-commons"
	value := map[string]any{
		"$type": "community.lexicon.calendar.event", "name": "Public meeting",
		"startsAt": "2030-03-04T10:00:00Z", "createdAt": "2030-03-01T10:00:00Z",
	}
	cid, err := exactRecordCID(value)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/xrpc/com.atproto.repo.getRecord" || r.URL.Query().Get("repo") != testOrganizer || r.URL.Query().Get("collection") != EventCollection || r.URL.Query().Get("rkey") != "ats26-commons" {
			t.Fatalf("unexpected source request: %s", r.URL)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"uri": readableURI, "cid": cid, "value": value})
	}))
	defer server.Close()
	client, err := New(resolverStub{server.URL}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	event, err := client.Event(t.Context(), readableURI, cid)
	if err != nil {
		t.Fatal(err)
	}
	if event.Source.URI != readableURI || event.Private["uid"] != readableURI {
		t.Fatalf("readable event key was not kept as the source identity: %#v", event.Source)
	}
	for _, tc := range []struct {
		name string
		uri  string
	}{
		{"dot key", "at://" + testOrganizer + "/community.lexicon.calendar.event/."},
		{"dot dot key", "at://" + testOrganizer + "/community.lexicon.calendar.event/.."},
		{"missing key", "at://" + testOrganizer + "/community.lexicon.calendar.event"},
		{"slash key", "at://" + testOrganizer + "/community.lexicon.calendar.event/a/b"},
		{"long key", "at://" + testOrganizer + "/community.lexicon.calendar.event/" + strings.Repeat("a", 513)},
		{"wrong collection", "at://" + testOrganizer + "/community.lexicon.calendar.rsvp/ats26-commons"},
		{"handle authority", "at://example.test/community.lexicon.calendar.event/ats26-commons"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := client.Event(t.Context(), tc.uri, cid); err == nil {
				t.Fatalf("invalid event URI accepted: %q", tc.uri)
			}
		})
	}
}

func TestClientRejectsUnpublishedOrChangedSource(t *testing.T) {
	value := map[string]any{"$type": EventCollection, "name": "Public meeting", "startsAt": "2030-03-04T10:00:00Z", "createdAt": "2030-03-01T10:00:00Z"}
	cid, _ := exactRecordCID(value)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"uri": testEventURI, "cid": cid, "value": map[string]any{"$type": EventCollection, "name": "Changed", "startsAt": "2030-03-04T10:00:00Z", "createdAt": "2030-03-01T10:00:00Z"}})
	}))
	defer server.Close()
	client, _ := New(resolverStub{server.URL}, true, nil)
	if _, err := client.Event(t.Context(), testEventURI, cid); err == nil {
		t.Fatal("forged CID was accepted")
	}
}

func TestClientMarksProviderFailuresUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client, _ := New(resolverStub{server.URL}, true, nil)
	if _, err := client.Event(t.Context(), testEventURI, "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("provider failure was not retryable: %v", err)
	}
}

func TestPublicWriterPreservesAuthorizationRequired(t *testing.T) {
	value := map[string]any{"$type": EventCollection, "name": "Public meeting", "startsAt": "2030-03-04T10:00:00Z", "createdAt": "2030-03-01T10:00:00Z"}
	cid, _ := exactRecordCID(value)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"uri": testEventURI, "cid": cid, "value": value})
	}))
	defer server.Close()
	client, _ := New(resolverStub{server.URL}, true, nil)
	if err := client.WithWriter(testOrganizer, server.URL, writerErrorSource{ErrAuthorizationRequired}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RSVP(t.Context(), "rsvp-consent-request-1", testEventURI, cid, "", "going"); !errors.Is(err, ErrAuthorizationRequired) {
		t.Fatal("RSVP erased its consent requirement", err)
	}
	if _, err := client.Publish(t.Context(), PublishInput{RequestID: "publish-consent-request-1", Name: "Public", StartsAt: "2030-03-04T10:00:00Z"}); !errors.Is(err, ErrAuthorizationRequired) {
		t.Fatal("publish erased its consent requirement", err)
	}
}

func TestParseInstantRejectsShortAndMalformedValues(t *testing.T) {
	for _, value := range []string{"T", "0T", "2030-03-04T", "2030-03-04T15:00:00", "2030-03-04T15:00:00+"} {
		if got := parseInstant(value); !got.IsZero() {
			t.Fatalf("parseInstant(%q) = %s, want zero", value, got)
		}
	}
}

func TestClientWritesExplicitRSVPAndPublishRecordsIdempotently(t *testing.T) {
	records := map[string]map[string]any{}
	failedAcceptedWrite := false
	writes := 0
	publicEvent := map[string]any{"$type": EventCollection, "name": "Public meeting", "startsAt": "2030-03-04T10:00:00Z", "createdAt": "2030-03-01T10:00:00Z"}
	publicCID, _ := exactRecordCID(publicEvent)
	records[EventCollection+"/3m3z2a2b3c4d5"] = publicEvent
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collection, rkey := r.URL.Query().Get("collection"), r.URL.Query().Get("rkey")
		key := collection + "/" + rkey
		switch r.URL.Path {
		case "/xrpc/com.atproto.repo.getRecord":
			value := records[key]
			if value == nil {
				http.Error(w, `{"error":"RecordNotFound"}`, http.StatusBadRequest)
				return
			}
			cid, _ := exactRecordCID(value)
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "at://" + testOrganizer + "/" + key, "cid": cid, "value": value})
		case "/xrpc/com.atproto.repo.createRecord", "/xrpc/com.atproto.repo.putRecord":
			body, _ := io.ReadAll(r.Body)
			var input struct {
				Repo, Collection, RKey string
				Record                 map[string]any
				SwapRecord             string
			}
			if json.Unmarshal(body, &input) != nil || input.Repo != testOrganizer {
				t.Fatalf("invalid write: %s", body)
			}
			key = input.Collection + "/" + input.RKey
			current := records[key]
			if r.URL.Path == "/xrpc/com.atproto.repo.createRecord" && current != nil {
				http.Error(w, `{"error":"RecordAlreadyExists"}`, http.StatusBadRequest)
				return
			}
			if r.URL.Path == "/xrpc/com.atproto.repo.putRecord" {
				currentCID, _ := exactRecordCID(current)
				if current == nil || input.SwapRecord == "" || input.SwapRecord != currentCID {
					http.Error(w, `{"error":"InvalidSwap"}`, http.StatusBadRequest)
					return
				}
			}
			records[key] = input.Record
			writes++
			cid, _ := exactRecordCID(input.Record)
			if !failedAcceptedWrite {
				failedAcceptedWrite = true
				http.Error(w, `{"error":"reply_lost"}`, http.StatusBadGateway)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "at://" + testOrganizer + "/" + key, "cid": cid})
		default:
			t.Fatalf("unexpected endpoint %s", r.URL.Path)
		}
	}))
	defer server.Close()
	client, _ := New(resolverStub{server.URL}, true, nil)
	if err := client.WithWriter(testOrganizer, server.URL, writerStub{&oauthDoer{server.Client()}}); err != nil {
		t.Fatal(err)
	}
	var first WriteResult
	for range 2 {
		result, err := client.RSVP(t.Context(), "rsvp-request-0001", testEventURI, publicCID, "", "going")
		if err != nil || result.URI == "" || result.CID == "" {
			t.Fatalf("rsvp failed: %+v %v", result, err)
		}
		if first.CID == "" {
			first = result
		} else if result != first {
			t.Fatalf("RSVP retry changed result: %+v %+v", first, result)
		}
	}
	if !failedAcceptedWrite {
		t.Fatal("lost-response readback path was not exercised")
	}
	restarted, _ := New(resolverStub{server.URL}, true, nil)
	if err := restarted.WithWriter(testOrganizer, server.URL, writerStub{&oauthDoer{server.Client()}}); err != nil {
		t.Fatal(err)
	}
	second, err := restarted.RSVP(t.Context(), "rsvp-request-0002", testEventURI, publicCID, first.CID, "notgoing")
	if err != nil || second.CID == first.CID {
		t.Fatalf("updated RSVP failed: %+v %v", second, err)
	}
	writeCount := writes
	if retried, err := restarted.RSVP(t.Context(), "rsvp-request-0002", testEventURI, publicCID, first.CID, "notgoing"); err != nil || retried != second || writes != writeCount {
		t.Fatalf("updated RSVP retry was not stable: %+v %v writes=%d", retried, err, writes)
	}
	if _, err := restarted.RSVP(t.Context(), "rsvp-request-0001", testEventURI, publicCID, "", "going"); !errors.Is(err, ErrConflict) || writes != writeCount {
		t.Fatalf("A -> B -> A replay overwrote the newer RSVP: %v writes=%d", err, writes)
	}
	if _, err := restarted.RSVP(t.Context(), "rsvp-request-0003", testEventURI, publicCID, first.CID, "interested"); !errors.Is(err, ErrConflict) || writes != writeCount {
		t.Fatalf("stale expected CID overwrote the newer RSVP: %v writes=%d", err, writes)
	}
	delete(records, RSVPCollection+"/"+stableRKey(testOrganizer+"\x00"+testEventURI))
	if _, err := restarted.RSVP(t.Context(), "rsvp-request-0004", testEventURI, publicCID, second.CID, "going"); !errors.Is(err, ErrConflict) || writes != writeCount {
		t.Fatalf("update precondition created an absent RSVP: %v writes=%d", err, writes)
	}
	publish := PublishInput{RequestID: "publish-request-0001", Name: "Private event made public", Description: "Explicitly shared", StartsAt: "2030-03-04T15:00:00Z", EndsAt: "2030-03-04T16:00:00Z"}
	firstPublish, err := client.Publish(t.Context(), publish)
	if err != nil {
		t.Fatal(err)
	}
	secondPublish, err := client.Publish(t.Context(), publish)
	if err != nil || firstPublish != secondPublish {
		t.Fatalf("publish retry changed result: %+v %+v %v", firstPublish, secondPublish, err)
	}
	changed := publish
	changed.Name = "Changed retry"
	if _, err := client.Publish(t.Context(), changed); err == nil {
		t.Fatal("changed publish retry was accepted")
	}
	for _, value := range records {
		encoded, _ := json.Marshal(value)
		if bytes.Contains(encoded, []byte("private reminder")) {
			t.Fatal("private data was published")
		}
	}
	for key := range records {
		rkey := key[strings.LastIndexByte(key, '/')+1:]
		if _, err := syntax.ParseTID(rkey); err != nil {
			t.Fatalf("writer used a non-TID record key %q: %v", rkey, err)
		}
	}
}

func TestCommunityCalendarWithPrivateFixturePinsWriterOrigin(t *testing.T) {
	const pds = "https://alpha.fixture.example"
	const plc = "https://plc.fixture.example"
	dir, err := os.MkdirTemp("/tmp", "community-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "provider.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Listener = listener
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"alpha.fixture.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tlsKey}}}
	server.StartTLS()
	defer server.Close()

	fixture := &oauthclient.PrivateFixture{PDSOrigin: pds, PLCOrigin: plc, SocketPath: socket, CAFile: caFile}
	client, err := New(resolverStub{pds}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.WithWriter(testOrganizer, pds, writerStub{&oauthDoer{server.Client()}}); err == nil {
		t.Fatal("WithWriter accepted unresolvable fixture origin without PrivateFixture")
	}
	client.WithPrivateFixture(fixture)
	if err := client.WithWriter(testOrganizer, pds, writerStub{&oauthDoer{server.Client()}}); err != nil {
		t.Fatalf("WithWriter rejected fixture PDS origin: %v", err)
	}
	if err := client.WithWriter(testOrganizer, "https://other.example", writerStub{&oauthDoer{server.Client()}}); err == nil {
		t.Fatal("WithWriter accepted origin outside PrivateFixture")
	}
}
