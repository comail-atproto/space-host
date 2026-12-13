package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/ipld/go-ipld-prime/fluent"
	cidlink "github.com/ipld/go-ipld-prime/linking/cid"
	"github.com/ipld/go-ipld-prime/node/basicnode"
)

func TestCalendarProfileKeepsMailboxCollectionsAndEpochsSeparate(t *testing.T) {
	config := Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID,
		SpaceKey: "shared", Epoch: CalendarPinnedEpoch, ApplicationRecordValidator: acceptTestApplicationRecord}
	client, err := NewCalendar(config, &scriptedWriterSource{}, &scriptedSource{})
	if err != nil {
		t.Fatal(err)
	}
	if client.Target().SpaceURI != "at://"+testSpaceDID+"/space/"+calendar.SpaceType+"/shared" {
		t.Fatal("calendar target mismatch")
	}
	if SupportsMailboxEpoch(client.Target().Epoch) {
		t.Fatal("calendar evidence recognized as mailbox evidence")
	}
	if _, err := New(config, &scriptedWriterSource{}, &scriptedSource{}); err == nil {
		t.Fatal("mailbox accepted calendar epoch")
	}
	for _, collection := range []string{calendar.PolicyCollection, calendar.RevisionCollection, calendar.ProposalCollection} {
		if err := client.ValidateApplicationCreate(Create{Collection: collection, RKey: "one", Value: json.RawMessage(`{"$type":"` + collection + `","payload":{"id":"one"}}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.ValidateApplicationCreate(Create{Collection: mailbox.MessageCollection, RKey: "one", Value: json.RawMessage(`{"$type":"email.atmos.message"}`)}); err == nil {
		t.Fatal("calendar accepted mail write")
	}
	mailboxClient := newTestClient(t, &scriptedDoer{}, &scriptedSource{})
	if err := mailboxClient.ValidateApplicationCreate(Create{Collection: calendar.ProposalCollection, RKey: "one", Value: json.RawMessage(`{"$type":"` + calendar.ProposalCollection + `"}`)}); err == nil {
		t.Fatal("mailbox accepted calendar write")
	}
	config.Epoch = PinnedEpoch
	if _, err := NewCalendar(config, &scriptedWriterSource{}, &scriptedSource{}); err == nil {
		t.Fatal("calendar accepted mailbox epoch")
	}
}

func TestCalendarCreateBatchChecksExactMemberReceiptAndClosesWriter(t *testing.T) {
	space := "at://" + testSpaceDID + "/space/" + calendar.SpaceType + "/shared"
	for _, wrong := range []bool{false, true} {
		writer := &scriptedDoer{handle: func(request *http.Request, endpoint string) (*http.Response, error) {
			var input struct {
				Space, Repo string
				Writes      []struct{ Collection string }
			}
			if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
				t.Fatal(err)
			}
			if input.Space != spaceuri.Wire(space) || input.Repo != testDID || len(input.Writes) != 1 || input.Writes[0].Collection != calendar.ProposalCollection {
				t.Fatal("calendar request target mismatch")
			}
			repo := testDID
			if wrong {
				repo = testSpaceDID
			}
			return jsonResponse(request, http.StatusOK, `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+space+`/`+repo+`/`+calendar.ProposalCollection+`/one","cid":"`+testCID+`"}]}`), nil
		}}
		source := &calendarWriterSource{doer: writer, space: space}
		client, err := NewCalendar(Config{Origin: "https://spaces.example", SpaceAuthorityDID: testSpaceDID, RepoDID: testDID, SpaceKey: "shared", Epoch: CalendarPinnedEpoch, ApplicationRecordValidator: acceptTestApplicationRecord}, source, &scriptedSource{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.CreateBatch(context.Background(), []Create{{Collection: calendar.ProposalCollection, RKey: "one", Value: json.RawMessage(`{"$type":"` + calendar.ProposalCollection + `","payload":{"id":"one"}}`)}})
		if wrong && !errors.Is(err, mailbox.ErrIntegrity) {
			t.Fatalf("substituted receipt: %v", err)
		}
		if !wrong && err != nil {
			t.Fatal(err)
		}
		if source.acquired != 1 || source.closed != 1 {
			t.Fatal("writer not operation-scoped")
		}
		if !strings.Contains(client.TransportID(), "calendar") {
			t.Fatal("calendar transport identity missing")
		}
	}
}

func TestCalendarCARIndexRejectsMailAndMailboxIndexRejectsCalendar(t *testing.T) {
	for _, collection := range []string{calendar.PolicyCollection, calendar.RevisionCollection, calendar.ProposalCollection, mailbox.MessageCollection, "app.example.other"} {
		record := encodeNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 1, func(m fluent.MapAssembler) { m.AssembleEntry("$type").AssignString(collection) }))
		recordCID := dagCBORCID(t, record)
		index := encodeNode(t, fluent.MustBuildMap(basicnode.Prototype.Any, 1, func(m fluent.MapAssembler) {
			m.AssembleEntry(collection + "/one").AssignLink(cidlink.Link{Cid: recordCID})
		}))
		_, _, err := parseRepoIndexForEpoch(index, CalendarPinnedEpoch)
		if (err == nil) != calendar.AllowedCollection(collection) {
			t.Fatalf("calendar index accepted unexpected collection: %s", collection)
		}
		_, _, err = parseRepoIndexForEpoch(index, PinnedEpoch)
		if (err == nil) != (collection == mailbox.MessageCollection) {
			t.Fatalf("mailbox index accepted unexpected collection: %s", collection)
		}
	}
}

type calendarWriterSource struct {
	doer             *scriptedDoer
	space            string
	acquired, closed int
}

func (s *calendarWriterSource) AcquireWriter(_ context.Context, target Target) (ScopedDoer, error) {
	if target.SpaceURI != s.space || target.RepoDID != testDID || target.Origin != "https://spaces.example" || target.Epoch != CalendarPinnedEpoch {
		return nil, errors.New("calendar fixture target mismatch")
	}
	s.acquired++
	s.doer.closed = func() { s.closed++ }
	return s.doer, nil
}

func TestLexRecordsRequiresAuthenticatedSource(t *testing.T) {
	for _, source := range []*SourceAuthenticatedRepository{nil, {}} {
		if _, err := source.LexRecords(); !errors.Is(err, ErrSnapshotVerification) {
			t.Fatal("unverified JSON conversion accepted")
		}
	}
}

func TestCalendarReadPreservesNullTimeZone(t *testing.T) {
	space := "at://" + testDID + "/space/" + calendar.CanonicalSpaceType + "/primary"
	collection := calendar.RevisionCollectionFor(space)
	fixture := newRepoFixtureForEncodedRecords(t, space, testDID, map[string][]byte{
		collection + "/allday": fileJSONNode(t, []byte(`{"$type":"`+collection+`","payload":{"event":{"showWithoutTime":true,"timeZone":null}}}`)),
		collection + "/timed":  fileJSONNode(t, []byte(`{"$type":"`+collection+`","payload":{"event":{"showWithoutTime":false,"timeZone":"Etc/UTC"}}}`)),
	})
	reader := &groupwareSource{latest: fixture.latestJSON, car: fixture.car}
	client, err := NewCalendar(Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID,
		SpaceKey: "primary", Epoch: CalendarCanonicalEpoch, RepoSigningKeys: staticRepoKeyResolver{key: fixture.publicKey},
		ApplicationRecordValidator: acceptTestApplicationRecord,
	}, &scriptedWriterSource{}, reader)
	if err != nil {
		t.Fatal(err)
	}
	_, records, err := client.ReadSourceAuthenticatedRecords(t.Context())
	if err != nil || len(records) != 2 {
		t.Fatalf("read %d calendar records: %v", len(records), err)
	}
	want := map[string]string{"allday": "null", "timed": `"Etc/UTC"`}
	for _, record := range records {
		var revision struct {
			Payload struct{ Event map[string]json.RawMessage }
		}
		if err := json.Unmarshal(record.Value, &revision); err != nil {
			t.Fatal(err)
		}
		if got := string(revision.Payload.Event["timeZone"]); got != want[record.RKey] {
			t.Fatalf("%s timeZone = %q, want %q", record.RKey, got, want[record.RKey])
		}
	}
}
