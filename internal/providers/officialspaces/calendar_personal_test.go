package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestPersonalCalendarTransportCannotSelectSharedRecordsOrForeignWriter(t *testing.T) {
	config := Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: CalendarPersonalPinnedEpoch, ApplicationRecordValidator: acceptTestApplicationRecord}
	client, err := NewCalendarPersonal(config, &scriptedWriterSource{}, &scriptedSource{})
	if err != nil || client.Target().SpaceURI != "at://"+testDID+"/space/"+calendar.PersonalSpaceType+"/private" {
		t.Fatal("personal target rejected", err)
	}
	if err := client.ValidateApplicationCreate(Create{Collection: calendar.PersonalPropertiesCollection, RKey: "one", Value: json.RawMessage(`{"$type":"` + calendar.PersonalPropertiesCollection + `","payload":{"id":"one"}}`)}); err != nil {
		t.Fatal(err)
	}
	for _, collection := range []string{calendar.ProposalCollection, calendar.RevisionCollection, mailbox.MessageCollection} {
		if err := client.ValidateApplicationCreate(Create{Collection: collection, RKey: "one", Value: json.RawMessage(`{"$type":"` + collection + `"}`)}); err == nil {
			t.Fatal("personal transport accepted another record profile", collection)
		}
	}
	if err := client.ValidateApplicationCreate(Create{Collection: calendar.PersonalSourcesCollection, RKey: "source-one", Value: json.RawMessage(`{"$type":"` + calendar.PersonalSourcesCollection + `"}`)}); err == nil {
		t.Fatal("existing reminder profile accepted source-preference collection")
	}
	config.RepoDID = testSpaceDID
	if _, err := NewCalendarPersonal(config, &scriptedWriterSource{}, &scriptedSource{}); err == nil {
		t.Fatal("personal transport accepted another writer")
	}
	config.RepoDID = testDID
	for _, epoch := range []string{PinnedEpoch, CalendarPinnedEpoch} {
		config.Epoch = epoch
		if _, err := NewCalendarPersonal(config, &scriptedWriterSource{}, &scriptedSource{}); err == nil {
			t.Fatal("personal transport accepted another epoch")
		}
	}
}

func TestPersonalSourcesTransportIsSeparateAndSourceOnly(t *testing.T) {
	config := Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: CalendarPersonalSourcesPinnedEpoch, ApplicationRecordValidator: acceptTestApplicationRecord}
	client, err := NewCalendarPersonalSources(config, &scriptedWriterSource{}, &scriptedSource{})
	if err != nil || client.Target().Epoch != CalendarPersonalSourcesPinnedEpoch {
		t.Fatal("source-preference transport rejected", err)
	}
	if err := client.ValidateApplicationCreate(Create{Collection: calendar.PersonalSourcesCollection, RKey: "source-one", Value: json.RawMessage(`{"$type":"` + calendar.PersonalSourcesCollection + `"}`)}); err != nil {
		t.Fatal("source-preference record rejected", err)
	}
	if err := client.ValidateApplicationCreate(Create{Collection: calendar.PersonalPropertiesCollection, RKey: "property-one", Value: json.RawMessage(`{"$type":"` + calendar.PersonalPropertiesCollection + `"}`)}); err == nil {
		t.Fatal("source-preference transport accepted reminder record")
	}
	if _, err := NewCalendarPersonalSources(Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testSpaceDID, SpaceKey: "private", Epoch: CalendarPersonalSourcesPinnedEpoch, ApplicationRecordValidator: acceptTestApplicationRecord}, &scriptedWriterSource{}, &scriptedSource{}); err == nil {
		t.Fatal("source-preference transport accepted a foreign actor writer")
	}
}

func TestPersonalEmptySourceRequiresPositiveEmptyReadBetweenExactMissingCommits(t *testing.T) {
	for _, scenario := range []string{"empty", "empty on rsky", "refused list", "wrong missing code", "nonempty", "null inventory", "cursor", "duplicate records", "changed after"} {
		t.Run(scenario, func(t *testing.T) {
			space := "at://" + testDID + "/space/" + calendar.PersonalSpaceType + "/private"
			fixture := newRepoFixtureForTarget(t, space, testDID, []string{calendar.PersonalPropertiesCollection + "/a", calendar.PersonalPropertiesCollection + "/middle", calendar.PersonalPropertiesCollection + "/longer"})
			commits := 0
			reader := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: CalendarPersonalPinnedEpoch}, doer: &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
				if req.URL.Query().Get("space") != spaceuri.Wire(space) || req.URL.Query().Get("repo") != testDID {
					t.Fatal("Empty check escaped target")
				}
				if endpoint == getLatestCommitEndpoint {
					commits++
					if scenario == "changed after" && commits == 2 {
						return jsonResponse(req, http.StatusOK, fixture.latestJSON), nil
					}
					code := "RepoNotFound"
					if scenario == "wrong missing code" {
						code = "SpaceNotFound"
					}
					return jsonResponse(req, http.StatusBadRequest, `{"error":"`+code+`"}`), nil
				}
				if endpoint != listRecordsEndpoint || req.URL.Query().Get("collection") != calendar.PersonalPropertiesCollection {
					t.Fatal("Empty check bypassed private inventory")
				}
				body := `{"records":[]}`
				switch scenario {
				case "empty on rsky":
					return jsonResponse(req, http.StatusBadRequest, `{"error":"RepoNotFound"}`), nil
				case "refused list":
					return jsonResponse(req, http.StatusBadRequest, `{"error":"InvalidRequest"}`), nil
				case "nonempty":
					body = `{"records":[{}]}`
				case "null inventory":
					body = `{"records":null}`
				case "cursor":
					body = `{"records":[],"cursor":"more"}`
				case "duplicate records":
					body = `{"records":[{}],"records":[]}`
				}
				return jsonResponse(req, http.StatusOK, body), nil
			}}}
			client, err := NewCalendarPersonal(Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: CalendarPersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: fixture.publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, &scriptedWriterSource{}, reader)
			if err != nil {
				t.Fatal(err)
			}
			empty, err := client.ReadEmptyPersonalSource(context.Background())
			if reader.acquired != 1 || reader.closed != 1 {
				t.Fatal("Empty check did not scope its credential")
			}
			if scenario != "empty" && scenario != "empty on rsky" {
				if err == nil || empty != nil {
					t.Fatal("Unproved empty source accepted", scenario)
				}
				return
			}
			if err != nil || empty.ValidateSeal() != nil || empty.Target() != client.Target() || commits != 2 {
				t.Fatal("Empty private source not verified", err)
			}
			empty.target.RepoDID = testSpaceDID
			if empty.ValidateSeal() == nil {
				t.Fatal("Mutated empty source accepted")
			}
		})
	}
	if (&EmptyPersonalSource{}).ValidateSeal() == nil {
		t.Fatal("Forged empty source accepted")
	}
}

func TestPersonalSourcesEmptyProofUsesOnlyItsExactCollection(t *testing.T) {
	space := "at://" + testDID + "/space/" + calendar.PersonalSpaceType + "/private"
	fixture := newRepoFixtureForTarget(t, space, testDID, []string{calendar.PersonalSourcesCollection + "/a", calendar.PersonalSourcesCollection + "/b"})
	reader := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: CalendarPersonalSourcesPinnedEpoch}, doer: &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
		if req.URL.Query().Get("space") != spaceuri.Wire(space) || req.URL.Query().Get("repo") != testDID {
			t.Fatal("source-preference empty check escaped actor Space")
		}
		if endpoint == getLatestCommitEndpoint {
			return jsonResponse(req, http.StatusBadRequest, `{"error":"RepoNotFound"}`), nil
		}
		if endpoint != listRecordsEndpoint || req.URL.Query().Get("collection") != calendar.PersonalSourcesCollection {
			t.Fatal("source-preference empty check used another collection")
		}
		return jsonResponse(req, http.StatusOK, `{"records":[]}`), nil
	}}}
	client, err := NewCalendarPersonalSources(Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: CalendarPersonalSourcesPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: fixture.publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, &scriptedWriterSource{}, reader)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := client.ReadEmptySourcePreferences(context.Background())
	if err != nil || empty.ValidateSeal() != nil || empty.Target().Epoch != CalendarPersonalSourcesPinnedEpoch || reader.acquired != 1 || reader.closed != 1 {
		t.Fatal("source-preference empty proof failed", err)
	}
}

func TestPersonalCalendarRecoveryBindsActorSpaceAndRecordProfile(t *testing.T) {
	space := "at://" + testDID + "/space/" + calendar.PersonalSpaceType + "/private"
	for _, scenario := range []string{"valid", "source records", "other actor", "shared audience", "shared records"} {
		t.Run(scenario, func(t *testing.T) {
			signedSpace, signedActor := space, testDID
			collection := calendar.PersonalPropertiesCollection
			switch scenario {
			case "other actor":
				signedActor = testSpaceDID
			case "shared audience":
				signedSpace = "at://" + testDID + "/space/" + calendar.SpaceType + "/private"
			case "shared records":
				collection = calendar.ProposalCollection
			case "source records":
				collection = calendar.PersonalSourcesCollection
			}
			fixture := newRepoFixtureForTarget(t, signedSpace, signedActor, []string{collection + "/a", collection + "/middle", collection + "/longer"})
			reader := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: CalendarPersonalPinnedEpoch}, doer: &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
				if req.URL.Query().Get("space") != spaceuri.Wire(space) || req.URL.Query().Get("repo") != testDID {
					t.Fatal("recovery escaped personal target")
				}
				if endpoint == getLatestCommitEndpoint {
					return jsonResponse(req, http.StatusOK, fixture.latestJSON), nil
				}
				if endpoint != getRepoEndpoint || req.URL.Query().Has("excludeValues") {
					t.Fatal("recovery bypassed stable full source")
				}
				return rawBytesResponse(req, http.StatusOK, "application/vnd.ipld.car", fixture.car), nil
			}}}
			c, err := NewCalendarPersonal(Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: CalendarPersonalPinnedEpoch, RepoSigningKeys: staticRepoKeyResolver{key: fixture.publicKey}, ApplicationRecordValidator: acceptTestApplicationRecord}, &scriptedWriterSource{}, reader)
			if err != nil {
				t.Fatal(err)
			}
			target, records, err := c.ReadSourceAuthenticatedRecords(context.Background())
			if reader.acquired != 1 || reader.closed != 1 {
				t.Fatal("private source credential not operation scoped")
			}
			if scenario != "valid" && scenario != "source records" {
				if !errors.Is(err, ErrSnapshotVerification) || records != nil {
					t.Fatal("foreign source acquired private authority", err)
				}
				return
			}
			if err != nil || target != c.Target() || len(records) != 3 {
				t.Fatal("private source recovery failed", err)
			}
			for _, r := range records {
				want := calendar.PersonalPropertiesCollection
				if scenario == "source records" {
					want = calendar.PersonalSourcesCollection
				}
				if r.Collection != want {
					t.Fatal("recovered record outside compatible personal profile", r.Collection)
				}
			}
		})
	}
}

func TestPersonalCalendarAppendChecksReceiptAndClosesWriter(t *testing.T) {
	space := "at://" + testDID + "/space/" + calendar.PersonalSpaceType + "/private"
	for _, wrong := range []bool{false, true} {
		source := &personalSource{target: Target{Origin: "https://spaces.example", SpaceURI: space, RepoDID: testDID, Epoch: CalendarPersonalPinnedEpoch}}
		source.doer = &scriptedDoer{handle: func(req *http.Request, endpoint string) (*http.Response, error) {
			var body struct {
				Space, Repo string
				Validate    bool
				Writes      []struct{ Collection string }
			}
			if endpoint != applyWritesEndpoint || json.NewDecoder(req.Body).Decode(&body) != nil || body.Space != spaceuri.Wire(space) || body.Repo != testDID || body.Validate || len(body.Writes) != 1 || body.Writes[0].Collection != calendar.PersonalPropertiesCollection {
				t.Fatal("personal append escaped exact profile")
			}
			actor := testDID
			if wrong {
				actor = testSpaceDID
			}
			return jsonResponse(req, http.StatusOK, `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+space+`/`+actor+`/`+calendar.PersonalPropertiesCollection+`/one","cid":"`+testCID+`"}]}`), nil
		}}
		client, err := NewCalendarPersonal(Config{Origin: "https://spaces.example", SpaceAuthorityDID: testDID, RepoDID: testDID, SpaceKey: "private", Epoch: CalendarPersonalPinnedEpoch, ApplicationRecordValidator: acceptTestApplicationRecord}, source, source)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.CreateBatch(t.Context(), []Create{{Collection: calendar.PersonalPropertiesCollection, RKey: "one", Value: json.RawMessage(`{"$type":"` + calendar.PersonalPropertiesCollection + `","payload":{"id":"one"}}`)}})
		if wrong && !errors.Is(err, mailbox.ErrIntegrity) || !wrong && err != nil {
			t.Fatal("personal receipt validation changed", err)
		}
		if source.acquired != 1 || source.closed != 1 {
			t.Fatal("personal writer not operation scoped")
		}
	}
}

type personalSource struct {
	target           Target
	doer             *scriptedDoer
	acquired, closed int
}

func (s *personalSource) AcquireReader(_ context.Context, target Target) (ScopedDoer, error) {
	return s.acquire(target)
}
func (s *personalSource) AcquireWriter(_ context.Context, target Target) (ScopedDoer, error) {
	return s.acquire(target)
}
func (s *personalSource) acquire(target Target) (ScopedDoer, error) {
	if target != s.target {
		return nil, errors.New("personal fixture target mismatch")
	}
	s.acquired++
	s.doer.closed = func() { s.closed++ }
	return s.doer, nil
}
