package contracts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/lexicon"
	"github.com/comail-atproto/space-host/internal/calendarstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func groupwareCatalog(t *testing.T) *lexicon.BaseCatalog {
	t.Helper()
	catalog := lexicon.NewBaseCatalog()
	for _, path := range []string{"calendar.policy.json", "calendar.revision.json", "calendar.proposal.json", "calendarPersonal.properties.json", "calendarPersonal.sources.json", "contacts/contact.json", "contacts/operation.json", "filePersonal.chunk.json", "filePersonal.file.json", "filePersonal.manifest.json", "filePersonal.tombstone.json"} {
		raw, err := os.ReadFile(filepath.Join("../../lexicons/email/atmos", path))
		if err != nil {
			t.Fatal(err)
		}
		var schema lexicon.SchemaFile
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		if err := catalog.AddSchemaFile(schema); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		resolved, err := catalog.Resolve(schema.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resolved.Def.(lexicon.SchemaRecord); !ok {
			t.Fatalf("%s is not a record schema", path)
		}
	}
	return catalog
}

func TestGroupwareRecordSchemasParseAndMatchCalendarProducer(t *testing.T) {
	catalog := groupwareCatalog(t)
	owner := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	target := officialspaces.Target{Origin: "https://pds.example", RepoDID: owner, SpaceURI: "at://" + owner + "/space/email.atmos.calendar/primary", Epoch: officialspaces.CalendarCanonicalEpoch}
	for _, duration := range []string{"PT1H", "PT0S"} {
		input := map[string]any{"title": "Synthetic schema proof", "description": "Invented", "start": "2030-03-04T10:00:00", "timeZone": "America/New_York", "duration": duration, "showWithoutTime": false, "recurrenceRules": []any{map[string]any{"frequency": "weekly", "count": json.Number("3")}}, "recurrenceOverrides": map[string]any{"2030-03-11T10:00:00": map[string]any{"excluded": true}}}
		records, err := calendarstate.InitializeAt(target, owner, "schema-proof-request-"+duration, input, time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			value, err := atdata.UnmarshalJSON(record.Value)
			if err != nil {
				t.Fatal(err)
			}
			if err := lexicon.ValidateRecord(catalog, value, record.Collection, lexicon.StrictRecursiveValidation); err != nil {
				t.Fatalf("%s: %v", record.Collection, err)
			}
			if record.Collection == "email.atmos.calendar.revision" {
				delete(value["payload"].(map[string]any), "event")
				if err := lexicon.ValidateRecord(catalog, value, record.Collection, lexicon.StrictRecursiveValidation); err == nil {
					t.Fatal("schema accepted a revision without its event")
				}
			}
		}
	}
}

func TestGroupwareRecordSchemasDescribeEventLocation(t *testing.T) {
	catalog := groupwareCatalog(t)
	owner := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	target := officialspaces.Target{Origin: "https://pds.example", RepoDID: owner, SpaceURI: "at://" + owner + "/space/email.atmos.calendar/primary", Epoch: officialspaces.CalendarCanonicalEpoch}
	input := map[string]any{"title": "Synthetic venue proof", "description": "", "start": "2030-03-04T10:00:00", "timeZone": "UTC", "duration": "PT1H", "showWithoutTime": false, "location": map[string]any{"name": "Synthetic Hall", "latitude": "-90.000000000000", "longitude": "-180.000000000000", "source": "urn:atgeo:synthetic:node:42"}}
	records, err := calendarstate.InitializeAt(target, owner, "schema-location-request", input, time.Date(2030, 3, 1, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	revision, err := atdata.UnmarshalJSON(records[1].Value)
	if err != nil {
		t.Fatal(err)
	}
	if err := lexicon.ValidateRecord(catalog, revision, records[1].Collection, lexicon.StrictRecursiveValidation); err != nil {
		t.Fatal(err)
	}
	revision["payload"].(map[string]any)["event"].(map[string]any)["location"] = map[string]any{"latitude": "1", "longitude": "1"}
	if err := lexicon.ValidateRecord(catalog, revision, records[1].Collection, lexicon.StrictRecursiveValidation); err == nil {
		t.Fatal("revision schema accepted a location without a name")
	}
	for _, location := range []any{nil, map[string]any{"name": "Synthetic Hall"}} {
		proposal := map[string]any{"$type": "email.atmos.calendar.proposal", "payload": map[string]any{"id": "proposal-one", "eventId": "event-one", "base": "revision-one", "policy": "policy-one", "author": owner, "patch": map[string]any{"location": location}}}
		if err := lexicon.ValidateRecord(catalog, proposal, "email.atmos.calendar.proposal", lexicon.StrictRecursiveValidation); err != nil {
			t.Fatalf("proposal schema rejected location %v: %v", location, err)
		}
	}
	proposal := map[string]any{"$type": "email.atmos.calendar.proposal", "payload": map[string]any{"id": "proposal-one", "eventId": "event-one", "base": "revision-one", "policy": "policy-one", "author": owner, "patch": map[string]any{"location": "Synthetic Hall"}}}
	if err := lexicon.ValidateRecord(catalog, proposal, "email.atmos.calendar.proposal", lexicon.StrictRecursiveValidation); err == nil {
		t.Fatal("proposal schema accepted a location that is not an object")
	}
}

func TestFileManifestSchemaAcceptsChunksOrOneBlob(t *testing.T) {
	catalog := groupwareCatalog(t)
	const collection = "email.atmos.filePersonal.manifest"
	digest := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for name, test := range map[string]struct {
		raw      string
		accepted bool
	}{
		"chunks only": {``, true},
		"blob":        {`,"raw":{"$type":"blob","ref":{"$link":"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"},"mimeType":"image/png","size":4}`, true},
		"not a blob":  {`,"raw":"bytes"`, false},
		"too large":   {`,"raw":{"$type":"blob","ref":{"$link":"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"},"mimeType":"image/png","size":36700161}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			value, err := atdata.UnmarshalJSON([]byte(`{"$type":"` + collection + `","sha256":"` + digest + `","size":4,"mimeType":"image/png","chunks":[]` + test.raw + `}`))
			if err != nil {
				t.Fatal(err)
			}
			if err := lexicon.ValidateRecord(catalog, value, collection, lexicon.StrictRecursiveValidation); (err == nil) != test.accepted {
				t.Fatalf("accepted=%t, error=%v", test.accepted, err)
			}
		})
	}
}
