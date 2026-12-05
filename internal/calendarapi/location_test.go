package calendarapi

import (
	"encoding/json"
	"strings"
	"testing"
)

const projectedEvent = `{"id":"event-one","uid":"event-one@example.test","title":"Synthetic","description":"","start":"2030-03-04T10:00:00","timeZone":"UTC","duration":"PT1H","showWithoutTime":false,"status":"confirmed"`

func TestEventProjectionIncludesLocationOnlyWhenStored(t *testing.T) {
	actor := Actor{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Owner: true}
	located, err := eventFromRecord([]byte(projectedEvent+`,"location":{"name":"Synthetic Hall","latitude":"47.6","longitude":"-122.3","source":"urn:atgeo:synthetic:node:42"}}`), "revision-one", actor, actor.DID, "cal_test")
	if err != nil {
		t.Fatal(err)
	}
	want := Location{Name: "Synthetic Hall", Latitude: "47.6", Longitude: "-122.3", Source: "urn:atgeo:synthetic:node:42"}
	if located.Location == nil || *located.Location != want {
		t.Fatalf("projection lost the location: %+v", located.Location)
	}
	encoded, _ := json.Marshal(located)
	if !strings.Contains(string(encoded), `"location":{"name":"Synthetic Hall","latitude":"47.6","longitude":"-122.3","source":"urn:atgeo:synthetic:node:42"}`) {
		t.Fatalf("API JSON lost the location: %s", encoded)
	}
	nameOnly, err := eventFromRecord([]byte(projectedEvent+`,"location":{"name":"Somewhere typed"}}`), "revision-one", actor, actor.DID, "cal_test")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ = json.Marshal(nameOnly)
	if !strings.Contains(string(encoded), `"location":{"name":"Somewhere typed"}`) {
		t.Fatalf("API JSON added empty location fields: %s", encoded)
	}
	plain, err := eventFromRecord([]byte(projectedEvent+`}`), "revision-one", actor, actor.DID, "cal_test")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ = json.Marshal(plain)
	if plain.Location != nil || strings.Contains(string(encoded), `"location"`) {
		t.Fatalf("event without a location gained one: %s", encoded)
	}
	if _, err := eventFromRecord([]byte(projectedEvent+`,"location":{"name":"Hall","latitude":"1"}}`), "revision-one", actor, actor.DID, "cal_test"); err == nil {
		t.Fatal("projected a malformed stored location")
	}
}

func TestPublicPublishInputCarriesLocation(t *testing.T) {
	request := PublicPublishRequest{RequestID: "public-publish-request-1", Name: "Public meeting", StartsAt: "2030-03-04T15:00:00Z"}
	if input := publicPublishInput(request); input.Location != nil || input.Name != "Public meeting" {
		t.Fatalf("publish input changed: %+v", input)
	}
	request.Location = &Location{Name: "Synthetic Hall", Latitude: "47.6", Longitude: "-122.3"}
	input := publicPublishInput(request)
	if input.Location == nil || *input.Location != *request.Location {
		t.Fatalf("publish input lost the location: %+v", input)
	}
}

func TestPublishRequestRejectsNullLocationInAnyCase(t *testing.T) {
	for _, body := range []string{`{"location":null}`, `{"Location": null}`, `{"name":"x","LOCATION":null}`, `not json`} {
		if !nullLocation([]byte(body)) {
			t.Fatalf("accepted %s", body)
		}
	}
	for _, body := range []string{`{"name":"x"}`, `{"location":{"name":"Hall"}}`} {
		if nullLocation([]byte(body)) {
			t.Fatalf("rejected %s", body)
		}
	}
}
