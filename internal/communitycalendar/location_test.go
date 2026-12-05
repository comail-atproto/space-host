package communitycalendar

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/calendar"
)

// publishServer stores created records in memory, like a PDS that has never
// seen them before.
func publishServer(t *testing.T) (*Client, func(rkey string) map[string]any, func() int) {
	t.Helper()
	var mu sync.Mutex
	records := map[string]map[string]any{}
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/xrpc/com.atproto.repo.getRecord":
			key := r.URL.Query().Get("collection") + "/" + r.URL.Query().Get("rkey")
			value := records[key]
			if value == nil {
				http.Error(w, `{"error":"RecordNotFound"}`, http.StatusBadRequest)
				return
			}
			cid, _ := exactRecordCID(value)
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "at://" + testOrganizer + "/" + key, "cid": cid, "value": value})
		case "/xrpc/com.atproto.repo.createRecord":
			body, _ := io.ReadAll(r.Body)
			var input struct {
				Collection, RKey string
				Record           map[string]any
			}
			if json.Unmarshal(body, &input) != nil {
				t.Fatalf("invalid write: %s", body)
			}
			key := input.Collection + "/" + input.RKey
			records[key] = input.Record
			writes++
			cid, _ := exactRecordCID(input.Record)
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "at://" + testOrganizer + "/" + key, "cid": cid})
		default:
			t.Fatalf("unexpected endpoint %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	client, _ := New(resolverStub{server.URL}, true, nil)
	if err := client.WithWriter(testOrganizer, server.URL, writerStub{&oauthDoer{server.Client()}}); err != nil {
		t.Fatal(err)
	}
	read := func(requestID string) map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return records[EventCollection+"/"+stableRKey(testOrganizer+"\x00"+requestID)]
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return writes
	}
	return client, read, count
}

func TestPublishWritesLocationsOnlyForCoordinates(t *testing.T) {
	client, read, writes := publishServer(t)
	for _, test := range []struct {
		requestID string
		location  *calendar.Location
		want      []any
	}{
		{"publish-no-location-1", nil, nil},
		{"publish-geo-only-1", &calendar.Location{Name: "Synthetic Hall", Latitude: "47.6", Longitude: "-122.3"}, []any{
			map[string]any{"$type": "community.lexicon.location.geo", "latitude": "47.6", "longitude": "-122.3", "name": "Synthetic Hall"},
		}},
		{"publish-geo-source-1", &calendar.Location{Name: "Synthetic Hall", Latitude: "47.6", Longitude: "-122.3", Source: "urn:atgeo:synthetic:node:42"}, []any{
			map[string]any{"$type": "community.lexicon.location.geo", "latitude": "47.6", "longitude": "-122.3", "name": "Synthetic Hall"},
			map[string]any{"$type": "community.lexicon.calendar.event#uri", "uri": "urn:atgeo:synthetic:node:42", "name": "Synthetic Hall"},
		}},
	} {
		t.Run(test.requestID, func(t *testing.T) {
			input := PublishInput{RequestID: test.requestID, Name: "Public meetup", StartsAt: "2030-03-04T15:00:00Z", Location: test.location}
			first, err := client.Publish(t.Context(), input)
			if err != nil {
				t.Fatal(err)
			}
			record := read(test.requestID)
			got, exists := record["locations"]
			if test.want == nil {
				if exists {
					t.Fatalf("public record gained locations: %v", record)
				}
			} else if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("locations = %#v, want %#v", got, test.want)
			}
			before := writes()
			retry, err := client.Publish(t.Context(), input)
			if err != nil || retry != first || writes() != before {
				t.Fatalf("publish retry with the same location changed: %+v %+v %v", first, retry, err)
			}
		})
	}
	changed := PublishInput{RequestID: "publish-geo-source-1", Name: "Public meetup", StartsAt: "2030-03-04T15:00:00Z", Location: &calendar.Location{Name: "Other room", Latitude: "47.6", Longitude: "-122.3"}}
	if _, err := client.Publish(t.Context(), changed); err == nil {
		t.Fatal("a retry with another location was accepted")
	}
}

func TestPublishRejectsMalformedLocation(t *testing.T) {
	client, _, writes := publishServer(t)
	for _, location := range []calendar.Location{
		{},
		{Name: "Hall", Latitude: "1"},
		{Name: "Hall", Latitude: "91", Longitude: "1"},
		{Name: "Hall", Source: "urn:atgeo:synthetic:node:42"},
		{Name: "Hall\nRoom"},
		// A name alone has no public shape, so it is refused, not dropped.
		{Name: "Somewhere typed"},
	} {
		input := PublishInput{RequestID: "publish-bad-location-1", Name: "Public meetup", StartsAt: "2030-03-04T15:00:00Z", Location: &location}
		if _, err := client.Publish(t.Context(), input); err == nil || writes() != 0 {
			t.Fatalf("published a malformed location %+v: %v", location, err)
		}
	}
}
