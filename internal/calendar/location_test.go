package calendar

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const syntheticPlaceURI = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/org.atgeo.place/3m3z2a2b3c4d5"

func TestLocationAcceptsTheContractShapes(t *testing.T) {
	for _, value := range []map[string]any{
		{"name": "Synthetic Hall"},
		{"name": "Synthetic Hall", "latitude": "47.6", "longitude": "-122.3"},
		{"name": "Synthetic Hall", "latitude": "-90", "longitude": "180"},
		{"name": "Synthetic Hall", "latitude": "90.000000000000", "longitude": "-180.000000000000"},
		{"name": "Synthetic Hall", "latitude": "0", "longitude": "0", "source": "urn:atgeo:synthetic-osm:node:12345"},
		{"name": "Synthetic Hall", "latitude": "1.5", "longitude": "2.5", "source": syntheticPlaceURI},
		{"name": "Café ☃ " + strings.Repeat("x", 490)},
	} {
		location, err := ParseLocation(value)
		if err != nil {
			t.Fatalf("rejected %v: %v", value, err)
		}
		if !reflect.DeepEqual(location.Record(), value) {
			t.Fatalf("record changed shape: %v -> %v", value, location.Record())
		}
		encoded, _ := json.Marshal(value)
		var decoded Location
		if err := json.Unmarshal(encoded, &decoded); err != nil || decoded != location {
			t.Fatalf("JSON decode changed %s: %+v %v", encoded, decoded, err)
		}
	}
}

func TestLocationRejectsMalformedShapes(t *testing.T) {
	for name, value := range map[string]any{
		"not an object":           "Synthetic Hall",
		"null":                    nil,
		"missing name":            map[string]any{"latitude": "1", "longitude": "1"},
		"extra key":               map[string]any{"name": "Hall", "address": "Somewhere"},
		"empty name":              map[string]any{"name": ""},
		"blank name":              map[string]any{"name": "   "},
		"untrimmed name":          map[string]any{"name": " Hall"},
		"name too long":           map[string]any{"name": strings.Repeat("x", 501)},
		"name too long utf16":     map[string]any{"name": strings.Repeat("😀", 251)},
		"name line feed":          map[string]any{"name": "Hall\nRoom"},
		"name carriage return":    map[string]any{"name": "Hall\rRoom"},
		"name tab":                map[string]any{"name": "Hall\tRoom"},
		"name nul":                map[string]any{"name": "Hall\x00"},
		"name C1":                 map[string]any{"name": "Hall\u0085Room"},
		"name delete":             map[string]any{"name": "Hall\x7fRoom"},
		"name number":             map[string]any{"name": json.Number("1")},
		"latitude alone":          map[string]any{"name": "Hall", "latitude": "1"},
		"longitude alone":         map[string]any{"name": "Hall", "longitude": "1"},
		"latitude number":         map[string]any{"name": "Hall", "latitude": json.Number("1"), "longitude": "1"},
		"latitude empty":          map[string]any{"name": "Hall", "latitude": "", "longitude": "1"},
		"latitude too far":        map[string]any{"name": "Hall", "latitude": "90.000000000001", "longitude": "1"},
		"longitude too far":       map[string]any{"name": "Hall", "latitude": "1", "longitude": "-180.5"},
		"latitude four digits":    map[string]any{"name": "Hall", "latitude": "0001", "longitude": "1"},
		"latitude plus sign":      map[string]any{"name": "Hall", "latitude": "+1", "longitude": "1"},
		"latitude exponent":       map[string]any{"name": "Hall", "latitude": "1e1", "longitude": "1"},
		"latitude trailing dot":   map[string]any{"name": "Hall", "latitude": "1.", "longitude": "1"},
		"latitude 13 decimals":    map[string]any{"name": "Hall", "latitude": "1.0000000000001", "longitude": "1"},
		"latitude space":          map[string]any{"name": "Hall", "latitude": " 1", "longitude": "1"},
		"latitude not a number":   map[string]any{"name": "Hall", "latitude": "NaN", "longitude": "1"},
		"source alone":            map[string]any{"name": "Hall", "source": "urn:atgeo:osm:node:1"},
		"source wrong scheme":     map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "https://example.test/place/1"},
		"source short urn":        map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node"},
		"source urn space":        map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:1 2"},
		"source urn control":      map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:1\x0b"},
		"source urn bidi":         map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:1\u202e2"},
		"source urn zero width":   map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:1\u200b2"},
		"source handle authority": map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "at://places.example.test/org.atgeo.place/abc"},
		"name bidi override":      map[string]any{"name": "Office\u202emoc"},
		"name bidi isolate":       map[string]any{"name": "Office\u2066x"},
		"source urn non-ASCII":    map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:caf\u00e9"},
		"source too long":         map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:" + strings.Repeat("1", 282)},
		"source other record":     map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/community.lexicon.calendar.event/3m3z2a2b3c4d5"},
		"source no record key":    map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/org.atgeo.place"},
		"source fragment":         map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": syntheticPlaceURI + "#/name"},
		"source empty":            map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": ""},
		"source number":           map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": json.Number("1")},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseLocation(value); err == nil {
				t.Fatalf("accepted %#v", value)
			}
		})
	}
	// The maximum source length is accepted, one more is not.
	longest := "urn:atgeo:osm:node:" + strings.Repeat("1", 281)
	if _, err := ParseLocation(map[string]any{"name": "Hall", "latitude": "1", "longitude": "1", "source": longest}); err != nil || len(longest) != 300 {
		t.Fatalf("rejected a %d character source: %v", len(longest), err)
	}
}

func TestLocationJSONDecodingUsesTheExactShape(t *testing.T) {
	for _, body := range []string{
		`{"name":"Hall","address":"Somewhere"}`,
		`{"name":"Hall","latitude":1,"longitude":2}`,
		`{"name":"Hall","latitude":"1"}`,
		`{"name":"Hall","latitude":"","longitude":""}`,
		`{"name":""}`,
		`"Hall"`,
		`[]`,
	} {
		var location Location
		if err := json.Unmarshal([]byte(body), &location); err == nil {
			t.Fatalf("decoded %s as %+v", body, location)
		}
	}
}

func TestLocationTreatsJavaScriptWhiteSpaceAsSpace(t *testing.T) {
	for _, value := range []map[string]any{
		{"name": "\uFEFFHall"},
		{"name": "Hall\u00a0"},
		{"name": "Hall\u2028"},
		{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:1\u00a02"},
		{"name": "Hall", "latitude": "1", "longitude": "1", "source": "urn:atgeo:osm:node:1\uFEFF"},
	} {
		if _, err := ParseLocation(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	if _, err := ParseLocation(map[string]any{"name": "Hall\u00a0Room"}); err != nil {
		t.Fatal("rejected inner white space", err)
	}
}
