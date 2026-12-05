package calendar

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// ErrInvalidLocation means that a location does not have the exact shape that
// Space events and public events accept.
var ErrInvalidLocation = errors.New("calendar: invalid location")

const (
	maxLocationName   = 500
	maxLocationSource = 300
	atgeoPlaceNSID    = "org.atgeo.place"
)

var (
	coordinatePattern  = regexp.MustCompile(`^-?\d{1,3}(\.\d{1,12})?$`)
	atgeoSourcePattern = regexp.MustCompile(`^urn:atgeo:[A-Za-z0-9._-]+:[A-Za-z0-9._-]+:\S+$`)
)

// Location is one optional place for an event. Name is required. Latitude and
// longitude are decimal strings and are both present or both absent. Source
// names the ATGeo place that gave the coordinates, so it needs coordinates.
// The caller trims the name; Host rejects a name with surrounding space.
type Location struct {
	Name      string `json:"name"`
	Latitude  string `json:"latitude,omitempty"`
	Longitude string `json:"longitude,omitempty"`
	Source    string `json:"source,omitempty"`
}

// ParseLocation checks a decoded JSON value. Unknown keys and values that are
// not strings are rejected.
func ParseLocation(value any) (Location, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return Location{}, ErrInvalidLocation
	}
	var location Location
	for key, raw := range object {
		text, ok := raw.(string)
		if !ok {
			return Location{}, ErrInvalidLocation
		}
		switch key {
		case "name":
			location.Name = text
		case "latitude":
			location.Latitude = text
		case "longitude":
			location.Longitude = text
		case "source":
			location.Source = text
		default:
			return Location{}, ErrInvalidLocation
		}
	}
	// An empty optional string is not the same as an absent key.
	for _, key := range []string{"name", "latitude", "longitude", "source"} {
		if raw, exists := object[key]; exists && raw == "" {
			return Location{}, ErrInvalidLocation
		}
	}
	if _, exists := object["name"]; !exists || !location.Valid() {
		return Location{}, ErrInvalidLocation
	}
	return location, nil
}

// UnmarshalJSON accepts only the exact location shape.
func (l *Location) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return ErrInvalidLocation
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalidLocation
	}
	location, err := ParseLocation(value)
	if err != nil {
		return err
	}
	*l = location
	return nil
}

// Valid reports whether the location has a usable name, matching coordinates,
// and a source only when coordinates exist.
func (l Location) Valid() bool {
	if !validLocationName(l.Name) {
		return false
	}
	if (l.Latitude == "") != (l.Longitude == "") {
		return false
	}
	if l.Latitude != "" && (!validCoordinate(l.Latitude, 90) || !validCoordinate(l.Longitude, 180)) {
		return false
	}
	if l.Source != "" && (l.Latitude == "" || !validLocationSource(l.Source)) {
		return false
	}
	return true
}

// HasCoordinates reports whether the location has latitude and longitude.
func (l Location) HasCoordinates() bool {
	return l.Latitude != "" && l.Longitude != ""
}

// Record returns the stored record shape, with absent fields left out.
func (l Location) Record() map[string]any {
	record := map[string]any{"name": l.Name}
	if l.Latitude != "" {
		record["latitude"] = l.Latitude
	}
	if l.Longitude != "" {
		record["longitude"] = l.Longitude
	}
	if l.Source != "" {
		record["source"] = l.Source
	}
	return record
}

func validLocationName(name string) bool {
	if name == "" || name != strings.TrimFunc(name, locationSpace) || len(utf16.Encode([]rune(name))) > maxLocationName {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || bidiControl(r) })
}

// bidiControl matches the embedding, override and isolate characters, which
// can make a name show in a different order than it is stored. Other format
// characters, such as the zero-width joiner, are part of ordinary names.
func bidiControl(r rune) bool {
	return r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

// locationSpace matches the white space that JavaScript trim() and \s use, so
// browser and Host checks agree.
func locationSpace(r rune) bool {
	return unicode.IsSpace(r) || r == '\uFEFF'
}

func validCoordinate(value string, limit float64) bool {
	if !coordinatePattern.MatchString(value) {
		return false
	}
	number, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return false
	}
	if number < 0 {
		number = -number
	}
	return number <= limit
}

// validLocationSource allows only visible ASCII. Clients show the source as a
// link, so white space, control and invisible format characters are refused.
// The Inbox bridge applies the same rule to Host responses.
func validLocationSource(source string) bool {
	if len(source) > maxLocationSource || strings.ContainsFunc(source, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return false
	}
	if atgeoSourcePattern.MatchString(source) {
		return true
	}
	if strings.ContainsAny(source, "?#") {
		return false
	}
	uri, err := syntax.ParseATURI(source)
	// A DID names the record holder for good. A handle can later belong to
	// someone else, so it is not accepted.
	if err != nil || !uri.Authority().IsDID() || uri.String() != uri.Normalize().String() || uri.Collection().String() != atgeoPlaceNSID {
		return false
	}
	_, err = syntax.ParseRecordKey(uri.RecordKey().String())
	return err == nil
}
