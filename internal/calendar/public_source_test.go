package calendar

import (
	"strings"
	"testing"
)

func TestPublicSourceAllowsAnyValidRecordKey(t *testing.T) {
	did := "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	collection := "/community.lexicon.calendar.event/"
	cid := "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name string
		uri  string
		want bool
	}{
		{"readable key", "at://" + did + collection + "ats26-commons", true},
		{"time key", "at://" + did + collection + "3m3z2a2b3c4d5", true},
		{"full key alphabet", "at://" + did + collection + "a.B_c~d:e-f0", true},
		{"missing key", "at://" + did + "/community.lexicon.calendar.event", false},
		{"empty key", "at://" + did + collection, false},
		{"dot key", "at://" + did + collection + ".", false},
		{"dot dot key", "at://" + did + collection + "..", false},
		{"slash key", "at://" + did + collection + "a/b", false},
		{"space key", "at://" + did + collection + "a b", false},
		{"long key", "at://" + did + collection + strings.Repeat("a", 513), false},
		{"query", "at://" + did + collection + "key?version=1", false},
		{"fragment", "at://" + did + collection + "key#part", false},
		{"wrong collection", "at://" + did + "/community.lexicon.calendar.rsvp/ats26-commons", false},
		{"handle authority", "at://example.test" + collection + "ats26-commons", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (PublicSource{URI: tc.uri, CID: cid}).Valid(); got != tc.want {
				t.Fatalf("PublicSource(%q).Valid()=%t want %t", tc.uri, got, tc.want)
			}
		})
	}
}
