package officialspaces

import (
	"encoding/json"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"testing"
)

func TestZeroSizeBlobRoundTripsWithoutBecomingLegacy(t *testing.T) {
	const raw = `{"$type":"blob","ref":{"$link":"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"},"mimeType":"application/octet-stream","size":0}`
	var blob lexutil.LexBlob
	if err := json.Unmarshal([]byte(raw), &blob); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(blob)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Type string `json:"$type"`
		Size *int64 `json:"size"`
	}
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != "blob" || got.Size == nil || *got.Size != 0 {
		t.Fatalf("zero-byte blob changed to legacy encoding: %s", encoded)
	}
}
