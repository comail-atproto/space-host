package communitycalendar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The expected CIDs were independently produced with Indigo's atdata.MarshalCBOR
// and go-cid. Keep the source hashes and these goldens independent of this encoder.
func TestRecordCIDMatchesSchemaGoldens(t *testing.T) {
	cases := []struct{ file, sha256, cid string }{
		{"folderOperation.json", "7c2e1a4c144c1c114b627c815d88cf95306240561a748bb5b0aa589582b8986b", "bafyreiabivflpg5swt7f5v5qukfeernyson7tncq3gxvbnqd55yick4xze"},
		{"folderRevision.json", "7b04352914ab168d69f54b0656b741e50c07287f3d9c3bac20a911407afbd136", "bafyreifzujaj3djlsmbyoje2zzxt754rwm4ekui3ofa2kz7a2yvsjf2x5a"},
		{"message.json", "dfec09b66d2b64b856bf24f9165f4f1a3b0b6912589f955e5266d2ad632eafbd", "bafyreiguinrge6zms5bm5gaucrersrmyzf4igijirc2xsak7e7uswefeya"},
		{"messageStateOperation.json", "948692ffdcaf7775bbc3a4d45b011942ad30e1ce137506a56dc039e1a1ee815e", "bafyreicwl4bht3pteoysck3bg47ovlnifbrnkmxwlko4rrcd2tjcrq5jgm"},
		{"messageStateRevision.json", "24e5e48598bd32cba97240b19c09c3576a43a62a13592f77ada55df06ebe17f8", "bafyreieiwyenqh7p7o3kgtevmkpanoofotlrexpvs7ohrgvs6rmoeugqtu"},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "lexicons", "email", "atmos", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != tc.sha256 {
				t.Fatal("schema source hash changed")
			}
			var value map[string]any
			if err := json.Unmarshal(raw, &value); err != nil {
				t.Fatal(err)
			}
			value["$type"] = "com.atproto.lexicon.schema"
			got, err := exactRecordCID(value)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.cid {
				t.Fatalf("CID = %q, want %q", got, tc.cid)
			}
		})
	}
}
