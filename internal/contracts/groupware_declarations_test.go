package contracts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/settings"
)

func TestPersonalSpaceDeclarationsMatchTheirExactRecordGrants(t *testing.T) {
	for _, tc := range []struct {
		namespace   string
		collections []string
	}{
		{contacts.SpaceType, []string{contacts.ContactCollection, contacts.OperationCollection}},
		{settings.SpaceType, []string{settings.Collection}},
		{fileauthority.PersonalSpaceType, []string{fileauthority.FileCollection, fileauthority.TombstoneCollection, fileauthority.ChunkCollection, fileauthority.ManifestCollection}},
	} {
		data, err := os.ReadFile(filepath.Join("../../lexicons/email/atmos", tc.namespace[len("email.atmos."):]+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var declaration struct {
			Lexicon int    `json:"lexicon"`
			ID      string `json:"id"`
			Defs    struct {
				Main struct {
					Type, Key, Title string
					Collections      []string
				} `json:"main"`
			} `json:"defs"`
		}
		if json.Unmarshal(data, &declaration) != nil || declaration.Lexicon != 1 || declaration.ID != tc.namespace || declaration.Defs.Main.Type != "space" || declaration.Defs.Main.Key != "any" || declaration.Defs.Main.Title == "" || !reflect.DeepEqual(declaration.Defs.Main.Collections, tc.collections) {
			t.Fatal("personal declaration diverged from grant", tc.namespace)
		}
	}
}
