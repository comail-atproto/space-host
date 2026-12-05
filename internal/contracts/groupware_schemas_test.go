package contracts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContactsAndFilesCollectionsHaveRecordSchemas(t *testing.T) {
	root := filepath.Join("..", "..", "lexicons", "email", "atmos")
	records := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".json") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc struct {
			ID   string `json:"id"`
			Defs struct {
				Main struct {
					Type string `json:"type"`
				} `json:"main"`
			} `json:"defs"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		if strings.HasPrefix(doc.ID, "email.atmos.contacts.") || strings.HasPrefix(doc.ID, "email.atmos.filePersonal.") {
			if doc.Defs.Main.Type != "record" {
				t.Errorf("%s is not a record schema", doc.ID)
			}
			if records[doc.ID] {
				t.Errorf("duplicate record schema %s", doc.ID)
			}
			records[doc.ID] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"contacts", "filePersonal"} {
		raw, err := os.ReadFile(filepath.Join(root, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Defs struct {
				Main struct {
					Collections []string `json:"collections"`
				} `json:"main"`
			} `json:"defs"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Defs.Main.Collections) == 0 {
			t.Fatalf("Space %s has no collections", name)
		}
		for _, collection := range doc.Defs.Main.Collections {
			if !records[collection] {
				t.Errorf("Space %s references a missing record schema %s", name, collection)
			}
			delete(records, collection)
		}
	}
	if len(records) != 0 {
		t.Fatalf("record schemas not declared by their Spaces: %v", records)
	}
}
