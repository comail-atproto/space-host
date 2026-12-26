package contracts

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

func TestLexiconsAreValidAndIDsMatchPaths(t *testing.T) {
	root := filepath.Join("..", "..", "lexicons", "email", "atmos")
	want := map[string]string{
		"message.json":               "email.atmos.message",
		"messageState.json":          "email.atmos.messageState",
		"messageStateRevision.json":  "email.atmos.messageStateRevision",
		"messageStateOperation.json": "email.atmos.messageStateOperation",
		"folder.json":                "email.atmos.folder",
		"folderRevision.json":        "email.atmos.folderRevision",
		"folderOperation.json":       "email.atmos.folderOperation",
		"blobChunk.json":             "email.atmos.blobChunk",
		"blobManifest.json":          "email.atmos.blobManifest",
		"blobIndex.json":             "email.atmos.blobIndex",
	}
	for name, wantID := range want {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Lexicon int                        `json:"lexicon"`
			ID      string                     `json:"id"`
			Defs    map[string]json.RawMessage `json:"defs"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if doc.Lexicon != 1 || doc.ID != wantID || len(doc.Defs["main"]) == 0 {
			t.Fatalf("%s: lexicon=%d id=%q main=%t", name, doc.Lexicon, doc.ID, len(doc.Defs["main"]) > 0)
		}
	}
}

func TestMailboxSpaceV3ContractIsExactAppendOnlyAuthority(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "contracts", "mailbox-space-v3.json"))
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		SpaceType               string   `json:"spaceType"`
		Version                 int      `json:"version"`
		AuthorityModel          string   `json:"authorityModel"`
		RequiredWriteValidation bool     `json:"requiredWriteValidation"`
		WriterActions           []string `json:"writerActions"`
		Collections             []struct {
			NSID      string `json:"nsid"`
			Authority string `json:"authority"`
		} `json:"collections"`
		Recovery struct {
			SourceAuthentication []string `json:"sourceAuthentication"`
			BlobRead             string   `json:"blobRead"`
			RequiresStableState  bool     `json:"requiresStableState"`
			OfflineCARAuthority  bool     `json:"offlineCarIsAuthority"`
		} `json:"recovery"`
	}
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatal(err)
	}
	wantCollections := []string{
		"email.atmos.message",
		"email.atmos.messageStateRevision",
		"email.atmos.messageStateOperation",
		"email.atmos.folderRevision",
		"email.atmos.folderOperation",
	}
	if contract.SpaceType != "email.atmos.mailbox" || contract.Version != 3 ||
		contract.AuthorityModel != "append-only" || !contract.RequiredWriteValidation ||
		len(contract.WriterActions) != 1 || contract.WriterActions[0] != "create" ||
		len(contract.Collections) != len(wantCollections) {
		t.Fatalf("mailbox v3 contract widened or drifted: %#v", contract)
	}
	for index, want := range wantCollections {
		if contract.Collections[index].NSID != want || contract.Collections[index].Authority != "immutable-create-only" {
			t.Fatalf("mailbox v3 collection %d = %#v, want %q create-only", index, contract.Collections[index], want)
		}
	}
	if strings.Join(contract.Recovery.SourceAuthentication, ",") != "getLatestCommit,getRepo,getLatestCommit" ||
		contract.Recovery.BlobRead != "getBlob" || !contract.Recovery.RequiresStableState || contract.Recovery.OfflineCARAuthority {
		t.Fatalf("mailbox v3 recovery boundary drifted: %#v", contract.Recovery)
	}
}

// Stored mailboxes and provider certificates name this exact schema set.
func TestMailboxSchemaSetMatchesThePinnedHash(t *testing.T) {
	var bundle strings.Builder
	for _, name := range []string{"message", "messageStateRevision", "messageStateOperation", "folderRevision", "folderOperation"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "lexicons", "email", "atmos", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&bundle, "email.atmos.%s=%x\n", name, sha256.Sum256(data))
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(bundle.String()))); got != officialspaces.PinnedSchemaSetSHA256 {
		t.Fatalf("mailbox schema set SHA-256 = %s, want %s", got, officialspaces.PinnedSchemaSetSHA256)
	}
}
