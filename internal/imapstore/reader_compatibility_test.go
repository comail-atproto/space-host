package imapstore

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"

	"github.com/comail-atproto/space-host/internal/imapuid"
)

// A current OAuth grant does not establish that every registered mailbox reader
// understands the new subscription records. Unknown compatibility must not write.
func TestSubscriptionWriteRefusesUnknownReaderCompatibility(t *testing.T) {
	for _, subscribed := range []bool{true, false} {
		t.Run(map[bool]string{true: "subscribe", false: "unsubscribe"}[subscribed], func(t *testing.T) {
			credentials := &testCredentials{t: t}
			store := newTestStore(t, credentials)
			record, err := imapuid.NewSubscriptionRecord(actor, 1, "reader-compatibility-check", "Projects", subscribed)
			if err != nil {
				t.Fatal(err)
			}
			writeErr := store.CreateOnly(t.Context(), record)
			if credentials.borrowed != 0 {
				t.Fatalf("subscription write borrowed %d writer(s) without reader compatibility evidence; result=%v", credentials.borrowed, writeErr)
			}
			if writeErr == nil {
				t.Fatal("subscription write accepted unknown reader compatibility")
			}
		})
	}
}

func TestFolderGenerationWriteRefusesUnknownReaderCompatibility(t *testing.T) {
	operationID, err := mailboxstate.CustomFolderGenerationOperationID("Projects", 2)
	if err != nil {
		t.Fatal(err)
	}
	revision := mailboxstate.FolderRevisionRecord{Type: mailboxstate.FolderRevisionCollection, FolderID: folder, OperationID: operationID, Parents: []string{}, Revision: 1, Name: "Projects", CreatedAt: "2026-11-15T12:00:00Z"}
	revisionKey, err := mailboxstate.FolderRevisionRKey(actor, revision)
	if err != nil {
		t.Fatal(err)
	}
	claimKey, err := mailboxstate.FolderOperationClaimRKey(actor, folder, operationID)
	if err != nil {
		t.Fatal(err)
	}
	claim := mailboxstate.FolderOperationClaimRecord{Type: mailboxstate.FolderOperationCollection, FolderID: folder, OperationID: operationID, RevisionRKey: revisionKey}
	for _, test := range []struct {
		collection, key string
		value           any
	}{
		{mailboxstate.FolderRevisionCollection, revisionKey, revision},
		{mailboxstate.FolderOperationCollection, claimKey, claim},
	} {
		t.Run(test.collection, func(t *testing.T) {
			encoded, err := json.Marshal(test.value)
			if err != nil {
				t.Fatal(err)
			}
			if err := mailboxstate.ValidateOfficialCreate(actor, test.collection, test.key, encoded); err != nil {
				t.Fatalf("valid stored record must remain schema-compatible: %v", err)
			}
			credentials := &testCredentials{t: t}
			store := newTestStore(t, credentials)
			_, err = store.client.CreateBatch(t.Context(), []officialspaces.Create{{Collection: test.collection, RKey: test.key, Value: encoded}})
			if !errors.Is(err, officialspaces.ErrReaderCompatibilityRequired) || credentials.borrowed != 0 {
				t.Fatalf("folder generation borrowed %d writer(s); result=%v", credentials.borrowed, err)
			}
		})
	}
}
