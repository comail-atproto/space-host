package imapstore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/imapuid"
	"github.com/comail-atproto/space-host/internal/mailboxstate"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

const actor = "did:plc:rfwhywgeym2ek7ioeyxkvsn6"
const folder = "folder-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func TestStoreCreatesOnlyIdentityRecordsAndReportsSlotConflicts(t *testing.T) {
	credentials := &testCredentials{t: t}
	store := newTestStore(t, credentials)
	record, err := imapuid.NewFolderRecord(actor, folder, 1)
	if err != nil {
		t.Fatal(err)
	}
	err = store.CreateOnly(t.Context(), record)
	if !errors.Is(err, imapuid.ErrCreateConflict) || !errors.Is(err, repository.ErrExists) {
		t.Fatalf("create conflict lost its identity: %v", err)
	}
	if credentials.borrowed != 1 {
		t.Fatalf("writer loans=%d", credentials.borrowed)
	}
}

func TestStoreRejectsInvalidIdentityBeforeBorrowingCredentials(t *testing.T) {
	credentials := &testCredentials{t: t}
	store := newTestStore(t, credentials)
	record, err := imapuid.NewFolderRecord(actor, folder, 1)
	if err != nil {
		t.Fatal(err)
	}
	record.RKey = "wrong-slot"
	if err := store.CreateOnly(t.Context(), record); !errors.Is(err, imapuid.ErrInvalidRecord) {
		t.Fatalf("invalid record: %v", err)
	}
	if err := store.CreateOnly(t.Context()); !errors.Is(err, imapuid.ErrInvalidRecord) {
		t.Fatalf("empty batch: %v", err)
	}
	if credentials.borrowed != 0 {
		t.Fatal("invalid input borrowed member credentials")
	}
}

func TestStoreCannotCreateIdentityWithAnOlderMailboxGrant(t *testing.T) {
	credentials := &testCredentials{t: t, denyIdentities: true}
	store := newTestStore(t, credentials)
	record, err := imapuid.NewFolderRecord(actor, folder, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateOnly(t.Context(), record); !errors.Is(err, ErrIMAPGrantMissing) {
		t.Fatalf("older grant reached the writer: %v", err)
	}
	if credentials.borrowed != 0 {
		t.Fatal("older grant borrowed a writer")
	}
}

func TestStoreCannotReadSubscriptionsWithAnOlderMailboxGrant(t *testing.T) {
	credentials := &testCredentials{t: t, denyIdentities: true}
	store := newTestStore(t, credentials)
	if _, err := store.Subscriptions(t.Context()); !errors.Is(err, ErrIMAPGrantMissing) {
		t.Fatalf("older grant read subscriptions: %v", err)
	}
	if credentials.borrowed != 0 {
		t.Fatal("older grant borrowed member credentials")
	}
}

func newTestStore(t *testing.T, credentials *testCredentials) *Store {
	t.Helper()
	client, err := officialspaces.New(officialspaces.Config{
		Origin: "https://spaces.example", SpaceAuthorityDID: actor, RepoDID: actor,
		SpaceKey: "primary", Epoch: officialspaces.PinnedEpoch,
		ApplicationRecordValidator: mailboxstate.ValidateOfficialCreate,
	}, credentials, credentials)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(client)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

type testCredentials struct {
	t              *testing.T
	borrowed       int
	denyIdentities bool
}

func (source *testCredentials) IMAPCollectionsGranted(context.Context, officialspaces.Target) (bool, error) {
	return !source.denyIdentities, nil
}

func (source *testCredentials) AcquireWriter(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	source.borrowed++
	return source, nil
}

func (source *testCredentials) AcquireReader(context.Context, officialspaces.Target) (officialspaces.ScopedDoer, error) {
	source.t.Fatal("write validation unexpectedly opened a reader")
	return nil, errors.New("unexpected read")
}

func (source *testCredentials) Close() {}

func (source *testCredentials) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	var input struct {
		Space, Repo string
		Writes      []struct {
			Type       string `json:"$type"`
			Collection string
		}
	}
	if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
		source.t.Fatal(err)
	}
	if endpoint != "com.atproto.space.applyWrites" || input.Repo != actor ||
		input.Space != "at:space/"+actor+"/email.atmos.mailbox/primary" || len(input.Writes) != 1 ||
		input.Writes[0].Type != endpoint+"#create" || input.Writes[0].Collection != imapuid.Collection {
		source.t.Fatalf("unexpected identity write: %+v", input)
	}
	return &http.Response{StatusCode: http.StatusConflict, Request: request,
		Body: io.NopCloser(strings.NewReader(`{"error":"RecordAlreadyExists"}`))}, nil
}
