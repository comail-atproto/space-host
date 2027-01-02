package contactstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const contactTestActor = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

func TestContactHistoryCreateUpdateRetryAndTombstone(t *testing.T) {
	target := contactTarget(contactTestActor)
	state, err := recoverRecords(target, nil, contactTestActor)
	if err != nil {
		t.Fatal(err)
	}

	contactID := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	create := ContactRequest{RequestID: "contact-request-create-0001", BaseState: state.Revision(), Operation: CreateContact,
		ContactID: contactID, Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + contactID + `","name":{"components":[{"kind":"given","value":"Ada"}]}}`)}
	creates, err := state.Prepare(contactTestActor, create, time.Unix(1_800_000_000, 0))
	if err != nil || len(creates) != 2 {
		t.Fatalf("prepare create: records=%d err=%v", len(creates), err)
	}
	created := recoverApplied(t, state, creates)
	contact, ok := created.Get(contactID)
	if !ok || contact.Deleted || contact.ID != contactID {
		t.Fatalf("created contact = %#v, ok=%v", contact, ok)
	}
	if _, err := created.Prepare(contactTestActor, create, time.Unix(1_800_000_001, 0)); err != nil {
		t.Fatalf("exact retry should reproduce accepted records: %v", err)
	} else if retry, _ := created.Prepare(contactTestActor, create, time.Unix(1_800_000_001, 0)); !sameCreates(creates, retry) {
		t.Fatal("exact retry changed record bytes")
	}
	changedRetry := create
	changedRetry.Card = json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + contactID + `","name":{"components":[{"kind":"given","value":"Grace"}]}}`)
	if _, err := created.Prepare(contactTestActor, changedRetry, time.Now()); !errors.Is(err, ErrIdentity) {
		t.Fatalf("changed retry error = %v", err)
	}

	update := ContactRequest{RequestID: "contact-request-update-0001", BaseState: created.Revision(), Operation: UpdateContact,
		ContactID: contactID, Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + contactID + `","name":{"components":[{"kind":"given","value":"Grace"}]}}`)}
	updates, err := created.Prepare(contactTestActor, update, time.Unix(1_800_000_002, 0))
	if err != nil {
		t.Fatalf("prepare update: %v", err)
	}
	updated := recoverApplied(t, created, updates)
	contact, ok = updated.Get(contactID)
	if !ok || contact.Deleted || !json.Valid(contact.Card) || !strings.Contains(string(contact.Card), "Grace") {
		t.Fatalf("updated contact = %#v, ok=%v", contact, ok)
	}

	delete := ContactRequest{RequestID: "contact-request-delete-0001", BaseState: updated.Revision(), Operation: DeleteContact, ContactID: contactID}
	deletes, err := updated.Prepare(contactTestActor, delete, time.Unix(1_800_000_003, 0))
	if err != nil {
		t.Fatalf("prepare delete: %v", err)
	}
	deleted := recoverApplied(t, updated, deletes)
	contact, ok = deleted.Get(contactID)
	if !ok || !contact.Deleted || len(contact.Card) != 0 {
		t.Fatalf("tombstone = %#v, ok=%v", contact, ok)
	}
	for _, accepted := range []struct {
		request ContactRequest
		records []officialspaces.Create
	}{{create, creates}, {update, updates}, {delete, deletes}} {
		retry, err := deleted.Prepare(contactTestActor, accepted.request, time.Now())
		if err != nil || !sameCreates(accepted.records, retry) {
			t.Fatalf("retry after deletion did not prove the original acceptance: %v", err)
		}
	}
	if _, err := deleted.Prepare(contactTestActor, changedRetry, time.Now()); !errors.Is(err, ErrIdentity) {
		t.Fatalf("changed retry after deletion error = %v", err)
	}
	resurrect := update
	resurrect.RequestID = "contact-request-resurrect-0001"
	resurrect.BaseState = deleted.Revision()
	if _, err := deleted.Prepare(contactTestActor, resurrect, time.Now()); !errors.Is(err, ErrTombstone) {
		t.Fatalf("tombstoned contact was resurrectable: %v", err)
	}
}

func TestContactHistoryRejectsStaleBaseAndForeignActor(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	first := requestCreate("contact-request-stale-0001", state.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada")
	creates, err := state.Prepare(contactTestActor, first, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	updated := recoverApplied(t, state, creates)
	stale := requestCreate("contact-request-stale-0002", state.Revision(), "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", "Grace")
	if _, err := updated.Prepare(contactTestActor, stale, time.Now()); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale state error = %v", err)
	}
	if _, err := updated.Prepare("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", requestCreate("contact-request-foreign-0001", updated.Revision(), "urn:uuid:29d318a6-9e4a-4a85-a67c-f4ee15ef9a04", "Lin"), time.Now()); !errors.Is(err, ErrAccess) {
		t.Fatalf("foreign actor error = %v", err)
	}
}

func TestContactRecoveryKeepsForkedBooksReadableAndMergesOnNextWrite(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	left, err := state.Prepare(contactTestActor, requestCreate("contact-request-branch-0001", state.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada"), time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	right, err := state.Prepare(contactTestActor, requestCreate("contact-request-branch-0002", state.Revision(), "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", "Grace"), time.Unix(1_800_000_001, 0))
	if err != nil {
		t.Fatal(err)
	}
	branch := append(toRecords(left), toRecords(right)...)
	target := contactTarget(contactTestActor)
	recovered, err := recoverRecords(target, branch, contactTestActor)
	if err != nil {
		t.Fatalf("concurrent histories error = %v", err)
	}
	if len(recovered.List()) != 2 {
		t.Fatalf("forked book lost contacts: %#v", recovered.List())
	}
	merge, err := recovered.Prepare(contactTestActor, requestCreate("contact-request-branch-merge-0001", recovered.Revision(), "urn:uuid:29d318a6-9e4a-4a85-a67c-f4ee15ef9a04", "Lin"), time.Unix(1_800_000_002, 0))
	if err != nil {
		t.Fatalf("merge forked histories: %v", err)
	}
	joined := recoverApplied(t, recovered, merge)
	if len(joined.List()) != 3 {
		t.Fatalf("merged book lost contacts: %#v", joined.List())
	}

	if _, err := recoverRecords(target, append(branch, toRecords(merge)...), contactTestActor); err != nil {
		t.Fatalf("merged history did not recover: %v", err)
	}
	wrongSpace := target
	wrongSpace.SpaceURI = "at://" + contactTestActor + "/space/" + contacts.SpaceType + "/other"
	if _, err := recoverRecords(wrongSpace, toRecords(left), contactTestActor); !errors.Is(err, ErrAccess) {
		t.Fatalf("wrong configured Space error = %v", err)
	}
}

func TestContactRecoveryKeepsConcurrentCreatesForOneContactReadable(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	contactID := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	left := mustPrepare(t, state, requestCreate("contact-request-race-create-left", state.Revision(), contactID, "Ada"))
	right := mustPrepare(t, state, requestCreate("contact-request-race-create-right", state.Revision(), contactID, "Grace"))
	winnerName := "Ada"
	if revisionID(t, right) < revisionID(t, left) {
		winnerName = "Grace"
	}
	for _, operations := range [][][]officialspaces.Create{{left, right}, {right, left}} {
		records := []officialspaces.SourceAuthenticatedRecord{}
		for _, creates := range operations {
			records = append(records, toRecords(creates)...)
		}
		recovered, err := recoverRecords(state.target, records, contactTestActor)
		if err != nil {
			t.Fatalf("concurrent create recovery failed: %v", err)
		}
		contact, ok := recovered.Get(contactID)
		if !ok || contact.Deleted || !strings.Contains(string(contact.Card), winnerName) {
			t.Fatalf("concurrent create projection = %#v, ok=%v", contact, ok)
		}
		merge := mustPrepare(t, recovered, requestCreate("contact-request-race-create-merge", recovered.Revision(), "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", "Lin"))
		joined := recoverApplied(t, recovered, merge)
		if len(joined.List()) != 2 {
			t.Fatalf("joined concurrent create fork contact count = %d", len(joined.List()))
		}
	}
}

func TestContactRecoveryKeepsConcurrentUpdateAndDeleteReadable(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	contactID := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	created := recoverApplied(t, state, mustPrepare(t, state, requestCreate("contact-request-race-create-0001", state.Revision(), contactID, "Ada")))

	update, delete := concurrentUpdateAndDelete(t, created, contactID)
	for _, operations := range [][][]officialspaces.Create{{update, delete}, {delete, update}} {
		records := append([]officialspaces.SourceAuthenticatedRecord{}, created.inventory...)
		for _, creates := range operations {
			records = append(records, toRecords(creates)...)
		}
		recovered, err := recoverRecords(created.target, records, contactTestActor)
		if err != nil {
			t.Fatalf("concurrent update/delete recovery failed: %v", err)
		}
		contact, ok := recovered.Get(contactID)
		if !ok || !contact.Deleted {
			t.Fatalf("concurrent update/delete did not preserve delete: %#v, ok=%v", contact, ok)
		}
		assertContactForkCanJoin(t, recovered, "contact-request-race-update-delete-merge")
	}
}

func TestContactRecoveryKeepsConcurrentDeletesReadable(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	contactID := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	created := recoverApplied(t, state, mustPrepare(t, state, requestCreate("contact-request-double-delete-create", state.Revision(), contactID, "Ada")))

	left, right := concurrentDeletes(t, created, contactID)
	for _, operations := range [][][]officialspaces.Create{{left, right}, {right, left}} {
		records := append([]officialspaces.SourceAuthenticatedRecord{}, created.inventory...)
		for _, creates := range operations {
			records = append(records, toRecords(creates)...)
		}
		recovered, err := recoverRecords(created.target, records, contactTestActor)
		if err != nil {
			t.Fatalf("concurrent delete recovery failed: %v", err)
		}
		contact, ok := recovered.Get(contactID)
		if !ok || !contact.Deleted {
			t.Fatalf("concurrent deletes did not preserve delete: %#v, ok=%v", contact, ok)
		}
		assertContactForkCanJoin(t, recovered, "contact-request-race-delete-delete-merge")
	}
}

func TestContactRecoveryRejectsCausalResurrection(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	contactID := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	created := recoverApplied(t, state, mustPrepare(t, state, requestCreate("contact-request-causal-create-01", state.Revision(), contactID, "Ada")))
	delete := mustPrepare(t, created, ContactRequest{RequestID: "contact-request-causal-delete-01", BaseState: created.Revision(), Operation: DeleteContact, ContactID: contactID})
	deleted := recoverApplied(t, created, delete)
	update := mustPrepare(t, created, ContactRequest{RequestID: "contact-request-causal-update-01", BaseState: created.Revision(), Operation: UpdateContact, ContactID: contactID,
		Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + contactID + `","name":{"components":[{"kind":"given","value":"Grace"}]}}`)})
	records := append([]officialspaces.SourceAuthenticatedRecord{}, deleted.inventory...)
	records = append(records, toRecords(update)...)
	if !rewriteContactRecordPair(records, "contact-request-causal-update-01", func(revision map[string]any) {
		revision["parents"] = []any{revisionID(t, delete)}
		revision["baseState"] = deleted.Revision()
		revision["height"] = int64(3)
	}) {
		t.Fatal("test history missing causal update pair")
	}
	if _, err := recoverRecords(deleted.target, records, contactTestActor); !errors.Is(err, ErrTombstone) {
		t.Fatalf("causal resurrection recovery error = %v", err)
	}
}

func TestContactRecoveryRejectsCausalDuplicateCreate(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	contactID := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	first := mustPrepare(t, state, requestCreate("contact-request-causal-first-01", state.Revision(), contactID, "Ada"))
	created := recoverApplied(t, state, first)
	duplicate := mustPrepare(t, state, requestCreate("contact-request-causal-duplicate", state.Revision(), contactID, "Grace"))
	records := append([]officialspaces.SourceAuthenticatedRecord{}, created.inventory...)
	records = append(records, toRecords(duplicate)...)
	if !rewriteContactRecordPair(records, "contact-request-causal-duplicate", func(revision map[string]any) {
		revision["parents"] = []any{revisionID(t, first)}
		revision["baseState"] = created.Revision()
		revision["height"] = int64(2)
	}) {
		t.Fatal("test history missing causal duplicate create pair")
	}
	if _, err := recoverRecords(created.target, records, contactTestActor); !errors.Is(err, ErrIdentity) {
		t.Fatalf("causal duplicate create recovery error = %v", err)
	}
}

func TestContactCreateCountsOnlyLiveContacts(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	for i := 0; i < maxContactCount; i++ {
		state.contacts[fmt.Sprintf("urn:uuid:00000000-0000-4000-8000-%012d", i)] = Contact{ID: "deleted", Deleted: true}
	}
	if _, err := state.Prepare(contactTestActor, requestCreate("contact-request-live-limit-0001", state.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada"), time.Now()); err != nil {
		t.Fatalf("deleted contacts consumed the live contact limit: %v", err)
	}
}

func TestContactRejectsLoneSurrogateAndUsesCanonicalCardBytes(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	id := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	bad := ContactRequest{RequestID: "contact-request-surrogate-0001", BaseState: state.Revision(), Operation: CreateContact, ContactID: id,
		Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `","full":"A & B \ud800"}`)}
	if _, err := state.Prepare(contactTestActor, bad, time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("lone surrogate accepted: %v", err)
	}
	good := bad
	good.RequestID = "contact-request-canonical-0001"
	good.Card = json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `","full":"A & B"}`)
	creates, err := state.Prepare(contactTestActor, good, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(creates[0].Value), `\u0026`) {
		t.Fatalf("card used HTML escaping: %s", creates[0].Value)
	}
	if got := revisionID(t, creates); got != "contact-revision-bbb6fd5c7c362b179a4d45a4dc3189a002cd7f939b514d7b3ae19c12a53bbb26" {
		t.Fatalf("canonical contact digest = %s", got)
	}
}

func TestContactPrepareAllowsSixtyFourParents(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	for i := 0; i < 64; i++ {
		id := fmt.Sprintf("contact-revision-%064d", i)
		state.heads = append(state.heads, id)
		state.revisions[id] = map[string]any{"committedAt": "2026-01-01T00:00:00Z"}
	}
	state.height = 1
	if _, err := state.Prepare(contactTestActor, requestCreate("contact-request-sixty-four-parents", state.Revision(), "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", "Grace"), time.Now()); err != nil {
		t.Fatalf("sixty-four-parent merge was rejected: %v", err)
	}
}

func TestContactRecoveryParsesCommitTimesAndChecksParentState(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	first, err := state.Prepare(contactTestActor, requestCreate("contact-request-time-0001", state.Revision(), "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", "Ada"), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	created := recoverApplied(t, state, first)
	second, err := created.Prepare(contactTestActor, ContactRequest{RequestID: "contact-request-time-0002", BaseState: created.Revision(), Operation: UpdateContact,
		ContactID: "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d", Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d","name":{"components":[{"kind":"given","value":"Grace"}]}}`)},
		time.Date(2026, 1, 1, 0, 0, 0, 100_000_000, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	updated := recoverApplied(t, created, second)
	if _, err := recoverRecords(updated.target, updated.inventory, contactTestActor); err != nil {
		t.Fatalf("valid fractional timestamp sequence did not recover: %v", err)
	}

	forged := append([]officialspaces.SourceAuthenticatedRecord(nil), updated.inventory...)
	if !rewriteContactRecordPair(forged, "contact-request-time-0002", func(revision map[string]any) {
		revision["baseState"] = "contact-state-" + strings.Repeat("0", 64)
	}) {
		t.Fatal("test history missing second revision pair")
	}
	if _, err := recoverRecords(updated.target, forged, contactTestActor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("history with parent-unrelated base state error = %v", err)
	}

	regressed := append([]officialspaces.SourceAuthenticatedRecord(nil), updated.inventory...)
	if !rewriteContactRecordPair(regressed, "contact-request-time-0002", func(revision map[string]any) {
		revision["committedAt"] = "2025-12-31T23:59:59.9Z"
	}) {
		t.Fatal("test history missing second revision pair")
	}
	if _, err := recoverRecords(updated.target, regressed, contactTestActor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("chronologically regressed history error = %v", err)
	}
}

func TestContactCardRequiresPinnedJSContactVersion(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	id := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	for _, version := range []string{"", "2.0"} {
		card := `{"@type":"Card","uid":"` + id + `"}`
		if version != "" {
			card = `{"@type":"Card","version":"` + version + `","uid":"` + id + `"}`
		}
		request := ContactRequest{RequestID: "contact-version-test-0001", BaseState: state.Revision(), Operation: CreateContact, ContactID: id, Card: json.RawMessage(card)}
		if _, err := state.Prepare(contactTestActor, request, time.Now()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unsupported JSContact Card version %q was accepted: %v", version, err)
		}
	}
}

// Webmail keeps a contact's photo in this field. The history is never shortened, so
// a build that refuses the field would close every address book that has had a photo.
func TestContactKeepsPhotoInItsOwnField(t *testing.T) {
	id := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	state := emptyBook(t, contactTestActor)
	photo := "data:image/webp;base64," + strings.Repeat("A", 8<<10-23)
	request := func(requestID string, operation Operation, field string) ContactRequest {
		return ContactRequest{RequestID: requestID, BaseState: state.Revision(), Operation: operation, ContactID: id,
			Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `",` + field + `}`)}
	}
	for _, field := range []string{`"media":{"p":{"kind":"photo","uri":"` + photo + `"}}`, `"photo":"` + photo + `"`} {
		if _, err := state.Prepare(contactTestActor, request("contact-request-photo-0001", CreateContact, field), time.Now()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%.10s was accepted: %v", field, err)
		}
	}
	state = recoverApplied(t, state, mustPrepare(t, state, request("contact-request-photo-0002", CreateContact, `"comail.at:photo":"`+photo+`"`)))
	if card := string(state.List()[0].Card); !strings.Contains(card, photo) {
		t.Fatalf("the photo is gone: %.200s", card)
	}
	state = recoverApplied(t, state, mustPrepare(t, state, request("contact-request-photo-0003", UpdateContact, `"name":{"full":"Ada"}`)))
	if card := string(state.List()[0].Card); strings.Contains(card, "photo") {
		t.Fatalf("the photo is still there: %.200s", card)
	}
}

func TestFullAddressBookSaysSoAndStillDeletes(t *testing.T) {
	id := "urn:uuid:4e488a25-e083-4aa5-889f-3a2754c9060d"
	state := emptyBook(t, contactTestActor)
	state = recoverApplied(t, state, mustPrepare(t, state, requestCreate("contact-request-full-0001", state.Revision(), id, "Ada")))
	add := requestCreate("contact-request-full-0002", state.Revision(), "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", "Grace")
	edit := requestCreate("contact-request-full-0003", state.Revision(), id, "Ada Lovelace")
	edit.Operation = UpdateContact
	remove := ContactRequest{RequestID: "contact-request-full-0004", BaseState: state.Revision(), Operation: DeleteContact, ContactID: id}

	// An earlier limit ended a book after 2,048 changes. Many small changes fit.
	for range 6000 {
		state.inventory = append(state.inventory, officialspaces.SourceAuthenticatedRecord{Value: make([]byte, 1000)})
	}
	mustPrepare(t, state, add)

	// Stand in for the rest of a long history of accepted changes.
	stored := 0
	for _, record := range state.inventory {
		stored += len(record.Value) + framing
	}
	state.inventory = append(state.inventory, officialspaces.SourceAuthenticatedRecord{Value: make([]byte, storedBytes-stored-deleteBytes)})
	for name, request := range map[string]ContactRequest{"add": add, "edit": edit} {
		if _, err := state.Prepare(contactTestActor, request, time.Now()); !errors.Is(err, ErrFull) {
			t.Errorf("%s in a full address book: %v", name, err)
		}
	}
	mustPrepare(t, state, remove)
}

// The whole book is one answer of the API. A card that would make it too long
// is refused, so the contacts that are there stay readable.
func TestAddressBookStaysWithinOneAnswer(t *testing.T) {
	state := emptyBook(t, contactTestActor)
	note := strings.Repeat("<", 9_500)
	card := func(id string) json.RawMessage {
		return json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `","notes":"` + note + `"}`)
	}
	var err error
	for index := 0; err == nil; index++ {
		if index > 200 {
			t.Fatal("the address book never fills up")
		}
		id := fmt.Sprintf("urn:uuid:4e488a25-e083-4aa5-889f-%012x", index)
		if _, err = state.Prepare(contactTestActor, ContactRequest{RequestID: "contact-request-answer-01", BaseState: state.Revision(), Operation: CreateContact, ContactID: id, Card: card(id)}, time.Now()); err == nil {
			state.contacts[id] = Contact{ID: id, Card: card(id)}
		}
	}
	answer, marshalErr := json.Marshal(state.List())
	if !errors.Is(err, ErrFull) || marshalErr != nil || len(answer) > 8<<20-32<<10 {
		t.Fatalf("err=%v answer bytes=%d", err, len(answer))
	}
}

func emptyBook(t *testing.T, actor string) *State {
	t.Helper()
	state, err := recoverRecords(contactTarget(actor), nil, actor)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func recoverApplied(t *testing.T, current *State, creates []officialspaces.Create) *State {
	t.Helper()
	records := append([]officialspaces.SourceAuthenticatedRecord{}, current.inventory...)
	for _, create := range creates {
		records = append(records, officialspaces.SourceAuthenticatedRecord{Collection: create.Collection, RKey: create.RKey, Value: create.Value})
	}
	state, err := recoverRecords(current.target, records, current.actor)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func contactTarget(actor string) officialspaces.Target {
	return officialspaces.Target{Origin: "https://pds.example", SpaceURI: "at://" + actor + "/space/" + contacts.SpaceType + "/private", RepoDID: actor, Epoch: contacts.PinnedEpoch}
}

func requestCreate(requestID, base, id, name string) ContactRequest {
	return ContactRequest{RequestID: requestID, BaseState: base, Operation: CreateContact, ContactID: id,
		Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + id + `","name":{"components":[{"kind":"given","value":"` + name + `"}]}}`)}
}

func mustPrepare(t *testing.T, state *State, request ContactRequest) []officialspaces.Create {
	t.Helper()
	creates, err := state.Prepare(contactTestActor, request, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return creates
}

func concurrentUpdateAndDelete(t *testing.T, state *State, contactID string) ([]officialspaces.Create, []officialspaces.Create) {
	t.Helper()
	for attempt := 0; attempt < 128; attempt++ {
		update := ContactRequest{RequestID: fmt.Sprintf("contact-request-race-update-%03d", attempt), BaseState: state.Revision(), Operation: UpdateContact, ContactID: contactID,
			Card: json.RawMessage(`{"@type":"Card","version":"1.0","uid":"` + contactID + `","name":{"components":[{"kind":"given","value":"Grace"}]}}`)}
		delete := ContactRequest{RequestID: fmt.Sprintf("contact-request-race-delete-%03d", attempt), BaseState: state.Revision(), Operation: DeleteContact, ContactID: contactID}
		updates := mustPrepare(t, state, update)
		deletes := mustPrepare(t, state, delete)
		if revisionID(t, deletes) < revisionID(t, updates) {
			return updates, deletes
		}
	}
	t.Fatal("could not build delete-first concurrent revisions")
	return nil, nil
}

func concurrentDeletes(t *testing.T, state *State, contactID string) ([]officialspaces.Create, []officialspaces.Create) {
	t.Helper()
	left := mustPrepare(t, state, ContactRequest{RequestID: "contact-request-race-delete-left", BaseState: state.Revision(), Operation: DeleteContact, ContactID: contactID})
	right := mustPrepare(t, state, ContactRequest{RequestID: "contact-request-race-delete-right", BaseState: state.Revision(), Operation: DeleteContact, ContactID: contactID})
	return left, right
}

func revisionID(t *testing.T, creates []officialspaces.Create) string {
	t.Helper()
	for _, create := range creates {
		if create.Collection == contacts.ContactCollection {
			return create.RKey
		}
	}
	t.Fatal("revision create missing")
	return ""
}

func assertContactForkCanJoin(t *testing.T, recovered *State, requestID string) {
	t.Helper()
	merge := mustPrepare(t, recovered, requestCreate(requestID, recovered.Revision(), "urn:uuid:9d312bad-721b-4989-8dd9-93b108b851a7", "Lin"))
	joined := recoverApplied(t, recovered, merge)
	if len(joined.List()) != 1 {
		t.Fatalf("joined fork contact count = %d", len(joined.List()))
	}
}

func sameCreates(left, right []officialspaces.Create) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i].Collection != right[i].Collection || left[i].RKey != right[i].RKey || string(left[i].Value) != string(right[i].Value) {
			return false
		}
	}
	return true
}

func toRecords(creates []officialspaces.Create) []officialspaces.SourceAuthenticatedRecord {
	records := make([]officialspaces.SourceAuthenticatedRecord, len(creates))
	for i, create := range creates {
		records[i] = officialspaces.SourceAuthenticatedRecord{Collection: create.Collection, RKey: create.RKey, Value: create.Value}
	}
	return records
}

func rewriteContactRecordPair(records []officialspaces.SourceAuthenticatedRecord, requestID string, revise func(map[string]any)) bool {
	var revisionRecord, claimRecord *officialspaces.SourceAuthenticatedRecord
	for index := range records {
		envelope, err := decodeObject(records[index].Value)
		if err != nil {
			continue
		}
		payload, ok := envelope["payload"].(map[string]any)
		if !ok || payload["requestId"] != requestID {
			continue
		}
		if records[index].Collection == contacts.ContactCollection {
			revisionRecord = &records[index]
		} else if records[index].Collection == contacts.OperationCollection {
			claimRecord = &records[index]
		}
	}
	if revisionRecord == nil || claimRecord == nil {
		return false
	}
	revisionEnvelope, _ := decodeObject(revisionRecord.Value)
	revision := revisionEnvelope["payload"].(map[string]any)
	revise(revision)
	delete(revision, "id")
	revision["id"] = "contact-revision-" + digest(revision)
	revisionRecord.RKey = stringValue(revision["id"])
	revisionRecord.Value, _ = json.Marshal(map[string]any{"$type": contacts.ContactCollection, "payload": revision})
	claimEnvelope, _ := decodeObject(claimRecord.Value)
	claim := claimEnvelope["payload"].(map[string]any)
	claim["revision"] = revision["id"]
	claim["requestDigest"] = requestDigest(revision)
	claimRecord.Value, _ = json.Marshal(map[string]any{"$type": contacts.OperationCollection, "payload": claim})
	return true
}

func TestContactRecoveryRejectsOtherNamespaceAndEpoch(t *testing.T) {
	target := contactTarget(contactTestActor)
	target.Epoch = "spaces-alpha-20261012-personal-contacts-prototype-v1-jscontact-rfc9553"
	if _, err := recoverRecords(target, nil, contactTestActor); err == nil {
		t.Fatal("prototype epoch accepted")
	}
	target.Epoch = contacts.PinnedEpoch
	target.SpaceURI = strings.Replace(target.SpaceURI, contacts.SpaceType, "email.atmos.contactsPrototype", 1)
	if _, err := recoverRecords(target, nil, contactTestActor); err == nil {
		t.Fatal("prototype Space accepted")
	}
}
