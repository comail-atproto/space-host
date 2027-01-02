package authorityv3

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

var deletedMailNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// remove gives a message the state that a deletion leaves on the PDS.
func (f *summaryInventoryFixture) remove(logicalID string, age time.Duration, change func(*MessageState)) {
	f.t.Helper()
	for i := range f.snapshot.States {
		state := &f.snapshot.States[i]
		if state.LogicalMessageID != logicalID {
			continue
		}
		state.Tombstone = true
		state.DeletedAt = deletedMailNow.Add(-age).Format(time.RFC3339Nano)
		if change != nil {
			change(state)
		}
		state.StateDigest = messageStateDigest(*state)
		return
	}
	f.t.Fatal("message not found")
}

func deletedQueryFor(target Target, days, position, limit int) inventoryRequest {
	query := summaryInventoryQuery(target)
	query.Limit, query.Deleted = limit, &deletedQuery{Days: days, Position: position}
	return query
}

func newDeletedMailFixture(t *testing.T, target Target, reader string) *summaryInventoryFixture {
	t.Helper()
	_, base := summaryInventoryBase()
	fixture := newSummaryInventoryFixture(t, target, reader, base)
	fixture.engine.now = func() time.Time { return deletedMailNow }
	return fixture
}

func listDeleted(t *testing.T, fixture *summaryInventoryFixture, query inventoryRequest) DeletedPage {
	t.Helper()
	handler := mustHandler(t, Config{Token: "relay-secret", Target: query.Target, Engine: fixture.engine})
	response := performRequest(t, handler, "/v3/inventory", query, "relay-secret")
	var output deletedInventoryResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &output) != nil {
		_, err := fixture.engine.DeletedInventory(t.Context(), query)
		t.Fatalf("status=%d body=%s error=%v", response.Code, response.Body, err)
	}
	return output.Result
}

func deletedSubjects(page DeletedPage) []string {
	subjects := []string{}
	for _, entry := range page.Entries {
		subjects = append(subjects, entry.EmailSummary.Subject)
	}
	return subjects
}

func TestDeletedInventoryListsTheLastDeletedMailFirst(t *testing.T) {
	target := testOfficialEngineTarget()
	fixture := newDeletedMailFixture(t, target, "did:plc:deletedlist")
	mail := func(name string) string {
		return fixture.put("source:"+name, "From: sender@example.test\r\nSubject: "+name+"\r\n\r\nbody of "+name)
	}
	const day = 24 * time.Hour
	mail("live")
	fixture.remove(mail("yesterday"), day, nil)
	fixture.remove(mail("today"), time.Hour, nil)
	fixture.remove(mail("marked"), 2*day, func(state *MessageState) { state.Tombstone, state.DeletePending = false, true })
	fixture.remove(mail("month"), 29*day, nil)
	fixture.remove(mail("too old"), 31*day, nil)
	fixture.remove(mail("sent draft"), day, func(state *MessageState) { state.Keywords = []string{"$draft"} })

	all := listDeleted(t, fixture, deletedQueryFor(target, 30, 0, 50))
	want := []string{"today", "yesterday", "marked", "month"}
	if got := deletedSubjects(all); !reflect.DeepEqual(got, want) || all.Total != len(want) {
		t.Fatalf("deleted mail = %q total %d, want %q", got, all.Total, want)
	}
	if entry := all.Entries[0]; entry.DeletedAt != "2026-12-20T11:00:00Z" || entry.State.StateDigest == "" || len(entry.State.MailboxIDs) != 1 {
		t.Fatalf("entry = %+v", entry)
	}
	if fixture.fetches != len(want) {
		t.Fatalf("read %d messages for %d rows", fixture.fetches, len(want))
	}
	if page := listDeleted(t, fixture, deletedQueryFor(target, 30, 1, 2)); !reflect.DeepEqual(deletedSubjects(page), want[1:3]) || page.Total != len(want) {
		t.Fatalf("second page = %q total %d", deletedSubjects(page), page.Total)
	}
	if page := listDeleted(t, fixture, deletedQueryFor(target, 30, 9, 2)); len(page.Entries) != 0 || page.Entries == nil || page.Total != len(want) {
		t.Fatalf("page after the end = %+v", page)
	}
	if page := listDeleted(t, fixture, deletedQueryFor(target, 1, 0, 50)); len(page.Entries) != 2 {
		t.Fatalf("one day = %q", deletedSubjects(page))
	}
	if fixture.fetches != len(want) {
		t.Fatalf("read the same messages again: %d reads", fixture.fetches)
	}
}

func TestDeletedInventoryReadsOnlyOnePageOfMessages(t *testing.T) {
	target := testOfficialEngineTarget()
	fixture := newDeletedMailFixture(t, target, "did:plc:deletedpages")
	for i := range 200 {
		id := fixture.put("source:"+time.Duration(i).String(), "Subject: synthetic "+time.Duration(i).String()+"\r\n\r\n")
		fixture.remove(id, time.Duration(i+1)*time.Minute, nil)
	}
	page := listDeleted(t, fixture, deletedQueryFor(target, 30, 0, 10))
	if len(page.Entries) != 10 || page.Total != 200 || fixture.fetches != 10 {
		t.Fatalf("rows=%d total=%d reads=%d", len(page.Entries), page.Total, fixture.fetches)
	}
}

func TestDeletedInventoryLeavesOutMovedAndRestoredMail(t *testing.T) {
	target := testOfficialEngineTarget()
	fixture := newDeletedMailFixture(t, target, "did:plc:deletedmoved")
	moved := "Subject: moved\r\n\r\nbody"
	fixture.remove(fixture.put("source:original", moved), time.Hour, nil)
	fixture.put("source:copy", moved)
	if page := listDeleted(t, fixture, deletedQueryFor(target, 30, 0, 50)); page.Total != 0 {
		t.Fatalf("mail that the member still has is listed: %q", deletedSubjects(page))
	}
	// The member then deletes the copy too. The mail shows once, as last deleted.
	copied := fixture.snapshot.States[1].LogicalMessageID
	fixture.remove(copied, time.Minute, nil)
	page := listDeleted(t, fixture, deletedQueryFor(target, 30, 0, 50))
	if page.Total != 1 || page.Entries[0].State.LogicalMessageID != copied {
		t.Fatalf("deleted copy = %+v", page)
	}
}

func TestDeletedInventoryKeepsMembersApart(t *testing.T) {
	first := testOfficialEngineTarget()
	second := first
	second.RepoDID = "did:plc:secondmember"
	second.SpaceURI = strings.Replace(first.SpaceURI, first.RepoDID, second.RepoDID, 1)
	for name, target := range map[string]Target{"first": first, "second": second} {
		fixture := newDeletedMailFixture(t, target, "did:plc:sharedreader")
		// Both members got the same bytes, and only the second one kept them.
		shared := fixture.put("source:shared", "Subject: shared\r\n\r\n")
		if name == "first" {
			fixture.remove(shared, time.Hour, nil)
		}
		fixture.remove(fixture.put("source:own", "Subject: "+name+"\r\n\r\n"), time.Minute, nil)
		want := []string{"second"}
		if name == "first" {
			want = []string{"first", "shared"}
		}
		if got := deletedSubjects(listDeleted(t, fixture, deletedQueryFor(target, 30, 0, 50))); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s member sees %q, want %q", name, got, want)
		}
		other := first
		if name == "first" {
			other = second
		}
		handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: fixture.engine})
		if w := performRequest(t, handler, "/v3/inventory", deletedQueryFor(other, 30, 0, 50), "relay-secret"); w.Code == http.StatusOK {
			t.Fatalf("%s member's mailbox answered for the other member", name)
		}
	}
}

func TestDeletedInventoryRejectsWrongQueries(t *testing.T) {
	target := testOfficialEngineTarget()
	fixture := newDeletedMailFixture(t, target, "did:plc:deletedquery")
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: fixture.engine})
	for name, change := range map[string]func(*inventoryRequest){
		"no days":       func(q *inventoryRequest) { q.Deleted.Days = 0 },
		"too many days": func(q *inventoryRequest) { q.Deleted.Days = 31 },
		"before start":  func(q *inventoryRequest) { q.Deleted.Position = -1 },
		"large page":    func(q *inventoryRequest) { q.Limit = maxDeletedEntries + 1 },
		"no summary":    func(q *inventoryRequest) { q.EmailSummaryVersion = nil },
		"newest inbox":  func(q *inventoryRequest) { q.NewestInbox = true },
	} {
		query := deletedQueryFor(target, 30, 0, 50)
		change(&query)
		if w := performRequest(t, handler, "/v3/inventory", query, "relay-secret"); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
	if fixture.snapshots != 0 {
		t.Fatal("a wrong query read the mailbox")
	}
}

func deletedMessageFixture(t *testing.T) (http.Handler, *OfficialEngine, *Snapshot, messageReadRequest) {
	t.Helper()
	snapshot := selectedMessageSnapshot()
	state := &snapshot.States[0]
	state.Tombstone, state.Keywords = true, []string{"$seen"}
	state.StateDigest = messageStateDigest(*state)
	snapshot.Messages[0].DeliveredAt = "2026-08-20T01:02:03Z"
	engine, err := newOfficialEngine(newFakeOfficialWriter(snapshot.Target), snapshot.Target, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine.readInventory = func(context.Context) (Snapshot, error) { return Snapshot{}, nil }
	engine.readStoreSnapshot = func(context.Context, string) (Snapshot, error) {
		result := snapshot
		result.Messages = append([]MessageVersion(nil), snapshot.Messages...)
		result.Messages[0].Raw = bytes.Clone(snapshot.Messages[0].Raw)
		return result, nil
	}
	input := messageReadRequest{Version: ProtocolVersion, Target: snapshot.Target, LogicalMessageID: state.LogicalMessageID, Fingerprint: state.Version, Deleted: true}
	return mustHandler(t, Config{Token: "relay-secret", Target: snapshot.Target, Engine: engine}), engine, &snapshot, input
}

func TestReadDeletedMessageReturnsItsBytesAndRemainingFolders(t *testing.T) {
	handler, _, snapshot, input := deletedMessageFixture(t)
	read := func() (*httptest.ResponseRecorder, MessageSelection) {
		t.Helper()
		body, _ := json.Marshal(input)
		request := httptest.NewRequest(http.MethodPost, "/v3/messages/read", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer relay-secret")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Comail-Mail-Delivery-Time", "1")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		var output messageReadResponse
		_ = json.Unmarshal(response.Body.Bytes(), &output)
		return response, output.Result
	}
	response, result := read()
	if response.Code != http.StatusOK || string(result.Message.Raw) != "Subject: synthetic\r\n\r\nbody" || !result.State.Tombstone ||
		len(result.Folders) != 1 || result.DeliveredAt != "2026-08-20T01:02:03Z" || !reflect.DeepEqual(result.State.Keywords, []string{"$seen"}) {
		t.Fatalf("status=%d result=%+v", response.Code, result)
	}

	folder := &snapshot.Folders[0]
	folder.Tombstone = true
	folder.StateDigest = folderStateDigest(*folder)
	if response, result = read(); response.Code != http.StatusOK || result.Folders == nil || len(result.Folders) != 0 || len(result.State.MailboxIDs) != 1 {
		t.Fatalf("deleted folder: status=%d folders=%+v", response.Code, result.Folders)
	}

	input.Deleted = false
	if response, _ = read(); response.Code != http.StatusConflict {
		t.Fatalf("an ordinary read returned deleted mail: %d", response.Code)
	}
	input.Deleted = true
	snapshot.States[0].Tombstone = false
	snapshot.States[0].StateDigest = messageStateDigest(snapshot.States[0])
	if response, _ = read(); response.Code != http.StatusConflict {
		t.Fatalf("live mail was read as deleted mail: %d", response.Code)
	}
}

func TestDeletedMailIsOnlyForClientsThatAsk(t *testing.T) {
	handler, engine, snapshot, _ := deletedMessageFixture(t)
	body, _ := json.Marshal(capabilityRequest{Version: ProtocolVersion, Target: snapshot.Target})
	capabilities := func(ask bool) string {
		request := httptest.NewRequest(http.MethodPost, "/v3/capabilities", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer relay-secret")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Comail-Native-Inventory", "1")
		request.Header.Set("X-Comail-Native-Message-Read", "1")
		if ask {
			request.Header.Set("X-Comail-Deleted-Mail", "1")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status %d", response.Code)
		}
		return response.Body.String()
	}
	if strings.Contains(capabilities(false), "nativeDeletedMail") {
		t.Fatal("an older client got an unknown field")
	}
	if !strings.Contains(capabilities(true), `"nativeDeletedMail":true`) {
		t.Fatal("a client that asks did not get deleted mail")
	}
	engine.readInventory = nil
	if strings.Contains(capabilities(true), "nativeDeletedMail") {
		t.Fatal("deleted mail was offered without an inventory")
	}
}

func TestInventoryNeverSendsTheDeletionTime(t *testing.T) {
	target := testOfficialEngineTarget()
	fixture := newDeletedMailFixture(t, target, "did:plc:deletedold")
	fixture.remove(fixture.put("source:one", "Subject: one\r\n\r\n"), time.Hour, nil)
	handler := mustHandler(t, Config{Token: "relay-secret", Target: target, Engine: fixture.engine})
	response := performRequest(t, handler, "/v3/inventory", summaryInventoryQuery(target), "relay-secret")
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "deletedAt") || strings.Contains(response.Body.String(), "emailSummary") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
}
