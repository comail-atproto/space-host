package atdrive

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/repository"
)

const member = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

// pds answers by endpoint and collection. Two pages come as "cursor".
type pds struct {
	answers  map[string]string
	requests []string
}

func (p *pds) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	endpoint, query := strings.TrimPrefix(r.URL.Path, "/xrpc/"), r.URL.Query()
	private := strings.HasPrefix(endpoint, "com.atproto.space.")
	if (r.Header.Get("Authorization") == "member") != private || private && query.Get("space") != "at:space/"+member+"/cc.coffeencode.docs.space/self" || query.Get("repo") != member || r.Method != http.MethodGet {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	name := strings.TrimPrefix(endpoint, "com.atproto.") + " " + query.Get("collection") + query.Get("cursor") + query.Get("rkey")
	p.requests = append(p.requests, name)
	answer, found := p.answers[name]
	if !found {
		answer = `{"records":[]}`
		if strings.HasSuffix(endpoint, "getRecord") {
			answer = `400 {"error":"RecordNotFound"}`
		}
	}
	if status, body, ok := strings.Cut(answer, " {"); ok && len(status) == 3 {
		code := 0
		_, _ = fmt.Sscan(status, &code)
		w.WriteHeader(code)
		answer = "{" + body
	}
	_, _ = w.Write([]byte(answer))
}

type memberDoer struct{}

func (memberDoer) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	if request.URL.Path != "/xrpc/"+endpoint {
		return nil, errors.New("wrong endpoint")
	}
	request.Header.Set("Authorization", "member")
	return http.DefaultClient.Do(request)
}

func reader(t *testing.T, answers map[string]string) (Reader, *pds) {
	t.Helper()
	host := &pds{answers: answers}
	server := httptest.NewServer(host)
	t.Cleanup(server.Close)
	return Reader{DID: member, Origin: server.URL, Public: server.Client()}, host
}

func private(collection string, records ...string) string {
	for index, record := range records {
		key, value, _ := strings.Cut(record, " ")
		records[index] = fmt.Sprintf(`{"collection":%q,"rkey":%q,"cid":"x","value":%s}`, collection, key, value)
	}
	return `{"records":[` + strings.Join(records, ",") + `]}`
}

func TestListShowsNamesPlacesAndWhoCanOpen(t *testing.T) {
	// The text of a document can look like anything, and is long.
	long := `"document":{"title":"inside","folder":"no","pages":["` + strings.Repeat("x", 1<<20) + `"]},"editorHistory":[1,{"title":"old"}]`
	r, host := reader(t, map[string]string{
		"space.listRecords " + FolderCollection: private(FolderCollection, `f1 {"name":"Trip","createdAt":"2026-12-01T10:00:00Z"}`, `f2 {"name":"Food","parent":"f1"}`),
		"space.listRecords " + RefCollection: private(RefCollection,
			`r1 {"owner":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","key":"room","name":"Budget","document":"s9","kind":"sheet","addedAt":"2026-12-02T10:00:00Z","folder":"f1"}`,
			`moved {"owner":"`+member+`","key":"team","name":"Plan","document":"moved"}`,
			`group {"owner":"`+member+`","key":"g","name":"A group"}`, `form {"owner":"`+member+`","key":"g","name":"A form","document":"a","kind":"form"}`, `bad {"owner":"nobody","key":"g","document":"a"}`),
		"space.listRecords " + DocumentCollection:          `{"cursor":"next","records":[{"collection":"` + DocumentCollection + `","rkey":"d1","value":{"title":" Packing\n list\u202e ","updatedAt":"2026-12-03T12:00:00+02:00",` + long + `}}]}`,
		"space.listRecords " + DocumentCollection + "next": private(DocumentCollection, `d2 {"title":"Menu","folder":"f2","updatedAt":"yesterday"}`, `moved {"title":"Plan"}`, `d3 {"title":7}`, `d4 []`),
		"space.listRecords " + DeckCollection:              private(DeckCollection, `p1 {"title":"Talk"}`),
		"repo.listRecords cc.coffeencode.docs.share":       `{"records":[{"uri":"at://` + member + `/cc.coffeencode.docs.share/d2","cid":"x","value":{"title":"Menu"}}]}`,
		// A public copy of another kind with the same key does not count.
		"repo.listRecords cc.coffeencode.drive.deckShare": `{"records":[{"uri":"at://` + member + `/cc.coffeencode.drive.deckShare/d1","value":{}}]}`,
	})
	inventory, err := r.List(t.Context(), memberDoer{})
	if err != nil || !inventory.Connected || inventory.Truncated || inventory.ActorDID != member {
		t.Fatal(inventory, err)
	}
	want := []Entry{
		{Kind: KindSheet, Key: "r1", Title: "Budget", Folder: "f1", UpdatedAt: "2026-12-02T10:00:00Z", Access: AccessPeople, Owner: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Space: "room"},
		{Kind: KindDocument, Key: "moved", Title: "Plan", Access: AccessPeople, Owner: member, Space: "team"},
		{Kind: KindFolder, Key: "f1", Title: "Trip", UpdatedAt: "2026-12-01T10:00:00Z"},
		{Kind: KindFolder, Key: "f2", Title: "Food", Folder: "f1"},
		{Kind: KindDocument, Key: "d1", Title: "Packing list", UpdatedAt: "2026-12-03T10:00:00Z", Access: AccessPrivate},
		{Kind: KindDocument, Key: "d2", Title: "Menu", Folder: "f2", Access: AccessLink},
		{Kind: KindDocument, Key: "d3", Access: AccessPrivate},
		{Kind: KindDocument, Key: "d4", Access: AccessPrivate},
		{Kind: KindPresentation, Key: "p1", Title: "Talk", Access: AccessPrivate},
	}
	if !reflect.DeepEqual(inventory.Entries, want) {
		t.Fatalf("got  %+v\nwant %+v", inventory.Entries, want)
	}
	for _, request := range host.requests {
		if strings.Contains(request, "sheetShare") {
			t.Fatal("asked for public copies of a kind that the member does not have")
		}
	}
}

func TestListOfAMemberWithoutDocumentsIsEmpty(t *testing.T) {
	answers := map[string]string{}
	for _, collection := range Collections {
		answers["space.listRecords "+collection] = `400 {"error":"SpaceNotFound"}`
	}
	r, _ := reader(t, answers)
	if inventory, err := r.List(t.Context(), memberDoer{}); err != nil || !inventory.Connected || inventory.Entries == nil || len(inventory.Entries) != 0 {
		t.Fatal(inventory, err)
	}
	if err := r.Check(t.Context(), memberDoer{}); err != nil {
		t.Fatal(err)
	}
}

func TestListRefusesAnswersThatItCannotTrust(t *testing.T) {
	const name = "space.listRecords " + FolderCollection
	for answer, want := range map[string]error{
		`[]`:                                 ErrUnavailable,
		`{"records":{}}`:                     ErrUnavailable,
		`{"records":[{}]`:                    ErrUnavailable,
		`{"cursor":1}`:                       ErrUnavailable,
		private(DocumentCollection, `a {}`):  ErrUnavailable,
		private(FolderCollection, `../a {}`): ErrUnavailable,
		private(FolderCollection, `a "`+strings.Repeat("x", maxRecordBytes)+`"`):       ErrUnavailable,
		`{"records":[{"uri":"at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/x/a","value":{}}]}`: ErrUnavailable,
		`403 {"error":"ScopeMissingError"}`:                                            ErrNotConnected,
		`500 {}`:                                                                       ErrUnavailable,
	} {
		r, _ := reader(t, map[string]string{name: answer})
		if _, err := r.List(t.Context(), memberDoer{}); !errors.Is(err, want) {
			t.Fatal(answer[:min(len(answer), 80)], err)
		}
	}
	r, _ := reader(t, map[string]string{name: `{"cursor":"a","records":[]}`, name + "a": `{"cursor":"a","records":[]}`})
	if _, err := r.List(t.Context(), memberDoer{}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a list that never ends", err)
	}
	r, _ = reader(t, map[string]string{name: `429 {}`})
	if _, err := r.List(t.Context(), memberDoer{}); repository.RateLimit(err) == nil {
		t.Fatal(err)
	}
	if _, err := r.List(t.Context(), nil); !errors.Is(err, ErrNotConnected) {
		t.Fatal(err)
	}
}

func TestASlowListShowsItsFirstPart(t *testing.T) {
	budget := listBudget
	listBudget = -1
	t.Cleanup(func() { listBudget = budget })
	r, _ := reader(t, map[string]string{"space.listRecords " + DocumentCollection: `{"records":[{"collection":"` + DocumentCollection + `","rkey":"a","value":{}}],"cursor":"more"}`})
	if inventory, err := r.List(t.Context(), memberDoer{}); err != nil || !inventory.Truncated || len(inventory.Entries) != 1 {
		t.Fatal(inventory, err)
	}
}

func TestAccessLooksAtThePlaceOfTheDocumentNow(t *testing.T) {
	const found = `{"value":{}}`
	for _, test := range []struct {
		name    string
		answers map[string]string
		want    string
		err     error
	}{
		{"public copy", map[string]string{"repo.getRecord cc.coffeencode.docs.sharea": found, "space.getRecord " + DocumentCollection + "a": found}, AccessLink, nil},
		{"shared with people", map[string]string{"space.getRecord " + RefCollection + "a": found, "space.getRecord " + DocumentCollection + "a": found}, AccessPeople, nil},
		{"private", map[string]string{"space.getRecord " + DocumentCollection + "a": found}, AccessPrivate, nil},
		{"deleted", nil, "", ErrNotFound},
		{"host fails", map[string]string{"repo.getRecord cc.coffeencode.docs.sharea": `502 {}`, "space.getRecord " + DocumentCollection + "a": found}, "", ErrUnavailable},
	} {
		r, _ := reader(t, test.answers)
		if access, err := r.Access(t.Context(), memberDoer{}, KindDocument, "a"); access != test.want || !errors.Is(err, test.err) {
			t.Fatal(test.name, access, err)
		}
	}
	r, host := reader(t, nil)
	for _, input := range [][2]string{{KindFolder, "a"}, {"other", "a"}, {KindDocument, "a/b"}, {KindDocument, ""}} {
		if _, err := r.Access(t.Context(), memberDoer{}, input[0], input[1]); !errors.Is(err, ErrNotFound) {
			t.Fatal(input, err)
		}
	}
	if len(host.requests) != 0 {
		t.Fatal(host.requests)
	}
}

func TestLongTitlesAreCut(t *testing.T) {
	if got := title(text(strings.Repeat("é", maxTitleBytes))); len(got) > maxTitleBytes || !strings.HasPrefix(got, "éé") || strings.Contains(got, "\uFFFD") {
		t.Fatal(len(got))
	}
}
