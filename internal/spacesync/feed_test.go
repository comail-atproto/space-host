package spacesync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestFeedReportsEachChangedMailboxOnceAfterTheCursor(t *testing.T) {
	feed := NewFeed()
	start := feed.Since(t.Context(), "", 0)
	if !start.Reset || start.Cursor == "" || len(start.Changes) != 0 {
		t.Fatalf("first read = %+v", start)
	}
	feed.Changed("did:plc:alice", false)
	feed.Changed("did:plc:bob", true)
	feed.Changed("did:plc:alice", false)
	got := feed.Since(t.Context(), start.Cursor, 0)
	want := []Change{{DID: "did:plc:alice"}, {DID: "did:plc:bob", Submissions: true}}
	if got.Reset || !reflect.DeepEqual(got.Changes, want) {
		t.Fatalf("changes = %+v", got)
	}
	if again := feed.Since(t.Context(), got.Cursor, 0); again.Reset || len(again.Changes) != 0 || again.Cursor != got.Cursor {
		t.Fatalf("repeated read = %+v", again)
	}
}

func TestFeedKeepsASubmissionUntilTheReaderHasSeenIt(t *testing.T) {
	feed := NewFeed()
	start := feed.Since(t.Context(), "", 0)
	feed.Changed("did:plc:alice", true)
	feed.Changed("did:plc:alice", false)
	seen := feed.Since(t.Context(), start.Cursor, 0)
	if len(seen.Changes) != 1 || !seen.Changes[0].Submissions {
		t.Fatalf("a later change hid the submission: %+v", seen)
	}
	feed.Changed("did:plc:alice", false)
	if next := feed.Since(t.Context(), seen.Cursor, 0); len(next.Changes) != 1 || next.Changes[0].Submissions {
		t.Fatalf("an old submission was repeated: %+v", next)
	}
}

func TestFeedResetsReadersThatMayHaveMissedChanges(t *testing.T) {
	feed := NewFeed()
	before := feed.Since(t.Context(), "", 0).Cursor
	feed.Changed("did:plc:alice", false)
	feed.Reset()
	after := feed.Since(t.Context(), before, 0)
	if !after.Reset || after.Cursor == before {
		t.Fatalf("after reset = %+v", after)
	}
	for _, cursor := range []string{"nonsense", NewFeed().Since(t.Context(), "", 0).Cursor, after.Cursor + "9"} {
		if got := feed.Since(t.Context(), cursor, 0); !got.Reset {
			t.Fatalf("cursor %q was trusted: %+v", cursor, got)
		}
	}
}

func TestFeedWaitsForAChangeOrTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		feed := NewFeed()
		cursor := feed.Since(t.Context(), "", 0).Cursor
		began := time.Now()
		if got := feed.Since(t.Context(), cursor, 25*time.Second); len(got.Changes) != 0 || time.Since(began) != 25*time.Second {
			t.Fatalf("quiet wait = %+v after %v", got, time.Since(began))
		}
		began = time.Now()
		time.AfterFunc(3*time.Second, func() { feed.Changed("did:plc:alice", false) })
		if got := feed.Since(t.Context(), cursor, 25*time.Second); len(got.Changes) != 1 || time.Since(began) != 3*time.Second {
			t.Fatalf("woken wait = %+v after %v", got, time.Since(began))
		}
	})
}

func TestHandlerRequiresTheInboxTokenAndReturnsOnlyAccountIDs(t *testing.T) {
	feed := NewFeed()
	handler := NewHandler(t.Context(), "authority-secret", feed)
	call := func(method, token, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, ChangesPath, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, token := range []string{"", "wrong"} {
		if got := call(http.MethodPost, token, `{}`); got.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d", token, got.Code)
		}
	}
	if got := call(http.MethodGet, "authority-secret", ``); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", got.Code)
	}
	if got := call(http.MethodPost, "authority-secret", `{"space":"x"}`); got.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", got.Code)
	}
	first := call(http.MethodPost, "authority-secret", `{"cursor":""}`)
	var page Page
	if first.Code != http.StatusOK || json.Unmarshal(first.Body.Bytes(), &page) != nil || !page.Reset {
		t.Fatalf("first page: %d %s", first.Code, first.Body)
	}
	feed.Changed("did:plc:alice", true)
	second := call(http.MethodPost, "authority-secret", `{"cursor":"`+page.Cursor+`"}`)
	if want := `"changes":[{"did":"did:plc:alice","submissions":true}]`; !strings.Contains(second.Body.String(), want) {
		t.Fatalf("second page: %s", second.Body)
	}
	if got := second.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

func TestHandlerReleasesWaitingReadersAtShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, stop := context.WithCancel(t.Context())
		feed := NewFeed()
		handler := NewHandler(service, "authority-secret", feed)
		request := httptest.NewRequest(http.MethodPost, ChangesPath, strings.NewReader(`{"cursor":"`+feed.Since(t.Context(), "", 0).Cursor+`"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer authority-secret")
		began := time.Now()
		time.AfterFunc(time.Second, stop)
		handler.ServeHTTP(httptest.NewRecorder(), request)
		if time.Since(began) != time.Second {
			t.Fatalf("shutdown waited %v", time.Since(began))
		}
	})
}
