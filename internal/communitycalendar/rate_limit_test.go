package communitycalendar

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/comail-atproto/space-host/internal/repository"
)

func TestPublicCalendarWritesPreserveRateLimitAndSkipReadback(t *testing.T) {
	publicEvent := map[string]any{
		"$type":     EventCollection,
		"name":      "Public meeting",
		"startsAt":  "2030-03-04T10:00:00Z",
		"createdAt": "2030-03-01T10:00:00Z",
	}
	publicCID, err := exactRecordCID(publicEvent)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	getOwnCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xrpc/com.atproto.repo.getRecord":
			if r.URL.Query().Get("collection") == EventCollection && r.URL.Query().Get("rkey") == "3m3z2a2b3c4d5" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"uri": testEventURI, "cid": publicCID, "value": publicEvent})
				return
			}
			mu.Lock()
			getOwnCount++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"RecordNotFound"}`))
		case "/xrpc/com.atproto.repo.createRecord", "/xrpc/com.atproto.repo.putRecord":
			w.Header().Set("Retry-After", "120")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"RateLimitExceeded"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := New(resolverStub{server.URL}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.WithWriter(testOrganizer, server.URL, writerStub{&oauthDoer{server.Client()}}); err != nil {
		t.Fatal(err)
	}

	t.Run("publish", func(t *testing.T) {
		mu.Lock()
		getOwnCount = 0
		mu.Unlock()
		_, err := client.Publish(t.Context(), PublishInput{
			RequestID: "publish-rate-limit-0001",
			Name:      "Public meeting",
			StartsAt:  "2030-03-04T10:00:00Z",
		})
		limited := repository.RateLimit(err)
		if limited == nil {
			t.Fatalf("expected rate limit error, got %v", err)
		}
		if sec, ok := limited.RetryAfterSeconds(); !ok || sec != 120 {
			t.Fatalf("RetryAfterSeconds=(%d, %v) want (120, true)", sec, ok)
		}
		mu.Lock()
		reads := getOwnCount
		mu.Unlock()
		if reads != 1 {
			t.Fatalf("getOwn reads=%d want 1 (must not read back after 429)", reads)
		}
	})

	t.Run("rsvp", func(t *testing.T) {
		mu.Lock()
		getOwnCount = 0
		mu.Unlock()
		_, err := client.RSVP(t.Context(), "rsvp-rate-limit-0001", testEventURI, publicCID, "", "going")
		limited := repository.RateLimit(err)
		if limited == nil {
			t.Fatalf("expected rate limit error, got %v", err)
		}
		if sec, ok := limited.RetryAfterSeconds(); !ok || sec != 120 {
			t.Fatalf("RetryAfterSeconds=(%d, %v) want (120, true)", sec, ok)
		}
		mu.Lock()
		reads := getOwnCount
		mu.Unlock()
		if reads != 1 {
			t.Fatalf("getOwn reads=%d want 1 (must not read back after 429)", reads)
		}
	})

	t.Run("event read", func(t *testing.T) {
		limitedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "45")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"RateLimitExceeded"}`))
		}))
		defer limitedServer.Close()

		reader, err := New(resolverStub{limitedServer.URL}, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = reader.Event(t.Context(), testEventURI, publicCID)
		limited := repository.RateLimit(err)
		if limited == nil {
			t.Fatalf("expected rate limit error, got %v", err)
		}
		if sec, ok := limited.RetryAfterSeconds(); !ok || sec != 45 {
			t.Fatalf("RetryAfterSeconds=(%d, %v) want (45, true)", sec, ok)
		}
	})
}
