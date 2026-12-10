package pdsproof

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBearerPinsRequestsAndCloses(t *testing.T) {
	doer, err := NewBearerDoer("http://127.0.0.1:2583", "synthetic-token")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	doer.(*bearerDoer).client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Authorization") != "Bearer synthetic-token" {
			t.Fatal("missing synthetic bearer")
		}
		return httptest.NewRecorder().Result(), nil
	})
	for _, target := range []string{"http://127.0.0.1:2584/xrpc/test", "http://127.0.0.1:2583/xrpc/other"} {
		r, _ := http.NewRequest(http.MethodGet, target, nil)
		if _, err := doer.Do(context.Background(), r, "test"); err == nil {
			t.Fatal("accepted a different target")
		}
	}
	r, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:2583/xrpc/test", nil)
	response, err := doer.Do(t.Context(), r, "test")
	if err != nil || calls != 1 || r.Header.Get("Authorization") != "" {
		t.Fatal("bearer request did not preserve the caller's request")
	}
	response.Body.Close()
	doer.Close()
	if _, err := doer.Do(t.Context(), r, "test"); err == nil || calls != 1 {
		t.Fatal("closed bearer was used")
	}
}

func TestBearerRejectsUnsafeOrigins(t *testing.T) {
	for _, origin := range []string{"http://example.com", "http://localhost:2583", "http://127.0.0.1:2583/"} {
		if _, err := NewBearerDoer(origin, "synthetic-token"); err == nil {
			t.Fatal("accepted an unpinned origin")
		}
	}
	if _, err := NewBearerDoer("http://127.0.0.1:2583", ""); err == nil {
		t.Fatal("accepted a missing token")
	}
}
