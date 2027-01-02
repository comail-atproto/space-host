package main

import (
	"net/http/httptest"
	"testing"
)

func TestFailureRouteNeverHoldsThePath(t *testing.T) {
	for path, want := range map[string]string{
		"/authority/v3/messages/store":             "/authority/v3/messages/store",
		"/authority/v3/PRIVATE":                    "/authority/*",
		"/calendar/api/v1/events/PRIVATE/personal": "/calendar/*",
		"/oauth/dropbat/tickets/PRIVATE":           "/oauth/dropbat/*",
		"/oauth/steady/callback/PRIVATE":           "/oauth/*",
		"/PRIVATE":                                 "other",
	} {
		if got := failureRoute(httptest.NewRequest("GET", path, nil)); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}
