package oauthclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResumeNeverCleansUpTheSessionOfAMovedAccount(t *testing.T) {
	for _, tc := range []struct {
		name    string
		moved   func(context.Context, string, string) bool
		cleanup bool
	}{
		{"moved or unknown", func(context.Context, string, string) bool { return true }, false},
		{"same PDS", func(context.Context, string, string) bool { return false }, true},
		{"no check installed", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			// Install a keeping check first, so the nil case also proves that
			// resetting to nil restores cleanup.
			KeepSessionsOfMovedAccounts(func(context.Context, string, string) bool { return true })
			KeepSessionsOfMovedAccounts(tc.moved)
			t.Cleanup(func() { KeepSessionsOfMovedAccounts(nil) })
			var asked []string
			if tc.moved != nil {
				inner := tc.moved
				KeepSessionsOfMovedAccounts(func(ctx context.Context, did, origin string) bool {
					asked = append(asked, did+" "+origin)
					return inner(ctx, did, origin)
				})
			}
			scopes, err := InboxLoginScopes(testMemberDID, "mail")
			if err != nil {
				t.Fatal(err)
			}
			manager, store := inboxTestManager(t, scopes, server.URL)
			store.session.AuthServerRevocationEndpoint = server.URL + "/oauth/revoke"
			// A resume validation failure that cleanup would act on.
			store.session.AuthServerURL = "ftp://issuer.example"
			if _, err := manager.AcquireDoer(t.Context(), "inbox-shared"); err == nil {
				t.Fatal("invalid session was accepted")
			}
			// Cleanup is a revocation request followed by a local delete.
			if (requests != 0) != tc.cleanup || store.deleted != tc.cleanup {
				t.Fatalf("revocation requests=%d deleted=%v, want cleanup %v", requests, store.deleted, tc.cleanup)
			}
			if tc.moved == nil {
				return
			}
			if len(asked) != 1 || asked[0] != testMemberDID+" "+server.URL {
				t.Fatalf("check calls = %v", asked)
			}
		})
	}
}

func TestHealthyResumeNeverAsksTheMovedCheck(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	calls := 0
	KeepSessionsOfMovedAccounts(func(context.Context, string, string) bool { calls++; return true })
	t.Cleanup(func() { KeepSessionsOfMovedAccounts(nil) })
	scopes, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	manager, _ := inboxTestManager(t, scopes, server.URL)
	doer, err := manager.AcquireDoer(t.Context(), "inbox-shared")
	if err != nil {
		t.Fatal(err)
	}
	doer.Close()
	if calls != 0 {
		t.Fatalf("a valid session asked the DID check %d times", calls)
	}
}
