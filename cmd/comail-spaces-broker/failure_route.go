package main

import (
	"net/http"
	"strings"
)

// authorityRoutes are the mailbox calls that a failure line names one by one.
var authorityRoutes = map[string]bool{
	"/v3/capabilities": true, "/v3/drafts": true, "/v3/folders/append": true, "/v3/inventory": true,
	"/v3/imap/copy": true, "/v3/imap/mailbox": true, "/v3/imap/messages/read": true,
	"/v3/imap/subscriptions/read": true, "/v3/imap/subscriptions/set": true,
	"/v3/messages/read": true, "/v3/messages/store": true, "/v3/snapshot": true, "/v3/state/append": true,
	"/v3/submissions/cancel": true, "/v3/submissions/capabilities": true, "/v3/submissions/claim": true,
	"/v3/submissions/intent": true, "/v3/submissions/inventory": true, "/v3/submissions/message": true,
	"/v3/submissions/result": true,
}

// failureRoute returns a fixed name for a request, so that a path, which can
// hold an event ID or a ticket, never reaches the log.
func failureRoute(r *http.Request) string {
	if call, ok := strings.CutPrefix(r.URL.Path, "/authority"); ok && authorityRoutes[call] {
		return "/authority" + call
	}
	for _, prefix := range []string{
		"/authority/", "/certification/", "/calendar/", "/contacts/", "/files/", "/atmail/",
		"/oauth/calendar/", "/oauth/contacts/", "/oauth/files/", "/oauth/dropbat/", "/oauth/", "/v1/onboarding/",
	} {
		if strings.HasPrefix(r.URL.Path, prefix) {
			return prefix + "*"
		}
	}
	return "other"
}
