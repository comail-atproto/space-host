package oauthclient

import (
	"errors"
	"github.com/comail-atproto/space-host/internal/repository"
	"net/http"
	"strings"
	"testing"
)

func TestAtmailInboxRequiresSeparateScopes(t *testing.T) {
	scopes, _ := InboxLoginScopes(testMemberDID, "mail")
	manager, store := inboxTestManager(t, scopes, "http://127.0.0.1:49152")
	if _, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxAtmail); !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatalf("ordinary grant: %v", err)
	}
	extra, _ := AtmailScopes(testMemberDID, "atmail")
	store.session.Scopes = append(scopes, extra[1:]...)
	view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxAtmail)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	if err := view.validateGrant(store.session.Scopes); err != nil {
		t.Fatal(err)
	}
	invalid := append([]string(nil), store.session.Scopes...)
	invalid[len(invalid)-1] = "repo:app.bsky.feed.post"
	if !errors.Is(view.validateGrant(invalid), repository.ErrUnauthorized) {
		t.Fatal("accepted unrelated grant")
	}
}

func TestAtmailConsentKeepsMailViewAndDoesNotExpandOtherViews(t *testing.T) {
	base, _ := legacyBundledInboxScopes(testMemberDID, "mail")
	extra, _ := AtmailScopes(testMemberDID, "atmail")
	scopes := append(base, extra[1:]...)
	manager, _ := inboxTestManager(t, scopes, "http://127.0.0.1:49152")
	mail, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxMail)
	if err != nil {
		t.Fatal(err)
	}
	if len(mail.mailboxScopesLocked()) != 3 {
		t.Fatal("Atmail consent disabled existing mail permissions")
	}
	mail.Close()
	for _, resource := range []InboxResource{InboxFiles, InboxContacts, InboxAtmail} {
		view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", resource)
		if err != nil {
			t.Fatal(err)
		}
		for _, endpoint := range []string{"com.atproto.space.createRecord", "com.atproto.repo.putRecord"} {
			request, _ := http.NewRequest("POST", "http://127.0.0.1:49152/xrpc/"+endpoint, strings.NewReader(`{"space":"at:space/did:example:recipient/network.atmail.mailbox/key","repo":"`+testMemberDID+`","collection":"network.atmail.delivery","rkey":"key","record":{"$type":"network.atmail.delivery"},"validate":false}`))
			if endpoint == "com.atproto.repo.putRecord" {
				request, _ = http.NewRequest("POST", "http://127.0.0.1:49152/xrpc/"+endpoint, strings.NewReader(`{"repo":"`+testMemberDID+`","collection":"network.atmail.declaration","rkey":"self","record":{"$type":"network.atmail.declaration"}}`))
			}
			if view.validInboxRequest(request, endpoint) != (resource == InboxAtmail) {
				t.Fatal("resource write boundary", resource, endpoint)
			}
		}
		view.Close()
	}

	mailOnly, _ := InboxLoginScopes(testMemberDID, "mail")
	mailOnlyManager, _ := inboxTestManager(t, append(mailOnly, extra[1:]...), "http://127.0.0.1:49152")
	if view, err := mailOnlyManager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxAtmail); err != nil {
		t.Fatal(err)
	} else {
		view.Close()
	}
	for _, resource := range []InboxResource{InboxFiles, InboxContacts} {
		if _, err := mailOnlyManager.AcquireInboxDoer(t.Context(), "inbox-shared", resource); !errors.Is(err, ErrReauthorizationRequired) {
			t.Fatalf("mail-only atmail session exposed %s: %v", resource, err)
		}
	}
}
