package oauthclient

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

func TestInboxMailReadAllowsOnlyOwnMailboxReads(t *testing.T) {
	doer := &SessionDoer{inboxMailboxKey: "primary", inboxResource: InboxMailRead, did: testMemberDID, spaceKey: "primary"}
	space := spaceuri.Wire("at://" + testMemberDID + "/space/" + mailbox.MailboxSpaceType + "/primary")
	other := spaceuri.Wire("at://" + testMemberDID + "/space/" + mailbox.MailboxSpaceType + "/other")
	request := func(method, endpoint string, query url.Values, body string) *http.Request {
		r, _ := http.NewRequest(method, "https://pds.example/xrpc/"+endpoint+"?"+query.Encode(), strings.NewReader(body))
		if body == "" {
			r.Body = nil
		}
		return r
	}
	list := url.Values{"space": {space}, "repo": {testMemberDID}, "limit": {"1000"}, "excludeValues": {"false"}}
	for _, tc := range []struct {
		name     string
		method   string
		endpoint string
		query    url.Values
		body     string
		allowed  bool
	}{
		{"list all", http.MethodGet, "com.atproto.space.listRecords", list, "", true},
		{"list one collection with cursor", http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {space}, "repo": {testMemberDID}, "limit": {"1000"}, "excludeValues": {"false"}, "collection": {mailbox.MessageCollection}, "cursor": {"x"}}, "", true},
		{"blob", http.MethodGet, "com.atproto.space.getBlob", url.Values{"space": {space}, "repo": {testMemberDID}, "cid": {"bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"}}, "", true},
		{"other space", http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {other}, "repo": {testMemberDID}, "limit": {"1000"}}, "", false},
		{"other repo", http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {space}, "repo": {"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}, "limit": {"1000"}}, "", false},
		{"other collection", http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {space}, "repo": {testMemberDID}, "limit": {"1000"}, "collection": {"app.bsky.feed.post"}}, "", false},
		{"extra parameter", http.MethodGet, "com.atproto.space.getBlob", url.Values{"space": {space}, "repo": {testMemberDID}, "cid": {"x"}, "extra": {"1"}}, "", false},
		{"write", http.MethodPost, "com.atproto.space.applyWrites", nil, `{"space":"` + space + `"}`, false},
		{"create space", http.MethodPost, "com.atproto.space.createSpace", nil, `{}`, false},
		{"upload", http.MethodPost, "com.atproto.repo.uploadBlob", nil, "raw", false},
		{"delegation", http.MethodGet, "com.atproto.space.getDelegationToken", url.Values{"space": {space}}, "", false},
		{"space twice", http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {space, other}, "repo": {testMemberDID}, "limit": {"1000"}}, "", false},
		{"repo twice", http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {space}, "repo": {testMemberDID, testMemberDID}, "limit": {"1000"}}, "", false},
		{"collection twice", http.MethodGet, "com.atproto.space.listRecords", url.Values{"space": {space}, "repo": {testMemberDID}, "limit": {"1000"}, "collection": {mailbox.MessageCollection, mailbox.FolderCollection}}, "", false},
		{"post to a read method", http.MethodPost, "com.atproto.space.listRecords", list, "x", false},
	} {
		if got := doer.validInboxRequest(request(tc.method, tc.endpoint, tc.query, tc.body), tc.endpoint); got != tc.allowed {
			t.Errorf("%s: allowed = %v, want %v", tc.name, got, tc.allowed)
		}
	}
}

func TestInboxMailReaderNeverCleansUpARejectedSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testAuthStore, string)
	}{
		{"moved host", func(store *testAuthStore, origin string) { store.session.HostURL = "https://elsewhere.example" }},
		{"bad issuer", func(store *testAuthStore, origin string) { store.session.AuthServerURL = "ftp://issuer.example" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			scopes, err := InboxLoginScopes(testMemberDID, "mail")
			if err != nil {
				t.Fatal(err)
			}
			manager, store := inboxTestManager(t, scopes, server.URL)
			store.session.AuthServerURL = server.URL
			store.session.AuthServerRevocationEndpoint = server.URL + "/oauth/revoke"
			tc.change(store, server.URL)
			if _, err := manager.AcquireInboxMailReader(t.Context(), "inbox-shared"); err == nil {
				t.Fatal("rejected session was accepted")
			}
			if store.deleted || requests != 0 {
				t.Fatalf("cleanup ran: deleted=%v requests=%d", store.deleted, requests)
			}
		})
	}
}

func TestInboxMailReaderReadsOnlyThroughTheReadFilter(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		if r.URL.Query().Get("cursor") == "redirect" {
			http.Redirect(w, r, "/xrpc/com.atproto.space.listRecords?space=elsewhere", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"records":[]}`))
	}))
	defer server.Close()
	scopes, err := InboxLoginScopes(testMemberDID, "mail")
	if err != nil {
		t.Fatal(err)
	}
	manager, _ := inboxTestManager(t, scopes, server.URL)
	doer, err := manager.AcquireInboxMailReader(t.Context(), "inbox-shared")
	if err != nil {
		t.Fatal(err)
	}
	defer doer.Close()
	space := url.QueryEscape(spaceuri.Wire("at://" + testMemberDID + "/space/" + mailbox.MailboxSpaceType + "/mail"))
	base := server.URL + "/xrpc/com.atproto.space.listRecords?space=" + space + "&repo=" + url.QueryEscape(testMemberDID) + "&limit=1000"
	do := func(method, target, body string) (*http.Response, error) {
		var reader *strings.Reader
		request, _ := http.NewRequest(method, target, nil)
		if body != "" {
			reader = strings.NewReader(body)
			request, _ = http.NewRequest(method, target, reader)
		}
		endpoint := strings.TrimPrefix(strings.SplitN(request.URL.Path, "?", 2)[0], "/xrpc/")
		return doer.Do(t.Context(), request, endpoint)
	}
	if response, err := do(http.MethodGet, base, ""); err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("own read failed: %v", err)
	}
	for _, refused := range []string{
		base + "&%72epo=" + url.QueryEscape("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"),
		base + "&space=" + space,
	} {
		if _, err := do(http.MethodGet, refused, ""); err == nil {
			t.Fatalf("duplicate key accepted: %s", refused)
		}
	}
	if _, err := do(http.MethodPost, server.URL+"/xrpc/com.atproto.space.applyWrites", `{"space":"x"}`); err == nil {
		t.Fatal("write accepted")
	}
	if response, err := do(http.MethodGet, base+"&cursor=redirect", ""); err == nil && response.StatusCode == http.StatusOK {
		t.Fatal("redirect was followed")
	}
	if len(paths) != 2 {
		t.Fatalf("requests reaching the PDS = %v, want the own read and the unfollowed redirect", paths)
	}
}
