package oauthclient

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/repository"
)

func fileUploadRequest(contentType string, size int64) *http.Request {
	request, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:49152/xrpc/com.atproto.repo.uploadBlob", strings.NewReader("synthetic"))
	request.Header.Set("Content-Type", contentType)
	request.ContentLength = size
	return request
}

func TestFileUploadPermissionIsOptionalAndOnlyForFiles(t *testing.T) {
	const endpoint = "com.atproto.repo.uploadBlob"
	mailOnly, _ := InboxLoginScopes(testMemberDID, "mail")
	mailOnlyManager, _ := inboxTestManager(t, mailOnly, "http://127.0.0.1:49152")
	if _, err := mailOnlyManager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxFiles); !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatal("mail-only login bypassed incremental Files consent:", err)
	}
	scopes, _ := allAppsInboxScopes(testMemberDID, "mail")
	manager, store := inboxTestManager(t, scopes, "http://127.0.0.1:49152")
	files, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxFiles)
	if err != nil {
		t.Fatal("an existing sign-in lost Files", err)
	}
	if files.FileBlobUploadGranted() || files.validInboxRequest(fileUploadRequest("application/octet-stream", 9), endpoint) {
		t.Fatal("a sign-in without the upload permission can upload file blobs")
	}
	files.Close()

	extra, _ := AtmailScopes(testMemberDID, "atmail")
	withUploads := append(slices.Clone(scopes), FileUploadScope)
	for name, granted := range map[string][]string{"uploads": withUploads, "uploads and Atmail": append(slices.Clone(withUploads), extra[1:]...)} {
		store.session.Scopes = granted
		for _, resource := range []InboxResource{InboxMail, InboxCalendar, InboxContacts, InboxFiles} {
			view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", resource)
			if err != nil {
				t.Fatal(name, resource, err)
			}
			want := resource == InboxFiles
			if view.FileBlobUploadGranted() != want || view.validInboxRequest(fileUploadRequest("application/octet-stream", 9), endpoint) != want {
				t.Fatal("file upload permission reached the wrong resource", name, resource)
			}
			if resource == InboxMail && len(view.mailboxScopesLocked()) != 3 {
				t.Fatal("the upload permission changed mail permissions")
			}
			if want {
				for _, request := range []*http.Request{
					fileUploadRequest("message/rfc822", 9),
					fileUploadRequest("image/png", 9),
					fileUploadRequest("application/octet-stream", 0),
					fileUploadRequest("application/octet-stream", -1),
					fileUploadRequest("application/octet-stream", fileauthority.MaxFileBytes+1),
				} {
					if view.validInboxRequest(request, endpoint) {
						t.Fatal("accepted a changed file upload request")
					}
				}
			}
			view.Close()
		}
	}
	for _, changed := range [][]string{
		append(slices.Clone(withUploads), FileUploadScope),
		append(slices.Clone(scopes), "blob:*/*"),
		append(slices.Clone(scopes), "blob:image/png"),
		withUploads[1:],
	} {
		if !errors.Is(validateInboxSessionGrant(changed, testMemberDID, "mail"), repository.ErrUnauthorized) {
			t.Fatal("accepted a changed grant", changed)
		}
	}
}

func TestSharedSignInBindsTheOptionalUploadPermission(t *testing.T) {
	shared := append(SharedInboxLoginScopes(), FileUploadScope)
	bound := bindSharedInboxScopes(shared, testMemberDID)
	if err := validateInboxSessionGrant(bound, testMemberDID, "primary"); err != nil || !slices.Contains(bound, FileUploadScope) {
		t.Fatal("shared sign-in lost the upload permission", err)
	}
	if slices.Contains(SharedInboxLoginScopes(), FileUploadScope) {
		t.Fatal("normal sign-in asks every member for file uploads")
	}
}

// The whole request path must let the upload through, not only the check of
// the Inbox view.
func TestFileUploadReachesThePDS(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("DPoP-Nonce", "synthetic-nonce")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	scopes, _ := allAppsInboxScopes(testMemberDID, "mail")
	manager, store := inboxTestManager(t, scopes, server.URL)
	for _, granted := range []bool{false, true} {
		if granted {
			store.session.Scopes = append(slices.Clone(scopes), FileUploadScope)
		}
		view, err := manager.AcquireInboxDoer(t.Context(), "inbox-shared", InboxFiles)
		if err != nil {
			t.Fatal(err)
		}
		request, _ := http.NewRequest(http.MethodPost, server.URL+"/xrpc/com.atproto.repo.uploadBlob", strings.NewReader("synthetic"))
		request.Header.Set("Content-Type", fileUploadType)
		response, err := view.Do(t.Context(), request, "com.atproto.repo.uploadBlob")
		if granted && (err != nil || calls != 1) || !granted && (!errors.Is(err, repository.ErrTarget) || calls != 0) {
			t.Fatal("upload with permission ", granted, ": ", err, calls)
		}
		if response != nil {
			_ = response.Body.Close()
		}
		view.Close()
	}
}
