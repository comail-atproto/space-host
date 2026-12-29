package oauthclient

import (
	"context"
	"net/http"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

const fileUploadType = "application/octet-stream"

// FileUploadScope lets Files store new bytes as PDS blobs. It is optional:
// normal sign-in does not ask for it, and a grant without it stays valid.
const FileUploadScope = "blob:" + fileUploadType

// FileUploadsGranted reports whether a stored sign-in holds FileUploadScope.
func (m *Manager) FileUploadsGranted(ctx context.Context, sessionID string) bool {
	if m == nil || m.profile != grantInboxLogin || !m.fileUploads {
		return false
	}
	doer, err := m.AcquireInboxDoer(ctx, sessionID, InboxFiles)
	if err == nil {
		defer doer.Close()
		return doer.FileBlobUploadGranted()
	}
	mailDoer, err := m.AcquireInboxDoer(ctx, sessionID, InboxMail)
	if err != nil {
		return false
	}
	defer mailDoer.Close()
	return mailDoer.options().FileUploads
}

// FileBlobUploadGranted reports whether this Files view may upload blobs.
func (d *SessionDoer) FileBlobUploadGranted() bool {
	return d != nil && d.inboxResource == InboxFiles && d.options().FileUploads
}

func validFileUploadRequest(request *http.Request) bool {
	return request.Method == http.MethodPost && request.URL.RawQuery == "" && request.URL.RawPath == "" &&
		request.URL.Fragment == "" && request.URL.Opaque == "" && request.URL.User == nil && !request.URL.ForceQuery &&
		request.Body != nil && request.ContentLength > 0 && request.ContentLength <= fileauthority.MaxFileBytes &&
		request.Header.Get("Content-Type") == fileUploadType
}
