package oauthclient

import (
	"net/http"
	"slices"

	"github.com/comail-atproto/space-host/internal/fileauthority"
)

const fileUploadType = "application/octet-stream"

// FileUploadScope lets Files store new bytes as PDS blobs. It is optional:
// normal sign-in does not ask for it, and a grant without it stays valid.
const FileUploadScope = "blob:" + fileUploadType

// withoutFileUploads removes one optional upload permission. A second copy
// stays in the result, so the exact grant checks reject it.
func withoutFileUploads(scopes []string) ([]string, bool) {
	index := slices.Index(scopes, FileUploadScope)
	if index < 0 {
		return scopes, false
	}
	return slices.Delete(slices.Clone(scopes), index, index+1), true
}

// FileBlobUploadGranted reports whether this Files view may upload blobs.
func (d *SessionDoer) FileBlobUploadGranted() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inboxResource == InboxFiles && d.session != nil && d.session.Data != nil &&
		slices.Contains(d.session.Data.Scopes, FileUploadScope)
}

func validFileUploadRequest(request *http.Request) bool {
	return request.Method == http.MethodPost && request.URL.RawQuery == "" && request.URL.RawPath == "" &&
		request.URL.Fragment == "" && request.URL.Opaque == "" && request.URL.User == nil && !request.URL.ForceQuery &&
		request.Body != nil && request.ContentLength > 0 && request.ContentLength <= fileauthority.MaxFileBytes &&
		request.Header.Get("Content-Type") == fileUploadType
}
