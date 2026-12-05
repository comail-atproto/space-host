package officialspaces

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestProviderErrorKeepsKnownRefusalNameAndMethod(t *testing.T) {
	for _, tc := range []struct{ body, code string }{
		{`{"error":"FutureRev","message":"SECRET-UPSTREAM-TEXT"}`, "FutureRev"},
		{`{"error":"InvalidCursor"}`, "InvalidCursor"},
		{`{"error":"InvalidCredential"}`, "InvalidCredential"},
		{`{"error":"InvalidSpaceUri"}`, "InvalidSpaceUri"},
		{`{"error":"InvalidRequest"}`, "InvalidRequest"},
		{`{"error":"SpaceDeleted"}`, "SpaceDeleted"},
		{`{"error":"RepoDeactivated"}`, "RepoDeactivated"},
		{`{"error":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}`, ""},
	} {
		target, _ := url.Parse("https://pds.example/xrpc/com.atproto.space.listRepoOps?space=private-space")
		response := &http.Response{StatusCode: http.StatusBadRequest, Request: &http.Request{URL: target}, Body: io.NopCloser(strings.NewReader(tc.body))}
		var provider *ProviderError
		err := decodeProviderError(response)
		if !errors.As(err, &provider) || provider.Code != tc.code || provider.Method != "com.atproto.space.listRepoOps" {
			t.Fatalf("body %s: provider error = %#v", tc.body, provider)
		}
		if strings.Contains(err.Error(), "SECRET-UPSTREAM-TEXT") || strings.Contains(err.Error(), "private-space") {
			t.Fatalf("private text leaked: %v", err)
		}
	}
}
