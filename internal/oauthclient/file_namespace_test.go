package oauthclient

import (
	"strings"
	"testing"
)

func TestFileGrantUsesPermanentNamespaceOnly(t *testing.T) {
	scopes, err := PrivateFileScopes(testMemberDID, "private")
	if err != nil || ValidatePrivateFileGrant(scopes, testMemberDID, "private") != nil {
		t.Fatal("permanent grant rejected", err)
	}
	if !strings.Contains(scopes[1], "space:email.atmos.filePersonal?") {
		t.Fatal("file grant is not permanent", scopes)
	}
	scopes[1] = strings.ReplaceAll(scopes[1], "email.atmos.filePersonal", "email.atmos.filePersonalPrototype")
	if ValidatePrivateFileGrant(scopes, testMemberDID, "private") == nil {
		t.Fatal("prototype file grant accepted")
	}
}
