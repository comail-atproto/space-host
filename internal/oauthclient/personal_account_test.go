package oauthclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPersonalAccountGrantCreatesOnlyItsExactSpace(t *testing.T) {
	for _, kind := range []string{"contacts", "files"} {
		scopes, err := PersonalAccountScopes(kind, testMemberDID, "personal")
		if err != nil || ValidatePersonalAccountGrant(scopes, kind, testMemberDID, "personal") != nil {
			t.Fatal(kind, err)
		}
		if !strings.Contains(scopes[1], "manage=create") {
			t.Fatal("no Space creation grant", scopes)
		}
		other := "files"
		if kind == "files" {
			other = "contacts"
		}
		if ValidatePersonalAccountGrant(scopes, other, testMemberDID, "personal") == nil {
			t.Fatal("grant crossed personal feature")
		}
		for _, changed := range []string{strings.Replace(scopes[1], "manage=create", "manage=update", 1), scopes[1] + "&action=delete", strings.Replace(scopes[1], "skey=personal", "skey=other", 1)} {
			if ValidatePersonalAccountGrant([]string{"atproto", changed}, kind, testMemberDID, "personal") == nil {
				t.Fatal("widened personal grant accepted")
			}
		}
	}
}

func TestPersonalSpaceCreationRejectsPublicPoliciesAndSubstitutedTargets(t *testing.T) {
	for _, kind := range []string{"contacts", "files"} {
		_, ns, _, _ := personalAccountProfile(kind)
		body := `{"spaceType":"` + ns + `","skey":"personal","policy":{"$type":"com.atproto.memberspace.policy"}}`
		for _, changed := range []string{body, strings.Replace(body, `"skey":"personal"`, `"skey":"other"`, 1), strings.Replace(body, "com.atproto.memberspace.policy", "public", 1), strings.Replace(body, `"spaceType":"`+ns+`"`, `"spaceType":"email.atmos.mailbox"`, 1), strings.Replace(body, `"skey":"personal"`, `"skey":"personal","skey":"other"`, 1)} {
			request := httptest.NewRequest(http.MethodPost, "https://spaces.example/xrpc/com.atproto.space.createSpace", strings.NewReader(changed))
			accepted := validPersonalAccountRequest(request, "com.atproto.space.createSpace", testMemberDID, "personal", kind)
			if accepted != (changed == body) {
				t.Fatal("incorrect private Space create decision", kind, changed, accepted)
			}
			if accepted {
				replay, err := request.GetBody()
				if err != nil {
					t.Fatal(err)
				}
				bytes, _ := io.ReadAll(replay)
				replay.Close()
				if string(bytes) != body {
					t.Fatal("creation replay changed after validation")
				}
			}
		}
	}
}
