package spaceprovision

import (
	"context"
	"net/http"
	"testing"
)

func TestPrivateCalendarVerificationRejectsChangedProviderMembership(t *testing.T) {
	space := "at:space/" + testDID + "/email.atmos.calendarPrototype/primary"
	shared := false
	doer := scriptedDoer{handle: func(request *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case getSpaceEndpoint:
			if request.URL.Query().Get("space") != space {
				t.Fatal("calendar verification selected a mailbox or another Space")
			}
			return jsonResponse(request, http.StatusOK, `{"uri":"`+space+`","policy":{"$type":"com.atproto.memberspace.policy"}}`)
		case listMembersEndpoint:
			if shared {
				return jsonResponse(request, http.StatusOK, `{"members":[{"did":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}]}`)
			}
			return jsonResponse(request, http.StatusOK, `{"members":[]}`)
		default:
			t.Fatal("verification attempted a mutation", endpoint)
			return nil
		}
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary", SpaceType: "email.atmos.calendarPrototype"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	shared = true
	if err := client.Verify(context.Background()); err == nil {
		t.Fatal("changed membership accepted as a private calendar")
	}
}
