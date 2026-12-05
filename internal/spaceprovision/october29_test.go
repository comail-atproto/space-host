package spaceprovision

import (
	"context"
	"io"
	"net/http"
	"testing"
)

func TestOctober29PrivateMailbox(t *testing.T) {
	doer := scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case "com.atproto.space.createSpace":
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"spaceType":"email.atmos.mailbox","skey":"primary","policy":{"$type":"com.atproto.memberspace.policy"}}` {
				t.Errorf("create body = %s", body)
			}
			return jsonResponse(r, http.StatusOK, `{"uri":"`+testWireSpaceURI+`"}`)
		case "com.atproto.space.getSpace":
			return jsonResponse(r, http.StatusOK, `{"uri":"`+testWireSpaceURI+`","policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,"publishPolicy":false,"publishMembers":false}}`)
		case "com.atproto.memberspace.listMembers":
			return jsonResponse(r, http.StatusOK, `{"members":[]}`)
		default:
			t.Errorf("unexpected endpoint %s", endpoint)
			return jsonResponse(r, http.StatusBadRequest, `{"error":"UnknownXRPCMethod"}`)
		}
	}}
	client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPrivatePolicyRejectsAccessAndPublicationDrift(t *testing.T) {
	for _, field := range []string{"publicRead", "publicWrite", "publishPolicy", "publishMembers", "allowedApps", "unknown"} {
		for _, value := range []string{"true", "null", "[]", `"false"`} {
			if IsPrivateMembersPolicy([]byte(`{"$type":"com.atproto.memberspace.policy","` + field + `":` + value + `}`)) {
				t.Errorf("accepted %s=%s", field, value)
			}
		}
	}
	for _, policy := range []string{
		`{"$type":"com.atproto.personalspace.policy"}`,
		`{"$type":"com.atproto.managedspace.policy","managingApp":"did:web:example.com"}`,
		`{"$type":"com.atproto.memberspace.policy","publicRead":true,"publicRead":false}`,
		`{"$type":"com.atproto.memberspace.policy","publicWrite":false,"publicWrite":false}`,
	} {
		if IsPrivateMembersPolicy([]byte(policy)) {
			t.Errorf("accepted %s", policy)
		}
	}
}
