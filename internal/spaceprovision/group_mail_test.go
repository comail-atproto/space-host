package spaceprovision

import (
	"net/http"
	"testing"
)

func TestVerifyExistingGroupMailSpace(t *testing.T) {
	for _, tc := range []struct {
		policy  string
		allowed bool
	}{
		{`{"$type":"org.atgrp.policy","grants":[{"role":"admin","read":true}]}`, true},
		{`{"$type":"org.atgrp.policy","publicRead":true,"grants":[{"role":"admin","read":true}]}`, false},
		{`{"$type":"org.atgrp.policy","publicRead":null,"grants":[]}`, false},
		{`{"$type":"com.atproto.memberspace.policy"}`, false},
	} {
		doer := scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
			if endpoint != getSpaceEndpoint || r.URL.Query().Get("space") != testWireSpaceURI {
				t.Fatalf("unexpected request %s", r.URL)
			}
			return jsonResponse(r, 200, `{"space":"`+testWireSpaceURI+`","policy":`+tc.policy+`}`)
		}}
		client, err := New(Config{Origin: "https://spaces.example", DID: testDID, SpaceKey: "primary"}, &doer)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyGroupMailbox(t.Context()); (err == nil) != tc.allowed {
			t.Errorf("policy %s: %v", tc.policy, err)
		}
	}
}
