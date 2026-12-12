package spaceprovision

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

func TestAtmailStoreEnsureAndMailboxDisableAndReenable(t *testing.T) {
	storeSpace := "at://" + testDID + "/space/" + atmail.StoreSpaceType + "/atmail"
	storeWire := spaceuri.Wire(storeSpace)
	createdStore := false
	storeClient, err := New(Config{Origin: "https://pds.example", DID: testDID, SpaceKey: "atmail", SpaceType: atmail.StoreSpaceType}, &scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case createSpaceEndpoint:
			var in map[string]json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&in)
			if string(in["policy"]) != `{"$type":"com.atproto.personalspace.policy"}` {
				t.Fatalf("unexpected store policy: %s", string(in["policy"]))
			}
			createdStore = true
			return jsonResponse(r, http.StatusOK, `{"space":"`+storeWire+`"}`)
		case getSpaceEndpoint:
			return jsonResponse(r, http.StatusOK, `{"space":"`+storeWire+`","policy":{"$type":"com.atproto.personalspace.policy"}}`)
		default:
			t.Fatalf("unexpected store endpoint %s", endpoint)
			return nil
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := storeClient.Ensure(t.Context())
	if err != nil || !createdStore || !res.Created || res.SpaceURI != storeSpace {
		t.Fatalf("store Ensure: res=%+v err=%v", res, err)
	}

	// Test DisableAtmailMailbox updates publicWrite=false and deletes declaration,
	// and subsequent Ensure re-enables publicWrite=true.
	mailboxSpace := "at://" + testDID + "/space/" + atmail.MailboxSpaceType + "/atmail"
	mailboxWire := spaceuri.Wire(mailboxSpace)
	publicWrite := true
	declarationDeleted := false
	mailboxClient, err := New(Config{Origin: "https://pds.example", DID: testDID, SpaceKey: "atmail", SpaceType: atmail.MailboxSpaceType}, &scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
		switch endpoint {
		case createSpaceEndpoint:
			return jsonResponse(r, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
		case updateSpaceEndpoint:
			var in struct {
				Space  string `json:"space"`
				Policy struct {
					Type        string `json:"$type"`
					PublicRead  bool   `json:"publicRead"`
					PublicWrite bool   `json:"publicWrite"`
				} `json:"policy"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Space != mailboxWire || in.Policy.Type != memberListPolicyType || in.Policy.PublicRead {
				t.Fatalf("bad updateSpace: %+v err=%v", in, err)
			}
			publicWrite = in.Policy.PublicWrite
			return jsonResponse(r, http.StatusOK, `{}`)
		case getSpaceEndpoint:
			pw := "false"
			if publicWrite {
				pw = "true"
			}
			return jsonResponse(r, http.StatusOK, `{"space":"`+mailboxWire+`","policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":`+pw+`}}`)
		case listMembersEndpoint:
			return jsonResponse(r, http.StatusOK, `{"members":[]}`)
		case deleteRecordEndpoint:
			declarationDeleted = true
			return jsonResponse(r, http.StatusOK, `{}`)
		default:
			t.Fatalf("unexpected mailbox endpoint %s", endpoint)
			return nil
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := mailboxClient.DisableAtmailMailbox(t.Context()); err != nil {
		t.Fatalf("DisableAtmailMailbox: %v", err)
	}
	if publicWrite || !declarationDeleted {
		t.Fatalf("expected publicWrite=false and declarationDeleted=true, got %v %v", publicWrite, declarationDeleted)
	}
	if _, err := mailboxClient.Ensure(t.Context()); err != nil {
		t.Fatalf("re-enable Ensure: %v", err)
	}
	if !publicWrite {
		t.Fatal("re-enable did not restore publicWrite=true")
	}
}
