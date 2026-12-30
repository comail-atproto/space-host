package spaceprovision

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

func TestIncomingSpaceOpensIsDeclaredAndCloses(t *testing.T) {
	space := spaceuri.Wire(incoming.SpaceURI(testDID))
	exists, open, failDelete := false, false, false
	var steps []string
	client, err := New(Config{Origin: "https://pds.example", DID: testDID, SpaceKey: incoming.SpaceKey, SpaceType: incoming.SpaceType}, &scriptedDoer{handle: func(r *http.Request, endpoint string) *http.Response {
		body := ""
		if r.Body != nil {
			data, _ := io.ReadAll(r.Body)
			body = string(data)
		}
		steps = append(steps, endpoint[strings.LastIndex(endpoint, ".")+1:])
		switch endpoint {
		case createSpaceEndpoint:
			if exists {
				return jsonResponse(r, http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`)
			}
			if body != `{"spaceType":"email.atmos.incoming","skey":"primary","policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":true}}` {
				t.Error("create", body)
			}
			exists, open = true, true
			return jsonResponse(r, http.StatusOK, `{"space":"`+space+`"}`)
		case updateSpaceEndpoint:
			open = strings.Contains(body, `"publicWrite":true`)
			return jsonResponse(r, http.StatusOK, `{}`)
		case getSpaceEndpoint:
			write := "false"
			if open {
				write = "true"
			}
			return jsonResponse(r, http.StatusOK, `{"space":"`+space+`","policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":`+write+`}}`)
		case listMembersEndpoint:
			return jsonResponse(r, http.StatusOK, `{"members":[]}`)
		case putRecordEndpoint:
			if body != `{"repo":"`+testDID+`","collection":"email.atmos.declaration","rkey":"self","record":{"$type":"email.atmos.declaration","createdAt":"2026-12-30T01:02:03.000Z","mailbox":"`+space+`"}}` {
				t.Error("declaration", body)
			}
			return jsonResponse(r, http.StatusOK, `{"uri":"at://`+testDID+`/email.atmos.declaration/self","cid":"bafyreietzndxxutrhpjdi5okdjejpm6yigatzomjb3pjyukv5iktqqrp6u"}`)
		case deleteRecordEndpoint:
			if failDelete {
				return jsonResponse(r, http.StatusBadGateway, `{}`)
			}
			if body != `{"repo":"`+testDID+`","collection":"email.atmos.declaration","rkey":"self"}` {
				t.Error("delete", body)
			}
			return jsonResponse(r, http.StatusOK, `{}`)
		}
		t.Error("unexpected", endpoint)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC)
	for range 2 {
		if _, err := client.Ensure(t.Context()); err != nil || !open {
			t.Fatal("open", err)
		}
		if err := client.DeclareIncoming(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		steps = nil
		if err := client.CloseIncoming(t.Context()); err != nil || open {
			t.Fatal("close", err)
		}
		// New mail stops before the record goes, so no late sender gets in.
		if slices.Index(steps, "updateSpace") != 0 || steps[len(steps)-1] != "deleteRecord" {
			t.Fatal(steps)
		}
	}
	failDelete = true
	if err := client.CloseIncoming(t.Context()); err == nil {
		t.Fatal("a record that is still public was reported as removed")
	}
	mail, err := New(Config{Origin: "https://pds.example", DID: testDID, SpaceKey: "primary", SpaceType: mailbox.MailboxSpaceType}, &scriptedDoer{handle: func(*http.Request, string) *http.Response {
		t.Error("the private mailbox was touched")
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(mail.DeclareIncoming(t.Context(), now), repository.ErrTarget) || !errors.Is(mail.CloseIncoming(t.Context()), repository.ErrTarget) {
		t.Fatal("the private mailbox can take mail from others")
	}
}
