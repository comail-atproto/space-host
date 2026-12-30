package main

import (
	"context"
	"errors"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

const inboxTestDID = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

func TestInboxPersonalAccessProvisionsOnlyMissingPrivateSpaces(t *testing.T) {
	for _, resource := range []struct {
		name      string
		spaceType string
		key       string
		new       func(*inboxSpaceFixture) func(context.Context) error
	}{
		{name: "contacts", spaceType: contacts.SpaceType, key: "personal", new: func(f *inboxSpaceFixture) func(context.Context) error {
			spaceURI := "at://" + inboxTestDID + "/space/" + contacts.SpaceType + "/personal"
			return (&contactsPersonalAccess{
				target:  officialspaces.Target{Origin: "https://pds.example", SpaceURI: spaceURI, RepoDID: inboxTestDID, Epoch: contacts.PinnedEpoch},
				acquire: f.acquire, inboxSpace: &spaceprovision.Config{Origin: "https://pds.example", DID: inboxTestDID, SpaceKey: "personal", SpaceType: contacts.SpaceType},
			}).Verify
		}},
		{name: "files", spaceType: fileauthority.PersonalSpaceType, key: "private", new: func(f *inboxSpaceFixture) func(context.Context) error {
			spaceURI := "at://" + inboxTestDID + "/space/" + fileauthority.PersonalSpaceType + "/private"
			return (&filesPersonalAccess{
				target:  officialspaces.Target{Origin: "https://pds.example", SpaceURI: spaceURI, RepoDID: inboxTestDID, Epoch: officialspaces.FilePersonalPinnedEpoch},
				acquire: f.acquire, inboxSpace: &spaceprovision.Config{Origin: "https://pds.example", DID: inboxTestDID, SpaceKey: "private", SpaceType: fileauthority.PersonalSpaceType},
			}).Verify
		}},
	} {
		t.Run(resource.name, func(t *testing.T) {
			f := newInboxSpaceFixture(resource.spaceType, resource.key)
			verify := resource.new(f)
			if err := verify(t.Context()); err == nil {
				t.Fatal("create denied by provider was reported as ready")
			}
			if f.creates != 1 || f.existing {
				t.Fatalf("denied first use creates=%d existing=%t", f.creates, f.existing)
			}
			f.denyCreate = false
			if err := verify(t.Context()); err != nil {
				t.Fatalf("retry after denied create: %v", err)
			}
			if f.creates != 2 || !f.existing {
				t.Fatalf("successful retry creates=%d existing=%t", f.creates, f.existing)
			}
			if err := verify(t.Context()); err != nil {
				t.Fatalf("existing Space verification: %v", err)
			}
			if f.creates != 2 {
				t.Fatalf("existing Space triggered create: %d", f.creates)
			}
			f.foreignMember = true
			if err := verify(t.Context()); err == nil {
				t.Fatal("foreign member was accepted")
			}
			if f.creates != 2 {
				t.Fatal("member drift triggered a create")
			}
			f.foreignMember = false
			f.getSpaceUnavailable = true
			if err := verify(t.Context()); err == nil {
				t.Fatal("provider failure was reported as ready")
			}
			if f.creates != 2 {
				t.Fatal("non-missing provider error triggered a create")
			}
			f.getSpaceUnavailable = false
			f.acquireErr = oauthclient.ErrReauthorizationRequired
			if err := verify(t.Context()); err == nil {
				t.Fatal("missing exact resource grant was accepted")
			}
			if f.creates != 2 {
				t.Fatal("missing resource grant triggered a create")
			}
			f = newInboxSpaceFixture(resource.spaceType, resource.key)
			f.blacksky, f.denyCreate = true, false
			if err := resource.new(f)(t.Context()); err != nil || f.creates != 1 {
				t.Fatalf("first use on Blacksky creates=%d err=%v", f.creates, err)
			}
			for _, foreign := range []bool{false, true} {
				f.failNextLookup, f.foreignMember = true, foreign
				if err := resource.new(f)(t.Context()); (err != nil) != foreign || f.made != 1 {
					t.Fatalf("failed lookup of an existing Space made=%d foreign=%t err=%v", f.made, foreign, err)
				}
			}
		})
	}
}

type inboxSpaceFixture struct {
	spaceURI            string
	existing            bool
	denyCreate          bool
	foreignMember       bool
	getSpaceUnavailable bool
	blacksky            bool
	failNextLookup      bool
	acquireErr          error
	creates, made       int
}

func newInboxSpaceFixture(spaceType, key string) *inboxSpaceFixture {
	return &inboxSpaceFixture{spaceURI: "at://" + inboxTestDID + "/space/" + spaceType + "/" + key, denyCreate: true}
}

func (f *inboxSpaceFixture) acquire(context.Context) (officialspaces.ScopedDoer, error) {
	if f.acquireErr != nil {
		return nil, f.acquireErr
	}
	return f, nil
}

func (f *inboxSpaceFixture) Close() {}

func (f *inboxSpaceFixture) Do(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
	uri := spaceuri.Wire(f.spaceURI)
	status, body := http.StatusOK, `{"members":[]}`
	switch endpoint {
	case "com.atproto.space.getSpace":
		if f.failNextLookup {
			f.failNextLookup = false
			status, body = http.StatusInternalServerError, `{"error":"InternalServerError"}`
		} else if f.getSpaceUnavailable {
			status, body = http.StatusServiceUnavailable, `{"error":"Unavailable"}`
		} else if !f.existing {
			status, body = http.StatusBadRequest, `{"error":"SpaceNotFound"}`
			if f.blacksky {
				status, body = http.StatusInternalServerError, `{"error":"InternalServerError"}`
			}
		} else {
			body = `{"uri":"` + uri + `","policy":{"$type":"com.atproto.memberspace.policy"}}`
		}
	case "com.atproto.space.createSpace":
		f.creates++
		if f.denyCreate {
			status, body = http.StatusForbidden, `{"error":"InsufficientScope"}`
		} else if f.existing {
			status, body = http.StatusBadRequest, `{"error":"SpaceAlreadyExists"}`
		} else {
			f.existing = true
			f.made++
			body = `{"uri":"` + uri + `"}`
		}
	case "com.atproto.memberspace.listMembers":
		if f.foreignMember {
			body = `{"members":[{"did":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","read":false,"write":false}]}`
		}
	default:
		return nil, errors.New("unexpected endpoint: " + endpoint)
	}
	return &http.Response{StatusCode: status, Header: make(http.Header), Request: request, Body: io.NopCloser(strings.NewReader(body))}, nil
}
