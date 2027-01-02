package calendarmembership

import (
	"context"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceprovision"
)

const personalSpace = "at://" + owner + "/space/email.atmos.calendarPersonalPrototype/private"

func TestPersonalInspectorRequiresExactActorAndRejectsACLDriftOnEveryUse(t *testing.T) {
	privateConfig := Config{Origin: "https://pds.example", SpaceURI: personalSpace, Epoch: officialspaces.CalendarPersonalPinnedEpoch}
	foreign, calls, mutations := false, 0, 0
	d := doerFunc(func(_ context.Context, r *http.Request, endpoint string) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Query().Get("space") != spaceuri.Wire(personalSpace) {
			mutations++
			t.Fatal("personal inspector escaped its read-only actor Space")
		}
		switch endpoint {
		case "com.atproto.space.getSpace":
			return response(r, strings.ReplaceAll(declaration, wireSpace, spaceuri.Wire(personalSpace))), nil
		case prefix + "listMembers":
			if foreign {
				return response(r, `{"members":[{"did":"`+participant+`","read":false,"write":false}]}`), nil
			}
			if r.URL.Query().Get("cursor") == "" {
				return response(r, `{"members":[{"did":"`+owner+`","read":true,"write":true}],"cursor":"`+owner+`"}`), nil
			}
			return response(r, `{"members":[]}`), nil
		default:
			t.Fatal("unsupported personal inspection endpoint")
			return nil, nil
		}
	})
	c, err := NewPersonal(privateConfig, owner, d)
	if err != nil || c.Target() != (officialspaces.Target{Origin: privateConfig.Origin, SpaceURI: personalSpace, RepoDID: owner, Epoch: privateConfig.Epoch}) {
		t.Fatal("exact personal target rejected", err)
	}
	if err := c.Verify(t.Context()); err != nil || calls != 3 {
		t.Fatal("owner-only inspection failed or omitted pagination", err, calls)
	}
	foreign = true
	if err := c.Verify(t.Context()); !errors.Is(err, repository.ErrUnauthorized) || calls != 5 {
		t.Fatal("personal inspector reused stale ACL or accepted foreign entry", err, calls)
	}
	if err := c.client.Grant(t.Context(), participant); !errors.Is(err, repository.ErrTarget) || mutations != 0 || calls != 5 {
		t.Fatal("private client exposed a membership mutation", err)
	}
	for _, actor := range []string{"", participant} {
		if _, err := NewPersonal(privateConfig, actor, d); err == nil {
			t.Fatal("personal inspector accepted a different actor")
		}
	}
	for _, config := range []Config{
		{Origin: privateConfig.Origin, SpaceURI: space, Epoch: privateConfig.Epoch},
		{Origin: privateConfig.Origin, SpaceURI: personalSpace, Epoch: officialspaces.CalendarPinnedEpoch},
		{Origin: "http://pds.example", SpaceURI: personalSpace, Epoch: privateConfig.Epoch, AllowHTTP: true},
	} {
		if _, err := NewPersonal(config, owner, d); err == nil {
			t.Fatal("personal inspector accepted a shared or unsafe target")
		}
	}
}

func TestPersonalInspectorRejectsPolicyAndPaginationErrors(t *testing.T) {
	config := Config{Origin: "https://pds.example", SpaceURI: personalSpace, Epoch: officialspaces.CalendarPersonalPinnedEpoch}
	declaration := strings.ReplaceAll(declaration, wireSpace, spaceuri.Wire(personalSpace))
	for _, mode := range []string{"public-read", "public-write", "foreign-uri", "null-members", "repeated-cursor", "foreign-second-page", "provider-failure"} {
		t.Run(mode, func(t *testing.T) {
			c, _ := NewPersonal(config, owner, doerFunc(func(_ context.Context, r *http.Request, endpoint string) (*http.Response, error) {
				if mode == "provider-failure" {
					return nil, errors.New("synthetic secret token")
				}
				if endpoint == "com.atproto.space.getSpace" {
					data := declaration
					if mode == "public-read" {
						data = strings.Replace(data, "com.atproto.memberspace.policy", "anyone", 1)
					}
					if mode == "public-write" {
						data = strings.Replace(data, `"policy":{"$type":"com.atproto.memberspace.policy"}`, `"policy":{"$type":"com.atproto.memberspace.policy","publicWrite":true}`, 1)
					}
					if mode == "foreign-uri" {
						data = strings.ReplaceAll(data, personalSpace, space)
					}
					return response(r, data), nil
				}
				if mode == "null-members" {
					return response(r, `{"members":null}`), nil
				}
				if r.URL.Query().Get("cursor") != "" && mode == "foreign-second-page" {
					return response(r, `{"members":[{"did":"`+participant+`","read":true,"write":true}]}`), nil
				}
				return response(r, `{"members":[{"did":"`+owner+`","read":true,"write":true}],"cursor":"`+owner+`"}`), nil
			}))
			if err := c.Verify(t.Context()); err == nil || strings.Contains(err.Error(), "synthetic secret") {
				t.Fatal("unsafe private ACL or private provider error accepted", err)
			}
		})
	}
	var zero PersonalInspector
	if zero.Verify(t.Context()) == nil || zero.Target() != (officialspaces.Target{}) {
		t.Fatal("uninitialized personal inspector accepted")
	}
}

func TestPersonalInspectorPreservesRedactedReauthorizationSignal(t *testing.T) {
	c, err := NewPersonal(Config{Origin: "https://pds.example", SpaceURI: personalSpace, Epoch: officialspaces.CalendarPersonalPinnedEpoch}, owner,
		doerFunc(func(context.Context, *http.Request, string) (*http.Response, error) {
			return nil, fmt.Errorf("synthetic secret token: %w", officialspaces.ErrReauthorizationRequired)
		}))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(t.Context()); !errors.Is(err, officialspaces.ErrReauthorizationRequired) || strings.Contains(err.Error(), "synthetic secret") {
		t.Fatal("private inspector lost its safe reauthorization signal", err)
	}
}

func TestPersonalInspectorClassifiesOnlyPinnedMissingSpaceResponse(t *testing.T) {
	contactsSpace := "at://" + owner + "/space/" + contacts.SpaceType + "/private"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		absent bool
	}{
		{name: "pinned missing response", status: http.StatusBadRequest, body: `{"error":"SpaceNotFound"}`, absent: true},
		{name: "not found missing response", status: http.StatusNotFound, body: `{"error":"SpaceNotFound"}`, absent: true},
		{name: "bare not found", status: http.StatusNotFound, body: `not found`},
		{name: "other bad request", status: http.StatusBadRequest, body: `{"error":"InsufficientScope"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspector, err := NewContactsPersonal(Config{Origin: "https://pds.example", SpaceURI: contactsSpace, Epoch: contacts.PinnedEpoch}, owner,
				doerFunc(func(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
					if endpoint != "com.atproto.space.getSpace" {
						t.Fatalf("unexpected endpoint %q", endpoint)
					}
					return &http.Response{StatusCode: tc.status, Request: request, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				}))
			if err != nil {
				t.Fatal(err)
			}
			err = inspector.Verify(t.Context())
			if errors.Is(err, spaceprovision.ErrSpaceNotFound) != tc.absent {
				t.Fatalf("Verify error=%v; absent=%t", err, tc.absent)
			}
		})
	}
}

func TestContactsPersonalInspectorRequiresOnlyTheActiveOwner(t *testing.T) {
	contactsSpace := "at://" + owner + "/space/" + contacts.SpaceType + "/private"
	for _, tc := range []struct {
		name    string
		members string
		wantErr bool
	}{
		{name: "owner can read and write", members: `{"members":[{"did":"` + owner + `","read":true,"write":true}]}`},
		{name: "implicit authority owner", members: `{"members":[]}`},
		{name: "owner cannot write", members: `{"members":[{"did":"` + owner + `","read":true,"write":false}]}`, wantErr: true},
		{name: "foreign member", members: `{"members":[{"did":"` + participant + `","read":false,"write":false}]}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{Origin: "https://pds.example", SpaceURI: contactsSpace, Epoch: contacts.PinnedEpoch}
			inspector, err := NewContactsPersonal(config, owner, doerFunc(func(_ context.Context, request *http.Request, endpoint string) (*http.Response, error) {
				if request.URL.Query().Get("space") != spaceuri.Wire(contactsSpace) {
					t.Fatal("contacts ACL request escaped configured Space")
				}
				if endpoint == "com.atproto.space.getSpace" {
					return response(request, strings.ReplaceAll(declaration, wireSpace, spaceuri.Wire(contactsSpace))), nil
				}
				return response(request, tc.members), nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			err = inspector.Verify(t.Context())
			if (err != nil) != tc.wantErr {
				t.Fatalf("Verify error=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
